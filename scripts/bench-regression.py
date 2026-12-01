#!/usr/bin/env python3
"""Compare the released amd64 0.6.9 with a local build on isolated loopback."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import socket
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from contextlib import ExitStack


ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "dist-v0.6.9/smartdns-manager-v0.6.9-openwrt-amd64.tar.gz"
BASELINE_SHA256 = next(digest for digest, name in (
    line.split() for line in (ROOT / "scripts/baselines/v0.6.9.sha256").read_text().splitlines()
) if name == BASELINE.name)
CANDIDATE = ROOT / "work/build/amd64/smartdns-core"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
ADDRESS = "1.1.1.1"
WARMUP = 128
PANEL_REQUESTS = 50
DNS_NAMES = [f"bench{i}.sdm.test" for i in range(512)]

# Report all deltas. Gates add absolute headroom for timer precision, allocator
# granularity and scheduling noise when a baseline measurement is small.
GATES = {
    "dns_p95_us": (0.35, 50),
    "panel_p95_us": (0.35, 200),
    "dns_cpu_ms": (0.35, 20),
    "panel_cpu_ms": (0.35, 20),
    "dns_peak_rss_kib": (0.15, 512),
    "panel_peak_rss_kib": (0.15, 384),
    "binary_bytes": (0.03, 16384),
}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def archived_binary(archive, destination, expected_sha256):
    if sha256(archive) != expected_sha256:
        raise ValueError("baseline archive differs from the published OpenWrt amd64 package")
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember("bin/smartdns-manager")
        if not member.isfile():
            raise ValueError("baseline binary is not a regular archive member")
        with tar.extractfile(member) as stream:
            destination.write_bytes(stream.read())
    destination.chmod(0o700)


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def panel_json(port, path):
    with OPENER.open(f"http://127.0.0.1:{port}/{path}", timeout=2) as reply:
        return json.load(reply)


def wait_for_panel(port, dns, panel):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if dns.poll() is not None or panel.poll() is not None:
            raise RuntimeError("DNS or panel exited during startup")
        try:
            status = panel_json(port, "api/status")
            if status.get("dns_ok") and status.get("dns_running"):
                return status["version"]
        except urllib.error.URLError:
            pass
        time.sleep(0.05)
    raise RuntimeError("DNS and panel did not become ready")


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def read_kib(path, field):
    for line in path.read_text().splitlines():
        label, _, value = line.partition(":")
        if label == field:
            return int(value.split()[0])
    raise ValueError(f"missing {field} in {path}")


def sample_process(process):
    root = Path("/proc") / str(process.pid)
    fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
    cpu_ms = 1000 * (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    peak = read_kib(root / "status", "VmHWM")
    try:
        pss = read_kib(root / "smaps_rollup", "Pss")
    except (OSError, ValueError):
        pss = None
    return cpu_ms, peak, pss


def dns_exchange(sock, sequence):
    name = DNS_NAMES[sequence % len(DNS_NAMES)]
    identifier = sequence % 65536
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    query = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\x01\0\x01"
    start = time.perf_counter_ns()
    sock.send(query)
    reply = sock.recv(4096)
    elapsed = (time.perf_counter_ns() - start) / 1000
    if len(reply) < 12:
        raise RuntimeError(f"short DNS reply for {name}")
    rx_id, flags, questions, answers, _, _ = struct.unpack_from("!6H", reply)
    if (rx_id != identifier or flags & 0x820F != 0x8000 or questions != 1 or answers != 1
            or reply[-4:] != socket.inet_aton(ADDRESS)):
        raise RuntimeError(f"incorrect DNS reply for {name}")
    return elapsed


def p95(samples):
    return sorted(samples)[math.ceil(len(samples) * 0.95) - 1]


def measure(binary, queries, directory):
    directory.mkdir()
    data = directory / "data"
    seed = directory / "seed.hosts"
    seed.write_text("".join(f"{ADDRESS} {name}\n" for name in DNS_NAMES), encoding="ascii")
    dns_port = free_port(socket.SOCK_DGRAM)
    web_port = free_port(socket.SOCK_STREAM)
    config = directory / "dns.conf"
    with ExitStack() as stack:
        log = stack.enter_context((directory / "run.log").open("w+"))
        def launch(*args):
            child = subprocess.Popen([binary, *args], stdout=log, stderr=subprocess.STDOUT)
            stack.callback(stop, child)
            return child

        try:
            data.mkdir()
            settings = data / "config.json"
            settings_json = json.loads((ROOT / "manager/default.json").read_text(encoding="utf-8"))
            settings_json.update(auto_update=False, hosts_enabled=True, query_log_enabled=True)
            # Use a schedule format accepted by both the baseline and the candidate.
            for settings_item in (settings_json, *settings_json["sources"]):
                settings_item.pop("interval_minutes", None)
                settings_item["interval_hours"] = 6
            settings_json["sources"][0]["enabled"] = True
            settings.write_text(json.dumps(settings_json))
            subprocess.run(
                [binary, "init", "--data", data, "--seed", seed],
                stdout=log, stderr=subprocess.STDOUT, check=True, timeout=10,
            )
            config.write_text(
                f"listen 127.0.0.1:{dns_port}\nhosts {data}/active.hosts\n"
                "upstream https://127.0.0.1:9/dns-query\ncache_size 256\n"
            )
            dns = launch("dns", "-c", config)
            panel = launch("serve", "--data", data, "--dns-config", config,
                           "--listen", f"127.0.0.1:{web_port}")
            version = wait_for_panel(web_port, dns, panel)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                sock.connect(("127.0.0.1", dns_port))
                for i in range(WARMUP):
                    dns_exchange(sock, i)
                before = {name: sample_process(proc) for name, proc in (("dns", dns), ("panel", panel))}
                dns_started = time.perf_counter()
                dns_latencies = [dns_exchange(sock, WARMUP + i) for i in range(queries)]
                dns_qps = queries / (time.perf_counter() - dns_started)
            panel_latencies = []
            for _ in range(PANEL_REQUESTS):
                start = time.perf_counter_ns()
                runtime = panel_json(web_port, "api/runtime?limit=1")
                panel_latencies.append((time.perf_counter_ns() - start) / 1000)
            if runtime.get("errors") or runtime.get("paths", {}).get("hosts") != WARMUP + queries:
                raise RuntimeError("telemetry does not account for all benchmark queries")
            result = {
                "version": version, "dns_p95_us": p95(dns_latencies), "dns_qps": dns_qps,
                "panel_p95_us": p95(panel_latencies), "binary_bytes": binary.stat().st_size,
            }
            for name, process in (("dns", dns), ("panel", panel)):
                cpu_ms, peak, pss = sample_process(process)
                result[f"{name}_cpu_ms"] = cpu_ms - before[name][0]
                result[f"{name}_peak_rss_kib"] = peak
                result[f"{name}_pss_kib"] = pss
            return result
        except (OSError, ValueError, subprocess.SubprocessError, RuntimeError) as exc:
            log.seek(0)
            raise RuntimeError(f"{binary.name}: {exc}\n{log.read()[-5000:]}") from exc


def summarize(samples):
    result = {"version": samples[0]["version"]}
    for key in samples[0].keys() - {"version"}:
        values = [sample[key] for sample in samples]
        result[key] = None if None in values else statistics.median(values)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=BASELINE)
    parser.add_argument("--baseline-version", choices=("0.6.9", "0.8.0"), default="0.6.9")
    parser.add_argument("--candidate", type=Path, default=CANDIDATE)
    parser.add_argument("--queries", type=int, default=3000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--json", type=Path, default=ROOT / "work/checks/performance.json")
    parser.add_argument("--enforce", action="store_true", help="fail if a metric exceeds its smoke budget")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64":
        parser.error("run in x86_64 Linux/WSL with an amd64 candidate build")
    if args.queries < 1 or args.runs < 1:
        parser.error("--queries and --runs must be positive")
    candidate = args.candidate.resolve()
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        parser.error(f"candidate binary is missing or not executable: {candidate}")
    if args.json.resolve() in {candidate, args.baseline.resolve()}:
        parser.error("--json must not overwrite an input")
    samples = {"baseline": [], "candidate": []}
    with tempfile.TemporaryDirectory(prefix="sdm-bench-") as tmp:
        directory = Path(tmp)
        baseline_hash = BASELINE_SHA256 if args.baseline_version == '0.6.9' else (
            'c3cbbaa5f84282e9a61acaa8183770be1ce9a704cf6325f6265ddd7a09189c9e')
        baseline = directory / f"baseline-{args.baseline_version}"
        archived_binary(args.baseline, baseline, baseline_hash)
        baseline_binary_sha256 = sha256(baseline)
        binaries = {"baseline": baseline, "candidate": candidate}
        for index in range(args.runs):
            order = tuple(binaries) if index % 2 == 0 else tuple(reversed(binaries))
            for name in order:
                print(f"Run {index + 1}/{args.runs}: {name}", flush=True)
                samples[name].append(measure(binaries[name], args.queries, directory / f"{name}-{index}"))
    baseline_result = summarize(samples["baseline"])
    candidate_result = summarize(samples["candidate"])
    budgets = {}
    for key, (ratio, margin) in GATES.items():
        reference = baseline_result[key]
        limit = reference + max(reference * ratio, margin)
        candidate_value = candidate_result[key]
        budgets[key] = {"limit": limit, "delta": candidate_value - reference,
                        "exceeded": candidate_value > limit}
    report = {
        "scenario": "UDP A against local HOSTS followed by panel runtime requests on loopback",
        "host": {"machine": platform.machine(), "kernel": platform.release()},
        "queries_per_run": args.queries, "warmup_queries": WARMUP, "panel_requests": PANEL_REQUESTS,
        "baseline_archive_sha256": baseline_hash, "baseline_binary_sha256": baseline_binary_sha256,
        "candidate_sha256": sha256(candidate),
        "baseline": baseline_result, "candidate": candidate_result, "budgets": budgets, "runs": samples,
    }
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    exceeded = [key for key, budget in budgets.items() if budget["exceeded"]]
    print(f"Report: {args.json}")
    print("Budget exceeded: " + ", ".join(exceeded) if exceeded else "All smoke budgets satisfied")
    return int(args.enforce and bool(exceeded))


if __name__ == "__main__":
    sys.exit(main())
