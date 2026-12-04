#!/usr/bin/env python3
"""Publish deterministic Smart DNS exports and preserve the last reachable catalog on check failure."""
import argparse
import base64
import concurrent.futures
import datetime
import ipaddress
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit


CATALOG = Path(__file__).resolve().parents[1] / "manager" / "dns-ai"
PROTOCOLS = {"https": ("doh", 443), "h3": ("doh3", 443), "quic": ("doq", 853), "tls": ("dot", 853)}
STATES = {"experimental", "confirmed", "unavailable", "retired"}
SERVICES = {"chatgpt", "claude", "gemini", "grok"}


def parse_endpoint(url):
    if not url.isascii() or len(url) > 250 or re.search(r"[\s@#?\\]", url):
        raise ValueError(f"Invalid URL: {url}")
    parsed = urlsplit(url)
    protocol, default_port = PROTOCOLS[parsed.scheme]
    host = parsed.hostname or ""
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+", host):
        raise ValueError(f"Public DNS hostname required: {url}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP literals aren't allowed in the catalog: {url}")
    if not 0 < (parsed.port if parsed.port is not None else default_port) < 65536:
        raise ValueError(f"Invalid port: {url}")
    if (protocol in {"doh", "doh3"}) != bool(parsed.path and parsed.path != "/"):
        raise ValueError(f"Invalid path: {url}")
    if protocol in {"doq", "dot"} and parsed.path:
        raise ValueError(f"Unexpected path: {url}")
    return parsed, protocol, default_port


def endpoints(catalog):
    if catalog["schema"] != 2 or not 1 <= len(catalog["providers"]) <= 32:
        raise ValueError("Invalid catalog schema or provider count")
    ids, seen = set(), set()
    rows = []
    for provider in catalog["providers"]:
        name = provider["name"]
        identifier = provider["id"]
        if (not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", identifier) or identifier in ids
                or not isinstance(provider["enabled"], bool) or not name or len(name.encode()) > 80
                or not 1 <= len(provider["endpoints"]) <= 8):
            raise ValueError(f"Invalid provider: {identifier}")
        ids.add(identifier)
        for endpoint in provider["endpoints"]:
            parsed, protocol, port = parse_endpoint(endpoint["url"])
            key = protocol, parsed.hostname, parsed.port or port, parsed.path
            if (key in seen or endpoint["protocol"] != protocol or endpoint["status"] not in STATES
                    or set(endpoint.get("services", [])) - SERVICES):
                raise ValueError(f"Invalid or duplicate endpoint: {endpoint['url']}")
            seen.add(key)
            rows.append((provider, endpoint))
    if len(rows) > 128:
        raise ValueError("Catalog exceeds 128 addresses")
    return rows


def dns_stamp(url):
    parsed, protocol, default_port = parse_endpoint(url)
    if protocol not in {"doh", "dot"}:
        return None

    def lp(value):
        data = value.encode("ascii")
        return bytes([len(data)]) + data

    port = parsed.port or default_port
    hostname = parsed.hostname
    if port != 443:
        hostname += f":{port}"
    # Empty address and certificate hash list. PKI verifies the published hostname.
    data = bytes([2 if protocol == "doh" else 3]) + bytes(10) + lp(hostname)
    if protocol == "doh":
        data += lp(parsed.path)
    return "sdns://" + base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def probe(binary, url):
    try:
        result = subprocess.run([binary, "dns-catalog-probe", url], timeout=7,
                                check=False, capture_output=True)
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def write(path, text):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    temporary.replace(path)


def as_json(value):
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, help="Native SmartDNS binary to run on the runner")
    parser.add_argument("--directory", type=Path, default=CATALOG)
    args = parser.parse_args()
    directory = args.directory
    catalog = json.loads((directory / "seed.json").read_text(encoding="utf-8"))
    rows = endpoints(catalog)
    status_path = directory / "status.json"
    previous = json.loads(status_path.read_text(encoding="utf-8")) if status_path.exists() else {}
    historical = previous.get("endpoints", {})
    active = [e["url"] for p, e in rows if p["enabled"] and e["status"] != "retired"]
    results = {}
    if args.probe:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            binary = str(args.probe.resolve(strict=True))
            results = dict(zip(active, executor.map(lambda url: probe(binary, url), active)))
        if not any(results.values()):
            print("No endpoint responded. Keeping the last published catalog.")
            return
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    status = {}
    lists = {protocol: [] for protocol, _ in PROTOCOLS.values()}
    for provider, endpoint in rows:
        url = endpoint["url"]
        if not provider["enabled"] or endpoint["status"] == "retired":
            continue
        record = historical.get(url, {}).copy()
        if url in results:
            if results[url]:
                record = {"failures": 0, "reachable": True, "last_success": now}
            else:
                record["failures"] = min(3, record.get("failures", 0) + 1)
                if record["failures"] >= 2 or not record.get("last_success"):
                    record["reachable"] = False
        reachability = "untested" if not record else "reachable" if record["reachable"] else "unreachable"
        if record:
            status[url] = record
            endpoint["reachability"] = reachability
        if reachability == "reachable" or (reachability == "untested" and
                (endpoint["status"] == "confirmed" or endpoint.get("local_transport_ok") is True)):
            lists[endpoint["protocol"]].append(url)
    snapshot = as_json(catalog)
    if len(snapshot.encode("utf-8")) > 48 * 1024:
        raise ValueError("Catalog exceeds 48 KiB")
    write(directory / "providers.json", snapshot)
    for protocol, urls in lists.items():
        write(directory / f"{protocol}.txt", "".join(url + "\n" for url in urls))
    write(directory / "all.txt", "".join(url + "\n" for urls in lists.values() for url in urls))
    stamps = [dns_stamp(url) for protocol in ("doh", "dot") for url in lists[protocol]]
    write(directory / "sdns.txt", "".join(stamp + "\n" for stamp in stamps if stamp))
    write(status_path, as_json({"schema": 1, "origin": "github-actions",
                                "checked_at": now if results else previous.get("checked_at"),
                                "endpoints": status}))


if __name__ == "__main__":
    main()
