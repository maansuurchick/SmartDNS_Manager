#!/usr/bin/env python3
"""CPU/user-mode smoke tests. This is NOT a full router or firmware test."""
import json, os, pathlib, shutil, signal, socket, subprocess, tempfile, time, urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1]
# Loopback fixtures must be contacted directly even when the host uses a proxy.
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def run(a):return subprocess.check_output(list(map(str,a)),stderr=subprocess.STDOUT,timeout=40).decode()
def main():
    out=ROOT/'work/test-results';out.mkdir(parents=True,exist_ok=True)
    rows=[];native=ROOT/'work/build/amd64/smartdns-core'
    for arch,emulator in [('amd64',None),('arm64','qemu-aarch64'),('armv7','qemu-arm'),('mipsle','qemu-mipsel'),('mips','qemu-mips')]:
        if emulator and not shutil.which(emulator):raise RuntimeError(f'{emulator} missing')
        prefix=[emulator] if emulator else []
        with tempfile.TemporaryDirectory(prefix='smartdns-qemu-') as tmp:
            d=pathlib.Path(tmp);bin_dir=ROOT/'work/build'/arch;dns_port=port();web_port=port();conf=d/'smartdns.conf'
            seed=d/'seed.hosts';seed.write_text('1.1.1.1 example.com\n9.9.9.9 *.wild.test\n2606:4700:4700::1111 ipv6.test\n')
            data=d/'data';data.mkdir()
            settings=json.loads((ROOT/'manager/default.json').read_text(encoding='utf-8'))
            settings.update(auto_update=False,hosts_enabled=True)
            settings['sources'][0]['enabled']=True
            (data/'config.json').write_text(json.dumps(settings))
            run(prefix+[bin_dir/'smartdns-core','init','--data',d/'data','--seed',seed,'--listen',f'127.0.0.1:{web_port}'])
            conf.write_text(f'listen 127.0.0.1:{dns_port}\nhosts {d}/data/active.hosts\nupstream quic://127.0.0.1:9\nbootstrap 8.8.8.8\n')
            log=(out/f'qemu-{arch}.log').open('w');engine=subprocess.Popen(list(map(str,prefix+[bin_dir/'smartdns-core','-c',conf])),stdout=log,stderr=log);manager=None
            try:
                for _ in range(50):
                    try:
                        result=run([native,'verify','--data',d/'data','--dns-config',conf]);break
                    except subprocess.CalledProcessError:
                        if engine.poll() is not None:raise RuntimeError(f'{arch} engine failed')
                        time.sleep(.1)
                else:raise RuntimeError(f'{arch} DNS did not become ready')
                manager=subprocess.Popen(list(map(str,prefix+[bin_dir/'smartdns-core','serve','--data',d/'data','--dns-config',conf,'--listen',f'127.0.0.1:{web_port}'])),stdout=log,stderr=log)
                for _ in range(100):
                    try:
                        with urllib.request.urlopen(f'http://127.0.0.1:{web_port}/api/status',timeout=4) as r:status=json.load(r)
                        if not status['dns_ok']:raise RuntimeError(f'{arch} manager DNS health failed')
                        with urllib.request.urlopen(f'http://127.0.0.1:{web_port}/',timeout=4) as index:
                            html=index.read().decode()
                        if '<b>'+status['version']+'</b>' not in html:raise RuntimeError(f'{arch} HTML version differs from running manager')
                        with urllib.request.urlopen(f'http://127.0.0.1:{web_port}/api/runtime',timeout=4) as r:telemetry=json.load(r)
                        if not isinstance(telemetry.get('rows'),list) or telemetry.get('capacity')!=512:raise RuntimeError(f'{arch} runtime IPC failed')
                        request=urllib.request.Request(f'http://127.0.0.1:{web_port}/api/explain',data=json.dumps({'domain':'example.com','type':'A'}).encode(),headers={'Content-Type':'application/json'},method='POST')
                        with urllib.request.urlopen(request,timeout=4) as r:trace=json.load(r)
                        if trace.get('path')!='hosts' or trace.get('answers')!=['1.1.1.1'] or not trace.get('diagnostic'):raise RuntimeError(f'{arch} explanation incorrect')
                        break
                    except (OSError,TimeoutError) as err:
                        last_http_error=err
                        if manager.poll() is not None:raise RuntimeError(f'{arch} manager failed')
                        time.sleep(.1)
                else:raise RuntimeError(f'{arch} HTTP failed: {last_http_error}')
                active=d/'data/active.hosts';active.write_bytes(active.read_bytes().replace(b'1.1.1.1 example.com',b'8.8.8.8 example.com'))
                engine.send_signal(signal.SIGHUP);time.sleep(.3)
                answer=run([native,'dns-query','--data',d/'data','--dns-config',conf,'example.com']).strip()
                if answer!='8.8.8.8':raise RuntimeError(f'{arch} reload failed: {answer}')
                run([native,'verify','--data',d/'data','--dns-config',conf])
                manager.terminate();manager.wait(timeout=15);manager=None
                if run([native,'dns-query','--data',d/'data','--dns-config',conf,'example.com']).strip()!='8.8.8.8':raise RuntimeError('DNS died with manager')
                rows.append({'architecture':arch,'mode':'native Linux' if not emulator else 'QEMU user mode','init':True,'http_status':True,'dns_A_UDP_TCP':True,'SIGHUP_reload':True,'DNS_after_manager_stop':True,'firmware_test':False})
                print(f'{arch}: passed init, HTTP, DNS, reload, independent DNS',flush=True)
            finally:
                if manager is not None:manager.terminate();manager.wait(timeout=15)
                engine.terminate();engine.wait(timeout=15);log.close()
    (out/'qemu-report.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2)+'\n')
if __name__=='__main__':main()
