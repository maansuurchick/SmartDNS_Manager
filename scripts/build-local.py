#!/usr/bin/env python3
"""Local-only build: no GitHub mutations or remote artifact uploads."""
import argparse, hashlib, io, json, os, pathlib, shutil, subprocess, sys, tarfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
VERSION='0.7.2'
DIST=ROOT/('dist-v'+VERSION); WORK=ROOT/'work'/'build'
TARGETS={'keenetic':['arm64','mipsle','mips'],'openwrt':['arm64','armv7','mipsle','mips','amd64']}
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,cwd=ROOT,env=None):
    print('+ '+' '.join(map(str,args)),flush=True)
    subprocess.run(list(map(str,args)),cwd=cwd,env=env,check=True)
def build():
    WORK.mkdir(parents=True,exist_ok=True);DIST.mkdir(parents=True,exist_ok=True)
    run([sys.executable, ROOT/"scripts/build-core.py"])

def archive(path,files):
    # Normalized metadata, LF sources and sorted names make the payload stable.
    import gzip
    with path.open('wb') as out,gzip.GzipFile(fileobj=out,mode='wb',mtime=0,filename='') as gz,tarfile.open(fileobj=gz,mode='w') as t:
        for name,b,mode in sorted(files):
            h=tarfile.TarInfo(name);h.mode=mode;h.mtime=0;h.uid=h.gid=0;h.uname=h.gname=''
            if not isinstance(b,bytes):raise RuntimeError('Only regular package files are allowed')
            h.size=len(b);t.addfile(h,io.BytesIO(b))
def source_paths():
    roots = ('core', 'manager', 'packaging', 'scripts', 'third_party', 'docs', 'screenshots')
    files = ('README.md', 'CHANGELOG.md', 'LICENSE', 'Makefile', '.gitignore', '.gitattributes', 'install.sh')
    for path in (ROOT / name for name in files):
        if path.is_file() and not path.is_symlink():
            yield path
    for name in roots:
        for path in sorted((ROOT / name).rglob('*')):
            relative = path.relative_to(ROOT)
            if (not path.is_file() or path.is_symlink() or
                any(part.startswith('.') or part == '__pycache__' for part in relative.parts) or
                relative.parts[:2] == ('docs', 'screenshots')):
                continue
            yield path

def source_files():
    for path in source_paths():
        mode = 0o755 if path.suffix in {'.sh', '.py'} or path.parent.name in {'keenetic', 'openwrt'} else 0o644
        yield path.relative_to(ROOT).as_posix(), path.read_bytes(), mode
def package():
    DIST.mkdir(parents=True,exist_ok=True)
    for platform,arches in TARGETS.items():
        for arch in arches:
            files=[]
            files.append(('bin/smartdns-manager',(WORK/arch/'smartdns-core').read_bytes(),0o755))
            for name in ['smartdns-dns','smartdns-manager']:files.append((f'services/{name}',(ROOT/'packaging'/platform/name).read_bytes(),0o755))
            for name in ['install.sh','uninstall.sh']:files.append((name,(ROOT/'packaging'/name).read_bytes(),0o755))
            files.extend([('seed/russiafancy.hosts',(ROOT/'packaging/seed/russiafancy.hosts').read_bytes(),0o644),('platform.txt',f'{platform} {arch}\n'.encode(),0o644),('LICENSE',(ROOT/'LICENSE').read_bytes(),0o644),('README.md',(ROOT/'README.md').read_bytes(),0o644)])
            for p in (ROOT/'third_party/licenses').glob('*'):files.append(('licenses/'+p.name,p.read_bytes(),0o644))
            files.append(('certificates/roots.pem',(ROOT/'core/certs/roots.pem').read_bytes(),0o644))
            for p in (ROOT/'docs').iterdir():
                if p.is_file() and p.name in {'C11_0.6.3.md','THIRD_PARTY_LICENSES.md','GATEWAY.md','INSTALL_KEENETIC.md','INSTALL_OPENWRT.md'}:files.append(('docs/'+p.name,p.read_bytes(),0o644))
            sums={n:sha((WORK/arch/b).read_bytes() if isinstance(b,str) else b) for n,b,_ in files};files.append(('manifest.json',(json.dumps(sums,indent=2,sort_keys=True)+'\n').encode(),0o644))
            sums={n:sha((WORK/arch/b).read_bytes() if isinstance(b,str) else b) for n,b,_ in files};files.append(('SHA256SUMS',''.join(f'{sums[n]}  {n}\n' for n in sorted(sums)).encode(),0o644))
            archive(DIST/f'smartdns-manager-v0.7.2-{platform}-{arch}.tar.gz',files)
    archive(DIST/'smartdns-manager-v0.7.2-source.tar.gz',list(source_files()))
    checksums()
def checksums():
    sums={p.name:sha(p.read_bytes()) for p in sorted(DIST.glob('*.tar.gz'))}
    (DIST/'SHA256SUMS').write_text(''.join(f'{s}  {n}\n' for n,s in sums.items()),encoding='utf-8',newline='\n')
def verify():
    recorded={line.split('  ',1)[1]:line.split('  ',1)[0] for line in (DIST/'SHA256SUMS').read_text().splitlines() if '  ' in line}
    for p in DIST.glob('*.tar.gz'):
        if recorded.get(p.name)!=sha(p.read_bytes()):raise RuntimeError(f'Outer SHA256 mismatch: {p.name}')
    expected={f'smartdns-manager-v0.7.2-{p}-{a}.tar.gz':(p,a) for p,arches in TARGETS.items() for a in arches}
    report=[]
    for name,(platform,arch) in expected.items():
        p=DIST/name
        with tarfile.open(p,'r:gz') as t:
            names=t.getnames()
            if any(n.startswith('/') or '..' in pathlib.PurePosixPath(n).parts for n in names):raise RuntimeError('Unsafe tar path')
            manifest=json.load(t.extractfile('manifest.json'))
            for n,h in manifest.items():
                if sha(t.extractfile(n).read())!=h:raise RuntimeError(f'{name}: corrupt {n}')
            elf=[m for m in t.getmembers() if m.isfile() and t.extractfile(m).read(4)==b'\x7fELF']
            if {m.name for m in elf}!={'bin/smartdns-manager'}:raise RuntimeError('Package must contain exactly one C11 binary')
            for n in ['bin/smartdns-manager']:
                b=t.extractfile(n).read();machine=int.from_bytes(b[18:20],'little' if b[5]==1 else 'big')
                if b[:4]!=b'\x7fELF' or machine!={'amd64':62,'arm64':183,'armv7':40,'mips':8,'mipsle':8}[arch]:raise RuntimeError(f'Wrong ELF {name} {n}')
                if arch=='mips' and b[5]!=2 or arch=='mipsle' and b[5]!=1:raise RuntimeError('Wrong endianness')
            if t.extractfile('platform.txt').read().decode().strip()!=f'{platform} {arch}':raise RuntimeError('Wrong platform')
        report.append({'file':name,'sha256':sha(p.read_bytes()),'size':p.stat().st_size,'platform':platform,'architecture':arch,'status':'built; package verified; see docs/C11_0.6.3.md for execution coverage'})
    (DIST/'build-report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    with tarfile.open(DIST/'smartdns-manager-v0.7.2-source.tar.gz','r:gz') as t:
        for member in t.getmembers():
            if member.isfile():
                if member.name.startswith('/') or '..' in pathlib.PurePosixPath(member.name).parts:raise RuntimeError('Unsafe source tar path')
                p=ROOT/member.name
                if not p.is_file() or sha(p.read_bytes())!=sha(t.extractfile(member).read()):raise RuntimeError(f'Source archive differs: {member.name}')
    md=['# SmartDNS Manager 0.7.2', '',
        'Пакеты содержат DNS и панель на C11, службы, установщики, начальный HOSTS и лицензионные уведомления.', '',
        '| Архив | МиБ | SHA-256 |','|---|---:|---|']
    md.extend(f"| [{r['file']}]({r['file']}) | {r['size']/1048576:.2f} | `{r['sha256']}` |" for r in report)
    md += ['', 'Проверки и ограничения описаны в docs/ENGINEERING.md. Публичные файлы проверяются по SHA256SUMS.', '']
    (DIST/'FINAL_REPORT.md').write_text('\n'.join(md),encoding='utf-8',newline='\n')
    print(f'Verified {len(report)} local installation packages',flush=True)
def tests():
    if sys.platform=='win32':
        run(['wsl','--cd',subprocess.check_output(['wsl','--exec','wslpath','-a',str(ROOT).replace('\\','/')],text=True).strip(),'--exec','python3','scripts/test-native-manager.py'])
    else:run([sys.executable,'scripts/test-native-manager.py'])
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['test','build','package','verify','all'],nargs='?',default='all')
    parser.add_argument('--dist',type=pathlib.Path,default=DIST,help='Package output and verification directory')
    args=parser.parse_args()
    DIST=args.dist.resolve()
    v=args.action
    if v in ['build','all']:build()
    if v in ['test','all']:tests()
    if v in ['package','all']:package()
    if v in ['verify','all']:verify()
