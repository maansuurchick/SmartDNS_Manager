#!/usr/bin/env python3
"""Local-only build: no GitHub mutations or remote artifact uploads."""
import argparse, hashlib, io, json, os, pathlib, shutil, subprocess, sys, tarfile, tempfile
from project_version import VERSION

ROOT=pathlib.Path(__file__).resolve().parents[1]

DIST=ROOT/('dist-v'+VERSION); WORK=ROOT/'work'/'build'
TARGETS={'keenetic':['arm64','mipsle','mips'],'openwrt':['arm64','armv7','mipsle','mips','amd64']}
KEY = os.environ.get('SDM_RELEASE_SIGNING_KEY')
PUBLIC_KEY = ROOT / 'packaging/update-public.pem'
SIGNATURE_FIELD = bytes((68, 0, ord('S'), ord('D'), 64, 0))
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

def sign_archive(path):
    payload = path.read_bytes()
    if payload[:4] != b'\x1f\x8b\x08\x00':
        raise ValueError(f'Unexpected gzip header in {path.name}')
    with tempfile.TemporaryDirectory(prefix='sdm-sign-') as name:
        digest = pathlib.Path(name) / 'sha256'
        digest.write_bytes(hashlib.sha256(payload).digest())
        signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin',
                                            '-inkey', KEY, '-in', str(digest)])
    if len(signature) != 64:
        raise ValueError('The release key must be Ed25519')
    signed = payload[:3] + b'\x04' + payload[4:10] + SIGNATURE_FIELD + signature + payload[10:]
    if len(signed) > 8 << 20:
        raise ValueError(f'{path.name} exceeds the 8 MiB update limit')
    path.write_bytes(signed)

def verify_signature(path):
    payload = path.read_bytes()
    if payload[:4] != b'\x1f\x8b\x08\x04' or payload[10:16] != SIGNATURE_FIELD:
        raise ValueError(f'Unexpected signed gzip header in {path.name}')
    digest_bytes = payload[:3] + b'\x00' + payload[4:10] + payload[80:]
    with tempfile.TemporaryDirectory(prefix='sdm-verify-') as name:
        directory = pathlib.Path(name)
        digest = directory / 'sha256'
        digest.write_bytes(hashlib.sha256(digest_bytes).digest())
        signature = directory / 'signature'
        signature.write_bytes(payload[16:80])
        subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin',
                        '-inkey', PUBLIC_KEY, '-in', digest, '-sigfile', signature],
                       check=True, stdout=subprocess.DEVNULL)
def source_paths():
    roots = ('core', 'manager', 'packaging', 'scripts', 'third_party', 'docs', 'screenshots')
    files = ('README.md', 'CHANGELOG.md', 'LICENSE', 'Makefile', '.gitignore', '.gitattributes', 'install.sh', '.github/workflows/smartdns-catalog.yml')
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
    if KEY:
        actual = subprocess.check_output(['openssl', 'pkey', '-in', KEY, '-pubout', '-outform', 'DER'])
        expected = subprocess.check_output(['openssl', 'pkey', '-pubin', '-in', PUBLIC_KEY, '-outform', 'DER'])
        if actual != expected:
            raise ValueError('Release private key does not match the compiled public key')
    for platform,arches in TARGETS.items():
        for arch in arches:
            files=[]
            files.append(('bin/smartdns-manager',(WORK/arch/'smartdns-core').read_bytes(),0o755))
            for name in ['smartdns-dns','smartdns-manager']:files.append((f'services/{name}',(ROOT/'packaging'/platform/name).read_bytes(),0o755))
            for name in ['install.sh','uninstall.sh']:files.append((name,(ROOT/'packaging'/name).read_bytes(),0o755))
            files.extend([('seed/russiafancy.hosts',(ROOT/'packaging/seed/russiafancy.hosts').read_bytes(),0o644),('platform.txt',f'{platform} {arch}\n'.encode(),0o644),('LICENSE',(ROOT/'LICENSE').read_bytes(),0o644),('README.md',(ROOT/'packaging/README.md').read_bytes(),0o644)])
            files.append(('version.txt',f'{VERSION}\n'.encode(),0o644))
            for p in (ROOT/'third_party/licenses').glob('*'):files.append(('licenses/'+p.name,p.read_bytes(),0o644))
            files.append(('certificates/roots.pem',(ROOT/'core/certs/roots.pem').read_bytes(),0o644))
            for p in (ROOT/'docs').iterdir():
                if p.is_file() and p.name in {'THIRD_PARTY_LICENSES.md','INSTALL_KEENETIC.md' if platform=='keenetic' else 'INSTALL_OPENWRT.md'}:files.append(('docs/'+p.name,p.read_bytes(),0o644))
            sums={n:sha((WORK/arch/b).read_bytes() if isinstance(b,str) else b) for n,b,_ in files};files.append(('manifest.json',(json.dumps(sums,indent=2,sort_keys=True)+'\n').encode(),0o644))
            sums={n:sha((WORK/arch/b).read_bytes() if isinstance(b,str) else b) for n,b,_ in files};files.append(('SHA256SUMS',''.join(f'{sums[n]}  {n}\n' for n in sorted(sums)).encode(),0o644))
            path = DIST / f'smartdns-manager-v{VERSION}-{platform}-{arch}.tar.gz'
            archive(path,files)
            if KEY:
                sign_archive(path)
    archive(DIST/f'smartdns-manager-v{VERSION}-source.tar.gz',list(source_files()))
    checksums()
def checksums():
    sums={p.name:sha(p.read_bytes()) for p in sorted(DIST.glob('*.tar.gz'))}
    (DIST/'SHA256SUMS').write_text(''.join(f'{s}  {n}\n' for n,s in sums.items()),encoding='utf-8',newline='\n')
def verify():
    recorded={line.split('  ',1)[1]:line.split('  ',1)[0] for line in (DIST/'SHA256SUMS').read_text().splitlines() if '  ' in line}
    for p in DIST.glob('*.tar.gz'):
        if recorded.get(p.name)!=sha(p.read_bytes()):raise RuntimeError(f'Outer SHA256 mismatch: {p.name}')
    expected={f'smartdns-manager-v{VERSION}-{p}-{a}.tar.gz':(p,a) for p,arches in TARGETS.items() for a in arches}
    report=[]
    signed_for_runtime = []
    for name,(platform,arch) in expected.items():
        p=DIST/name
        with p.open('rb') as physical:
            has_signature = physical.read(4) == b'\x1f\x8b\x08\x04'
        if has_signature or KEY:
            verify_signature(p)
            signed_for_runtime.append(p)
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
            if t.extractfile('version.txt').read() != f'{VERSION}\n'.encode():raise RuntimeError('Wrong version')
        report.append({'file':name,'sha256':sha(p.read_bytes()),'size':p.stat().st_size,'platform':platform,'architecture':arch,'status':'built; package verified; see docs/ENGINEERING.md for execution coverage'})
    if signed_for_runtime and sys.platform == 'linux':
        verifier = [WORK/'amd64/smartdns-core', 'verify-update-package']
        for path in signed_for_runtime:
            subprocess.run([*verifier, path], check=True)
        with tempfile.TemporaryDirectory(prefix='sdm-corruption-') as name:
            fixture = pathlib.Path(name) / 'damaged.tar.gz'
            payload = bytearray(signed_for_runtime[0].read_bytes())
            payload[-9] ^= 1
            fixture.write_bytes(payload)
            if subprocess.run([*verifier, fixture]).returncode != 1:
                raise ValueError('Runtime must reject a modified signed archive')
    (DIST/'build-report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    with tarfile.open(DIST/f'smartdns-manager-v{VERSION}-source.tar.gz','r:gz') as t:
        for member in t.getmembers():
            if member.isfile():
                if member.name.startswith('/') or '..' in pathlib.PurePosixPath(member.name).parts:raise RuntimeError('Unsafe source tar path')
                p=ROOT/member.name
                if not p.is_file() or sha(p.read_bytes())!=sha(t.extractfile(member).read()):raise RuntimeError(f'Source archive differs: {member.name}')
    md=[f'# SmartDNS Manager {VERSION}', '',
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
