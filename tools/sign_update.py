"""Release maintainer tool. Run on the signing machine, never on a VPS."""
import argparse,json,subprocess,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
sys.dont_write_bytecode=True
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'panel'))
import updater as U

def panel_files(terser=None):
    files={n:(root/'panel'/n).read_text() for n in U.FILES}
    if terser:
        # Уменьшаем только собственный код в пакете. Исходник и библиотеку QR с лицензией сохраняем.
        own,marker,library=files['static/admin.js'].partition('/* qrcode-generator')
        if not marker:raise SystemExit('Не найдена граница библиотеки QR.')
        compact=subprocess.check_output([str(terser.resolve()),'-m','--format','max_line_len=240'],
                                        input=own.encode()).decode()
        if not compact.strip():raise SystemExit('Не удалось собрать интерфейс.')
        files['static/admin.js']=compact+'\n'+marker+library
    return files

def signed_manifest(signing_key,package):
    info=U.verify(package)
    fields=U.manifest_fields(info,U.identify(package))
    fields['signature']=signing_key.sign(U.MANIFEST_MAGIC+U.manifest_bytes(fields)).hex()
    result=U.manifest_bytes(fields)
    U.verify_manifest(result)
    return result

def sign(keypath,destination,notes,terser=None):
    if keypath.is_symlink() or not keypath.is_file() or keypath.stat().st_mode&0o077 or root in keypath.resolve().parents:
        raise SystemExit('Use a private signing key outside this repository with permissions 0600.')
    files=panel_files(terser)
    meta=json.loads(files['repository.json'])
    data=json.dumps(dict(format=1,version=meta['ref'],repo=meta['repo'],notes=notes,files=files),
                    ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
    signing_key=Ed25519PrivateKey.from_private_bytes(keypath.read_bytes())
    if signing_key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()!=U.KEY:
        raise SystemExit('Signing key does not match the public release key.')
    package=signing_key.sign(U.MAGIC+data)+data
    manifest=signed_manifest(signing_key,package)
    sidecar=destination.with_suffix('.manifest.json')
    if sidecar==destination or sidecar.exists():raise SystemExit('Manifest destination already exists.')
    with destination.open('xb') as f:f.write(package)
    try:
        with sidecar.open('xb') as f:f.write(manifest)
    except Exception:
        destination.unlink()
        raise
    print(meta['ref'],U.identify(package),destination,sidecar)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--key',required=True,type=Path)
    p.add_argument('--out',required=True,type=Path)
    p.add_argument('--notes',required=True)
    p.add_argument('--terser',type=Path,help='Terser 5.39.0 только для локальных сборок. Публикация требует исходный JavaScript из тега.')
    args=p.parse_args()
    sign(args.key,args.out,args.notes,args.terser)
