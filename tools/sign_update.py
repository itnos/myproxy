"""Release maintainer tool. Run on the signing machine, never on a VPS."""
import argparse,json,os,sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
sys.dont_write_bytecode=True
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'panel'))
import updater as U

def sign(keypath,destination,notes):
    if keypath.is_symlink() or not keypath.is_file() or keypath.stat().st_mode&0o077 or root in keypath.resolve().parents:
        raise SystemExit('Use a private signing key outside this repository with permissions 0600.')
    signing_key=Ed25519PrivateKey.from_private_bytes(keypath.read_bytes())
    if signing_key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()!=U.KEY:
        raise SystemExit('Signing key does not match the public release key.')
    files={n:(root/'panel'/n).read_text() for n in U.FILES}
    meta=json.loads(files['repository.json'])
    data=json.dumps(dict(format=1,version=meta['ref'],repo=meta['repo'],notes=notes,files=files),
                    ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
    package=signing_key.sign(U.MAGIC+data)+data
    U.verify(package)
    with destination.open('xb') as f:f.write(package)
    print(meta['ref'],U.identify(package),destination)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--key',required=True,type=Path)
    p.add_argument('--out',required=True,type=Path)
    p.add_argument('--notes',required=True)
    args=p.parse_args()
    sign(args.key,args.out,args.notes)
