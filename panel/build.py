#!/usr/bin/env python3
import io,tarfile,gzip,base64,hashlib,sys,os
from pathlib import Path
base=Path(__file__).resolve().parent
out=Path(sys.argv[1]) if len(sys.argv)>1 else base.parent.parent/'scripts'/'setup-panel.command'
out.parent.mkdir(parents=True,exist_ok=True)
data=io.BytesIO()
with tarfile.open(fileobj=data,mode='w') as t:
    for p in sorted(base.rglob('*')):
        if not p.is_file() or p.is_symlink() or p.name in ('build.py','mac.in','ui_fixture.py') or p.name.startswith('.') or '__pycache__' in p.parts: continue
        name=p.relative_to(base)
        if len(name.parts)>1 and name.parts[0] not in ('bin','tests','static'):continue
        body=p.read_bytes()
        if p.suffix=='.py':compile(body,str(p),'exec')
        h=tarfile.TarInfo(str(name));h.size=len(body);h.mode=0o644;h.mtime=0
        t.addfile(h,io.BytesIO(body))
b=gzip.compress(data.getvalue(),compresslevel=6,mtime=0)
s=(base/'mac.in').read_text().replace('__PACK__',base64.b64encode(b).decode()).replace('__HASH__',hashlib.sha256(b).hexdigest())
compile(s,'setup-panel.command','exec')
out.write_text(s)
out.chmod(0o700)
print(out,len(s))
