"""Resolve the exact upstream x86_64 executables. Never run downloaded material before checking it."""
import io,hashlib,json,os,subprocess as sp,tarfile,time,sys
import urllib.request as http
from pathlib import Path
import relay as R

REPO='amneziavpn/amneziawg-go'
BLOBS={
 'awg':('e8785e1724652a12d28b640dd4e07defed114518a532263e619220da79346f92','usr/bin/awg'),
 'amneziawg-go':('3254a05250905232524f9cd912f8851622f6cdffb536cce5d70102a6d6ea041c','usr/bin/amneziawg-go'),
 'musl':('24b7b3efa92247796f4cfecaf8d08f6a0bdead13aae9c2cf2f04a042bebb9647','lib/ld-musl-x86_64.so.1')}
ALPINE='https://dl-cdn.alpinelinux.org/alpine/v3.19/main/x86_64/musl-1.2.4_git20230717-r6.apk'
def get(url,token=None):
    request=http.Request(url)
    if token:request.add_unredirected_header('Authorization','Bearer '+token)
    for i in range(3):
        try:
            with http.urlopen(request,timeout=35) as r:
                if not r.geturl().startswith('https://'):raise ValueError('HTTPS required')
                return r.read(10*1024*1024)
        except OSError:
            if i==2:raise
            time.sleep(1+i)
def source(name,token):
    digest,filename=BLOBS[name]
    data=get(ALPINE if name=='musl' else 'https://registry-1.docker.io/v2/'+REPO+'/blobs/sha256:'+digest,None if name=='musl' else token)
    if R.hashof(data)!=digest:raise ValueError('Upstream layer checksum: '+name)
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:*',ignore_zeros=True) as archive:
        part=archive.getmember(filename)
        if not part.isfile():raise ValueError('Invalid file')
        return archive.extractfile(part).read()
def ensure(destination,local=True,container=None):
    destination.mkdir(mode=0o755,parents=True,exist_ok=True)
    token=None
    for name,digest in R.HASH.items():
        target=destination/name
        if target.is_symlink():raise ValueError('Unexpected link')
        data=target.read_bytes() if target.exists() else b''
        if R.hashof(data)!=digest and local:
            installed=Path('/opt/myproxy-panel/bin')/name
            if installed.is_file():data=installed.read_bytes()
            if R.hashof(data)!=digest and container:
                try:
                    data=sp.check_output(['docker','exec',container,'cat','/'+BLOBS[name][1]],stderr=sp.DEVNULL,timeout=15)
                except (OSError,sp.SubprocessError):data=b''
        if R.hashof(data)!=digest:
            if name!='musl' and not token:
                token=json.loads(get('https://auth.docker.io/token?service=registry.docker.io&scope=repository:'+REPO+':pull'))['token']
            data=source(name,token)
        if R.hashof(data)!=digest:raise ValueError('Binary checksum: '+name)
        R.put(target,data,0o755)
if __name__=='__main__':
    ensure(Path('bin'),container=json.loads(Path(sys.argv[1]).read_text())['name'] if len(sys.argv)>1 else None)
    print('PASS AmneziaWG, awg and musl SHA256')
