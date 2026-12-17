"""Remote bootstrap for a verified SSH server. Ignore existing profiles and allocate a fresh slot."""
import base64,json,os,sys,tempfile,types
from pathlib import Path
def boot(q):
    os.umask(0o077)
    R=types.ModuleType('relay')
    sys.modules['relay']=R
    exec(q['relay'],R.__dict__)
    E=types.ModuleType('exit_profile')
    exec(q['profile'],E.__dict__)
    if 'move' in q:
        sys.modules['exit_profile']=E
        M=types.ModuleType('reverse_exit')
        exec(q['move'],M.__dict__)
        with E.lock():
            M.move(M.address(q['gateway']),q['n'],q['transport'],q['peer'],q['owner'],verified_exit=M.address(q['exit']))
        return dict(moved=True)
    with E.lock(), tempfile.TemporaryDirectory() as tmp:
        E.deps()
        used=E.unavailable()
        n=next(i for i in q['slots'] if i not in used)
        c=E.config(n,'ssh6',q['peer6'])
        E.require(q['host'] in (c['v4'],c['v6']),'SSH address mismatch')
        files={'relay.py':q['relay'].encode(),'exit_profile.py':q['profile'].encode()}
        for name,h in R.HASH.items():
            binary=base64.b64decode(q['bin'][name])
            E.require(R.hashof(binary)==h,'Bad binary')
            R.put(Path(tmp)/name,binary,0o755)
            files[name]=binary
        sk,pk=E.keypair(Path(tmp))
        E.install(n,c,sk,q['peerkey'],q['shared'],files)
        return dict(n=n,v4=c['v4'],v6=c['v6'],pub=pk)
try:print(json.dumps(boot(payload)))
except Exception:
    print('ERROR')
    sys.exit(1)
