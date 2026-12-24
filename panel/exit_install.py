"""Remote bootstrap for a verified SSH server. Ignore existing profiles and allocate a fresh slot."""
import base64,ipaddress,json,os,subprocess,sys,tempfile,time,types
from pathlib import Path
def check_ipv6(q):
    # Diagnostic only. This path runs without root and before sending tunnel keys or binaries.
    def read(*args):
        return subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=6,
                              env=dict(os.environ,LC_ALL='C'))
    def public(value):
        address=ipaddress.IPv6Address(value)
        return address.is_global and not address.scope_id and address in ipaddress.ip_network('2000::/3')
    try:
        peer=q['peer6']
        if not public(peer):return 'no_ingress'
        interfaces=read('ip','-j','-6','addr','show','scope','global')
        if interfaces.returncode:return 'check_failed'
        addresses=set()
        failed=waiting=False
        for link in json.loads(interfaces.stdout):
            for addr in link.get('addr_info',[]):
                if addr.get('family')!='inet6' or not public(addr['local']):continue
                if addr.get('dadfailed'):failed=True
                elif addr.get('tentative'):waiting=True
                elif not addr.get('deprecated'):addresses.add((link['ifname'],addr['local']))
        if not addresses:return 'duplicate' if failed else 'tentative' if waiting else 'no_address'
        route=read('ip','-j','-6','route','get',peer)
        if route.returncode:
            if 'Network is unreachable' not in route.stderr:return 'no_route'
            defaults=read('ip','-j','-6','route','show','table','all','default')
            if defaults.returncode or json.loads(defaults.stdout):return 'no_route'
            return 'missing_gateway'
        path=json.loads(route.stdout)[0]
        src=path.get('prefsrc')
        if (path.get('dev'),src) not in addresses:return 'invalid_source'
        # A live SSH connection between these exact IPv6 addresses already proves reachability.
        ssh=os.environ.get('SSH_CONNECTION','').split()
        if len(ssh)==4 and (ssh[0],ssh[2])==(peer,src):return 'ok'
        try:
            if read('ping','-6','-n','-I',src,'-c','2','-W','2',peer).returncode:return 'no_reply'
        except FileNotFoundError:return 'no_ping'
        return 'ok'
    except (OSError,subprocess.SubprocessError,ValueError,KeyError,IndexError,TypeError):return 'check_failed'

def boot(q):
    if q.get("diagnose"):
        status=check_ipv6(q)
        if not q.get('addresses') or status not in ('ok','no_ping','no_reply'):return dict(status=status)
        def source(family,address):
            raw=subprocess.check_output(['ip','-j',family,'route','get',address],timeout=5)
            return str(ipaddress.ip_address(json.loads(raw)[0]['prefsrc']))
        return dict(status=status,v4=source('-4','1.1.1.1'),v6=source('-6',q['peer6']))
    os.umask(0o077)
    R=types.ModuleType('relay')
    sys.modules['relay']=R
    exec(q['relay'],R.__dict__)
    E=types.ModuleType('exit_profile')
    exec(q['profile'],E.__dict__)
    if 'repair' in q:
        import select
        sys.modules['exit_profile']=E
        M=types.ModuleType('reverse_exit')
        exec(q['repair'],M.__dict__)
        def request(pub,used,*,stage,**fields):
            if stage=='ports':return q
            if stage=='cancel_ports':return {}
            E.require(stage=='repair','Stage')
            print(json.dumps(dict(ready=True,pub=pub,**fields)),flush=True)
            if not select.select([sys.stdin],[],[],75)[0]:raise TimeoutError()
            return json.loads(sys.stdin.readline(1024))
        with E.lock():
            try:
                return M.repair(M.address(q['gateway']),M.address(q['exit']),q['n'],q['owner'],
                                q['profile'].encode(),request,lambda slot:print('MP-RETRY',slot,flush=True))
            except RuntimeError as e:
                if str(e) in (E.NO_SLOT,E.NO_PAIR,E.PORT_TIMEOUT):return dict(noPair=True)
                if str(e)==E.ALREADY_UP:return dict(tunnelUp=True)
                return dict(repairFailed=True)
    if 'move' in q:
        sys.modules['exit_profile']=E
        M=types.ModuleType('reverse_exit')
        exec(q['move'],M.__dict__)
        with E.lock():
            M.move(M.address(q['gateway']),q['n'],q['transport'],q['peer'],q['owner'],q.get('pair'),
                   verified_exit=M.address(q['exit']),profile=q['profile'].encode())
        return dict(moved=True)
    with E.lock(), tempfile.TemporaryDirectory() as tmp:
        started=time.monotonic()
        E.deps()
        used=E.unavailable()
        proof={}
        if 'peer4' in q:
            # Do not send probes to any third party or probe from another address.
            source=R.route('-4',q['peer4'])[1]
            E.require(source==q['host'],'SSH address mismatch')
            # One fixed progress line travels over SSH even if *all* UDP
            # traffic is lost. The regular installer result remains JSON.
            def progress(slot):print('MP-RETRY',slot,flush=True)
            try:n,receipt=E.choose_pair(source,q['peer4'],q,used,progress,timeout=300-(time.monotonic()-started))
            except RuntimeError as e:
                if str(e) in (E.NO_PAIR,E.NO_SLOT,E.PORT_TIMEOUT):return dict(error=str(e))
                raise
            proof['proof']=receipt
        else:n=next(i for i in q['slots'] if i not in used)
        c=E.config(n,'reverse4',q['peer4']) if 'peer4' in q else E.config(n,'ssh6',q['peer6'])
        E.require(q['host'] and q['host'] in (c['v4'],c.get('v6')),'SSH address mismatch')
        if 'expected' in q:E.require(q['expected']==[c['v4'],c['v6']],'Address changed')
        files={'relay.py':q['relay'].encode(),'exit_profile.py':q['profile'].encode()}
        for name,h in R.HASH.items():
            binary=base64.b64decode(q['bin'][name])
            E.require(R.hashof(binary)==h,'Bad binary')
            R.put(Path(tmp)/name,binary,0o755)
            files[name]=binary
        sk,pk=E.keypair(Path(tmp))
        E.install(n,c,sk,q['peerkey'],q['shared'],files)
        return dict(n=n,v4=c['v4'],v6=c.get('v6'),pub=pk,**proof)
if 'payload' in globals():
    try:print(json.dumps(boot(payload)))
    except Exception:
        print('ERROR')
        sys.exit(1)
