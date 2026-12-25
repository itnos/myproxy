"""Authentication/packaging test with a disposable loopback-only peer. No shell execution."""
import sys, json, socket, threading, secrets, hashlib, base64
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import sshops as S, relay, exit_profile as E, control as C
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa,ec
from cryptography.hazmat.primitives import serialization as ser
P=S.paramiko
key=P.RSAKey.generate(2048)
password=secrets.token_urlsafe(32)
authenticated=[]
def encode(private,phrase=None,fmt=ser.PrivateFormat.OpenSSH):
    alg=ser.BestAvailableEncryption(phrase.encode()) if phrase else ser.NoEncryption()
    return private.private_bytes(ser.Encoding.PEM,fmt,alg).decode()
identity=ed25519.Ed25519PrivateKey.generate()
phrase=secrets.token_hex(16)
text=encode(identity,phrase)
pub=identity.public_key().public_bytes(ser.Encoding.OpenSSH,ser.PublicFormat.OpenSSH).decode()
for private,kind in ((rsa.generate_private_key(public_exponent=65537,key_size=2048),'ssh-rsa'),
                     (ec.generate_private_key(ec.SECP256R1()),'ecdsa-sha2-nistp256'),(identity,'ssh-ed25519')):
    for fmt in (ser.PrivateFormat.PKCS8,ser.PrivateFormat.OpenSSH):
        assert S.private_key(encode(private,fmt=fmt),'').get_name()==kind
for raw,p in ((text,''),(text,'bad'),(pub,''),(text.splitlines()[0],'')):
    try:S.authenticate(None,dict(password=raw,keyPass=p))
    except S.BadKey:pass
    else:raise AssertionError('Bad key accepted')
class Mock(P.ServerInterface):
    def get_allowed_auths(self,user):return 'password,publickey'
    def check_auth_publickey(self,user,k):
        authenticated.append('key')
        return P.AUTH_SUCCESSFUL if user=='root' and k.get_base64()==pub.split()[1] else P.AUTH_FAILED
    def check_auth_password(self,user,p):
        authenticated.append(True)
        return P.AUTH_SUCCESSFUL if (user=='root' and secrets.compare_digest(p,password)) else P.AUTH_FAILED
    def check_channel_request(self,kind,chanid):
        return P.OPEN_SUCCEEDED if kind=='session' else P.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    def check_channel_exec_request(self,channel,cmd):
        return cmd.startswith(b'python3 -IB -c ') and password.encode() not in cmd
def accept(sock):
    for attempt in range(12):
        with sock.accept()[0] as s, P.Transport(s) as t:
            t.add_server_key(key)
            try: t.start_server(server=Mock())
            except (EOFError,ConnectionError,P.SSHException):
                if attempt<2: continue
                raise
            chan=t.accept(6)
            if not chan: continue
            wire=chan.makefile('rb')
            data=json.loads(wire.readline())
            assert all(x not in json.dumps(data) for x in (password,phrase,text.splitlines()[1]))
            if 'repair' in data:
                assert 'bin' not in data and 'def repair(' in data['repair']
                if data.get('fixtureError'):
                    error=data['fixtureError']=='error'
                    chan.sendall(b'ERROR\n' if error else b'{"tunnelUp":true}\n')
                    chan.send_exit_status(int(error));chan.shutdown_write();chan.close()
                    t.join(3)
                    continue
                slot,proof=E.choose_pair(data['host'],data['gateway'],data,[])
                chan.sendall(json.dumps(dict(ready=True,slot=slot,proof=proof,pub='peer')).encode()+b'\n')
                confirmation=json.loads(wire.readline())
                assert confirmation==dict(applied=True,slot=48)
                chan.sendall(json.dumps(confirmation).encode())
                chan.send_exit_status(0);chan.shutdown_write();chan.close()
                t.join(3)
                continue
            if data.get('diagnose'):
                assert set(data)=={'bootstrap','diagnose','peer6','addresses'} and data['addresses'] is True
                assert 'def check_ipv6(' in data['bootstrap'] and 'def repair(' not in data['bootstrap']
                blocked=data['peer6']=='2606:4700:4700::2'
                pair=['127.0.0.1','2606:4700:4700::1234']
                chan.sendall(json.dumps(dict(status='missing_gateway' if blocked else 'ok',v4=pair[0],v6=pair[1])).encode())
                chan.send_exit_status(0);chan.shutdown_write();chan.close()
                chan=t.accept(5)
                if blocked:
                    assert chan is None
                    continue
                assert chan is not None
                data=json.load(chan.makefile('rb'))
                assert data['expected']==pair and 'occupied' not in data
                assert all(x not in json.dumps(data) for x in (password,phrase,text.splitlines()[1]))
            if 'move' in data:
                assert 'def move(' in data['move'] and 'bin' not in data
                chan.sendall(b'{"moved":true}\n')
                chan.send_exit_status(0);chan.shutdown_write();chan.close()
                t.join(3)
                continue
            assert all(hashlib.sha256(base64.b64decode(data['bin'][n])).hexdigest()==h for n,h in relay.HASH.items())
            assert 'E.install' in data['bootstrap'] and 'def install(' in data['profile']
            answer=dict(ok=True)
            if 'peer4' in data:
                assert data['host']==data['peer4']=='127.0.0.1'
                def progress(slot):
                    chan.sendall(b'MP-RE')
                    chan.sendall(('TRY '+str(slot)+'\n').encode())
                n,proof=E.choose_pair(data['host'],data['peer4'],data,[],progress)
                assert n==48
                answer.update(n=n,proof=proof)
            chan.sendall(json.dumps(answer).encode())
            chan.send_exit_status(0);chan.shutdown_write();chan.close()
            t.join(3)
with socket.socket() as s:
    s.bind(('127.0.0.1',0));s.listen()
    thr=threading.Thread(target=accept,args=(s,),daemon=True);thr.start()
    req={'host':'127.0.0.1','port':s.getsockname()[1],'op':'fingerprint'}
    def via(req):
        with socket.create_connection((req['host'],req['port']),timeout=5) as stream, \
             patch.object(socket,'create_connection',side_effect=AssertionError('direct fallback')):
            return S.connect(req,stream)
    fp=via(req)['fingerprint']
    req.update(op='add',fingerprint='mismatch',user='root',password=password,payload={'peer6':'2606:4700:4700::1'})
    assert 'error' in via(dict(req)) and not authenticated
    req.update(fingerprint=fp,occupied=['9.9.9.9'])
    assert S.connect(dict(req))['ok'] and len(authenticated)==1
    assert S.connect(dict(req,password=password,payload={'peer6':'2606:4700:4700::2'},allowUnverified=True))=={'ipv6':'missing_gateway'}
    reply=E.PortOffer._reply
    # The first eligible relay cannot connect. The second supplies a real
    # SSH stream. The UDP handshake must still happen between the two peers.
    order=[]
    st=dict(dnsOrder=[1,2,3,4],nodes={'1':dict(name='off',disabled=True),
            '2':dict(name='self'),'3':dict(name='offline'),'4':dict(name='fallback')})
    def dial(state,n,host,port,timeout):
        order.append(n)
        if n==3:raise TimeoutError()
        assert n==4 and host=='127.0.0.1'
        return socket.create_connection((host,port),timeout=timeout)
    def attempt(request,stream=None):
        if stream is None:
            order.append('direct')
            with patch.object(socket,'create_connection',side_effect=TimeoutError()):
                return S.connect(request)
        with patch.object(socket,'create_connection',side_effect=AssertionError('direct SSH fallback')):
            return S.connect(request,stream)
    with patch.object(S,'log_ports') as report,patch.object(E.PortOffer,'_reply',
            lambda o,n,s,r:None if n==8 else reply(o,n,s,r)),patch.object(C.N,'settings',return_value=st), \
            patch.object(C,'service_socket',side_effect=dial),patch.object(C,'ssh_attempt',side_effect=attempt):
        result=C.user_ssh(dict(req,via='direct-auto',exclude=[2],payload={'peer4':'127.0.0.1','slots':[8,48]}))
        report.assert_called_once_with(E.retry_message(8))
        assert order==['direct',3,4] and result['viaName']=='fallback'
    assert result['ok'] and result['n']==48 and 'proof' not in result
    req.update(op='check',password=text,keyPass=phrase)
    # A pre-existing SSH login can be pinned to IPv6. The automatic path
    # must still use the same key on this VPS's IPv4 via a connected socket.
    order.clear()
    with patch.object(C.N,'settings',return_value=st),patch.object(C,'service_socket',side_effect=dial), \
            patch.object(C,'ssh_attempt',side_effect=attempt):
        result=C.user_ssh(dict(req,host='::1',exclude=[2]),saved_ipv4='127.0.0.1')
        assert result==dict(kind='key',viaName='fallback') and authenticated[-1]=='key'
        assert order==['direct',3,4]
        for mode,expected in [('auto',[3,4]),([4],[4])]:
            order.clear()
            result=C.user_ssh(dict(req,host='::1',via=mode,exclude=[2]),saved_ipv4='127.0.0.1')
            assert result==dict(kind='key',viaName='fallback') and order==expected
    req.update(op='move',payload={'n':1})
    assert S.connect(dict(req))==dict(kind='key',moved=True)
    offer=E.PortOffer('127.0.0.1','127.0.0.1',[48],90)
    try:
        def approve(packet):
            assert packet['pub']=='peer' and offer.confirmed(packet['slot'],packet['proof'])
            return dict(applied=True,slot=packet['slot'])
        repair=dict(req,op='repair',payload=dict(gateway='127.0.0.1',**offer.params()))
        result=C.repair_worker([sys.executable,'-B',str(S.here/'sshops.py')],dict(cwd=str(S.here)),repair,approve)
        assert result==dict(kind='key',ok=True)
    finally:offer.close()
    for state,reason in (('error','Связь по SSH установлена'),('up','Туннель уже отвечает')):
        result=S.connect(dict(req,op='repair',payload=dict(fixtureError=state)))
        assert reason in result['error'] and 'Нет связи по SSH' not in result['error']
    thr.join(3)
    assert not thr.is_alive()
print('PASS SSH via connected socket, reverse4, password, RSA, ECDSA, encrypted Ed25519, pin, no key fallback, test-only login, move payload')

# Local full-access verification. A disposable server acknowledges only the
# fixed privilege check, never a user-supplied command. No shell is started.
prefixes=('','ssh-','ecdsa-','sk-','ssh-home ','ecdsa-home ','sk-home ')
class AdminHost(Mock):
    def __init__(self):
        self.commands=[]
        self.received=threading.Event()
    def check_auth_password(self,user,p):
        authenticated.append('password')
        return P.AUTH_SUCCESSFUL if user in ('root','operator') and any(
            secrets.compare_digest(p,prefix+password) for prefix in prefixes) else P.AUTH_FAILED
    def check_auth_publickey(self,user,k):
        authenticated.append('key')
        return P.AUTH_SUCCESSFUL if user=='root' and k.get_base64() in admin_keys else P.AUTH_FAILED
    def check_channel_exec_request(self,channel,cmd):
        self.commands.append(cmd)
        self.received.set()
        return True

def verify_login(user='root',credential=password,kind='password',allowed=True,pin=fp):
    host=AdminHost()
    def listen(sock):
        with sock.accept()[0] as stream,P.Transport(stream) as tr:
            tr.add_server_key(key)
            try:tr.start_server(server=host)
            except (P.SSHException,EOFError,ConnectionError):return
            ch=tr.accept(4)
            if not ch or not host.received.wait(4):return
            if allowed:ch.sendall(b'0\n')
            ch.send_exit_status(0 if allowed else 1)
            ch.shutdown_write()
            tr.join(3)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));sock.listen()
        t=threading.Thread(target=listen,args=(sock,),daemon=True)
        t.start()
        try:
            result=S.connect(dict(op='verify_admin',host='127.0.0.1',port=sock.getsockname()[1],
                                  user=user,kind=kind,password=credential,hostPins=[pin]))
        finally:
            t.join(5)
            assert not t.is_alive()
    return result,host.commands

admin_rsa=rsa.generate_private_key(public_exponent=65537,key_size=3072)
unsupported=ec.generate_private_key(ec.SECP256R1())
ec_pub=unsupported.public_key().public_bytes(ser.Encoding.OpenSSH,ser.PublicFormat.OpenSSH).decode()
sk_name='sk-ssh-ed25519@openssh.com'
sk_blob=P.Message()
sk_blob.add_string(sk_name)
sk_blob.add_string(identity.public_key().public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw))
sk_blob.add_string('ssh:')
sk_pub=sk_name+' '+base64.b64encode(sk_blob.asbytes()).decode()
admin_keys={k.public_key().public_bytes(ser.Encoding.OpenSSH,ser.PublicFormat.OpenSSH).decode().split()[1]
            for k in (identity,admin_rsa)}
authenticated.clear()
denied,commands=verify_login(pin='SHA256:wrong-host')
assert 'error' in denied and not authenticated and not commands
for credential,kind,failure in (('wrong','password',P.AuthenticationException),
                                (encode(admin_rsa),'key',S.BadKey),
                                (encode(admin_rsa,phrase,ser.PrivateFormat.TraditionalOpenSSL),'key',S.BadKey),
                                (encode(unsupported),'key',S.BadKey),
                                (encode(unsupported,fmt=ser.PrivateFormat.PKCS8),'key',S.BadKey),
                                (sk_pub,'password',S.BadKey),(ec_pub,'password',S.BadKey),
                                (text,'key',S.BadKey),(pub,'key',S.BadKey),(pub,'password',S.BadKey)):
    try:verify_login(credential=credential,kind=kind)
    except failure:pass
    else:raise AssertionError('Unexpected admin verification')
assert authenticated==['password']
for prefix in prefixes:
    assert verify_login(credential=prefix+password)==({'adminVerified':True},[b'/usr/bin/id -u'])
    assert authenticated[-1]=='password'
for private,fmt in ((identity,ser.PrivateFormat.OpenSSH),(admin_rsa,ser.PrivateFormat.TraditionalOpenSSL),
                    (identity,ser.PrivateFormat.PKCS8),(admin_rsa,ser.PrivateFormat.PKCS8)):
    assert verify_login(credential=encode(private,fmt=fmt),kind='key')==({'adminVerified':True},[b'/usr/bin/id -u'])
assert authenticated[-1]=='key'
sudo=[b"/usr/bin/sudo -n -- /bin/sh -c '/usr/bin/id -u'"]
assert verify_login(user='operator')==({'adminVerified':True},sudo)
denied,commands=verify_login(user='operator',allowed=False)
assert 'error' in denied and commands==sudo
print('PASS admin SSH host pin, password, private key, rejected credentials, privilege check and denied sudo')
