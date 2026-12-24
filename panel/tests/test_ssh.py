"""Authentication/packaging test with a disposable loopback-only peer. No shell execution."""
import sys, json, socket, threading, secrets, hashlib, base64
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import sshops as S, relay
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
    for attempt in range(7):
        with sock.accept()[0] as s, P.Transport(s) as t:
            t.add_server_key(key)
            try: t.start_server(server=Mock())
            except (EOFError,ConnectionError,P.SSHException):
                if attempt<2: continue
                raise
            chan=t.accept(6)
            if not chan: continue
            data=json.load(chan.makefile('rb'))
            assert all(x not in json.dumps(data) for x in (password,phrase,text.splitlines()[1]))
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
            chan.sendall(b'{"ok": true}\n')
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
    assert via(dict(req,payload={'peer4':'192.0.2.1'}))['ok']
    req.update(op='check',password=text,keyPass=phrase)
    assert via(dict(req))==dict(kind='key') and authenticated[-1]=='key'
    req.update(op='move',payload={'n':1})
    assert S.connect(dict(req))==dict(kind='key',moved=True)
    thr.join(3)
print('PASS SSH via connected socket, reverse4, password, RSA, ECDSA, encrypted Ed25519, pin, no key fallback, test-only login, move payload')
