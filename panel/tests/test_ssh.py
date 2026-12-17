"""Authentication/packaging test with a disposable loopback-only peer. No shell execution."""
import sys, json, socket, threading, secrets, hashlib, base64
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import sshops as S, relay
P=S.paramiko
key=P.RSAKey.generate(2048)
password=secrets.token_urlsafe(32)
authenticated=[]
class Mock(P.ServerInterface):
    def get_allowed_auths(self,user):return 'password'
    def check_auth_password(self,user,p):
        authenticated.append(True)
        return P.AUTH_SUCCESSFUL if (user=='root' and secrets.compare_digest(p,password)) else P.AUTH_FAILED
    def check_channel_request(self,kind,chanid):
        return P.OPEN_SUCCEEDED if kind=='session' else P.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    def check_channel_exec_request(self,channel,cmd):
        return cmd.startswith(b'python3 -c ') and password.encode() not in cmd
def accept(sock):
    for attempt in range(3):
        with sock.accept()[0] as s, P.Transport(s) as t:
            t.add_server_key(key)
            try: t.start_server(server=Mock())
            except (EOFError,ConnectionError,P.SSHException):
                if attempt<2: continue
                raise
            chan=t.accept(6)
            if not chan: continue
            data=json.load(chan.makefile('rb'))
            assert password not in json.dumps(data)
            assert all(hashlib.sha256(base64.b64decode(data['bin'][n])).hexdigest()==h for n,h in relay.HASH.items())
            assert 'E.install' in data['bootstrap'] and 'def install(' in data['profile']
            chan.sendall(b'{"ok": true}\n')
            chan.send_exit_status(0);chan.shutdown_write();chan.close()
with socket.socket() as s:
    s.bind(('127.0.0.1',0));s.listen()
    thr=threading.Thread(target=accept,args=(s,),daemon=True);thr.start()
    req={'host':'127.0.0.1','port':s.getsockname()[1],'op':'fingerprint'}
    fp=S.connect(req)['fingerprint']
    req.update(op='add',fingerprint='mismatch',user='root',password=password,payload={})
    assert 'error' in S.connect(dict(req)) and not authenticated
    req.update(fingerprint=fp)
    assert S.connect(req)['ok'] and len(authenticated)==1
    thr.join(3)
print('PASS isolated SSH, key mismatch rejects before login, correct key transfers pinned installer only')
