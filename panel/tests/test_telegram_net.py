"""Offline Linux integration. Run under unshare -mn inside a disposable --network=none container."""
import json,os,subprocess,sys,tempfile,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import control as C,network as N
from network import cmd

assert __debug__ and os.readlink('/proc/self/ns/net')!=os.readlink('/proc/1/ns/net')
assert not cmd('ip','route','show','default')
assert all(x['ifname']=='lo' or x['operstate']=='DOWN' for x in json.loads(cmd('ip','-j','link')))

# A working fake Bot API also listens on the entry server's default route.
# Any fallback to a system resolver or unbound HTTPS request is a failure.
responder=r"""
import http.server,json,socket,ssl,sys,threading
from pathlib import Path
base=Path(sys.argv[1])
tag=sys.argv[2]
def log(name):
    with (base/'seen').open('a') as f:f.write(name+tag+'\n')
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('1.1.1.1',53))
def dns():
    while True:
        msg,peer=s.recvfrom(4096)
        log('dns')
        if msg[12:]!=b'\x03api\x08telegram\x03org\0\0\1\0\1':continue
        s.sendto(msg[:2]+bytes.fromhex('81800001000100000000')+msg[12:]+
                 bytes.fromhex('c00c000100010000003c0004')+socket.inet_aton('8.8.4.4'),peer)
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.headers['Host']=='api.telegram.org'
        assert self.path=='/bot123456:'+'z'*35+'/sendMessage'
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert body['chat_id']=='-100031' and body['text']=='Проверка'
        log('post')
        code=503 if tag=='1' else 200
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(dict(ok=code==200,result=dict(message_id=19))).encode())
    def log_message(self,*args):pass
server=http.server.HTTPServer(('8.8.4.4',443),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(base/'cert.pem',base/'key.pem')
server.socket=ctx.wrap_socket(server.socket,server_side=True)
threading.Thread(target=dns,daemon=True).start()
print('ready',flush=True)
server.serve_forever()
"""
children=[]
def start(*args):
    p=subprocess.Popen(args,stdout=subprocess.PIPE,text=True)
    children.append(p)
    return p

def create(n,root):
    child=start('unshare','-n','sleep','120')
    for _ in range(80):
        if os.readlink('/proc/'+str(child.pid)+'/ns/net')!=os.readlink('/proc/self/ns/net'):break
        time.sleep(.025)
    ns=['nsenter','-t',str(child.pid),'-n']
    dev=N.ifname(n)
    cmd('ip','link','add',dev,'type','veth','peer','name','peer')
    cmd('ip','link','set','peer','netns',child.pid)
    for prefix,name,addr in [([],dev,N.src(n)),(ns,'peer',N.other(n))]:
        cmd(*prefix,'ip','addr','add',addr+'/30','dev',name)
        cmd(*prefix,'ip','link','set',name,'up')
        cmd(*prefix,'sysctl','-qw','net.ipv4.conf.'+name+'.rp_filter=2')
    cmd(*ns,'ip','link','set','lo','up')
    for addr in ('1.1.1.1','8.8.4.4'):cmd(*ns,'ip','addr','add',addr+'/32','dev','lo')
    if n==3:cmd('ip','route','add','default','via',N.other(n),'dev',dev)
    else:
        N.host_policy(n)
        cmd('ip','route','add','default','via',N.other(n),'dev',dev,'table',49000+n)
    p=start(*ns,sys.executable,'-u','-c',responder,root,str(n))
    assert p.stdout.readline().strip()=='ready'

try:
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=api.telegram.org',
            '-addext','subjectAltName=DNS:api.telegram.org','-days','1','-keyout',root/'key.pem','-out',root/'cert.pem')
        for n in (1,2,3):create(n,root)
        st=dict(nodes={str(i):dict(name='Server '+str(i)) for i in (1,2,4)})
        def send(*via):
            item=dict(chat='-100031',token='123456:'+'z'*35,via=list(via))
            return C.telegram_send(st,item,'Проверка',lambda:True)
        assert send(2)['error']==C.TG_NETWORK # Untrusted certificate, no POST
        os.environ['SSL_CERT_FILE']=str(root/'cert.pem')
        assert send(4,1,2)['server']=='Server 2' # Missing device, then 503, then success
        assert send(1,4)['error']==C.TG_NETWORK
        assert (root/'seen').read_text().splitlines()==['dns2','dns1','post1','dns2','post2','dns1','post1']
        print('PASS Telegram DNS + TLS, certificate validation, 503 failover, zero requests on the entry route')
finally:
    for p in reversed(children):
        p.terminate()
        p.wait(timeout=5)
