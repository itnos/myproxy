"""Offline Linux integration test in a disposable container with no network.

Run with unshare --mount --net --propagation private and the pinned sing-box
in /usr/local/bin. Synthetic accounts only. The HTTP and UDP servers exist in
a child namespace and report which way the packets came in.
"""
import base64,json,os,secrets,subprocess,sys,tempfile,time,uuid
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N,exit_profile as E,transfer as T
from network import cmd

def nsid(pid,kind='net'):
    return os.readlink(f'/proc/{pid}/ns/{kind}')

def offline(ns):
    links=json.loads(cmd(*ns,'ip','-j','link'))
    return all(v['ifname']=='lo' or v['operstate']=='DOWN' for v in links) and not cmd(*ns,'ip','route')

if not __debug__ or any(nsid('self',kind)==nsid(1,kind) for kind in ('net','mnt')) or not offline([]):
    raise SystemExit('Disposable container and unshare --mount --net --propagation private required.')
cmd('mount','--make-rprivate','/')
cmd('mount','-t','sysfs','-o','ro,nosuid,nodev,noexec','sysfs','/sys')
children=[]
N.B=Path('/usr/local/bin')
n=6
target='8.8.8.8'
remote='9.9.9.2'
local='9.9.9.1'

def child():
    p=subprocess.Popen(['unshare','-n','sleep','120'])
    children.append(p)
    for _ in range(80):
        if nsid(p.pid)!=nsid('self'):break
        time.sleep(.02)
    prefix=['nsenter','-t',str(p.pid),'-n']
    assert nsid(p.pid) not in (nsid('self'),nsid(1)) and offline(prefix)
    cmd(*prefix,'ip','link','set','lo','up')
    return prefix

def responder(wan):
    python="""import socket,threading,http.server,sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.client_address[0].encode())
    def log_message(self,*args):pass
def udp(s):
    while True:
        data,addr=s.recvfrom(1024)
        s.sendto(addr[0].encode(),addr)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind((sys.argv[1],8899))
threading.Thread(target=udp,args=(s,),daemon=True).start()
server=http.server.ThreadingHTTPServer((sys.argv[1],80),Handler)
print('ready',flush=True)
server.serve_forever()"""
    p=subprocess.Popen(wan+['python3','-u','-c',python,target],stdout=subprocess.PIPE,text=True)
    children.append(p)
    assert p.stdout.readline().strip()=='ready'

def probe(prefix,source,want):
    got=cmd(*prefix,'curl','-q','--noproxy','*','-4fsS','--max-time','2','--interface',source,
            'http://'+target+'/',soft=True)
    assert got==want,('TCP',source,got,want)
    got=cmd(*prefix,'python3','-c',"""import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind((sys.argv[1],0))
s.settimeout(2)
try:
    s.sendto(b'ping',(sys.argv[2],8899))
    print(s.recv(1024).decode())
except OSError:pass""",source,target)
    assert (got or None)==want,('UDP',source,got,want)

def start_server(wan,options):
    inp=dict(options,listen=remote,listen_port=8443)
    raw=json.dumps(dict(log=dict(disabled=True),inbounds=[inp],outbounds=[dict(type='direct',tag='exit')]))
    exe=N.domain_binary()
    cmd(*wan,exe,'check','-c','stdin',data=raw,masked=True)
    p=subprocess.Popen(wan+[exe,'run','-c','stdin'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    children.append(p)
    p.stdin.write(raw.encode())
    p.stdin.close()
    for _ in range(80):
        assert p.poll() is None
        if ':8443' in cmd(*wan,'ss','-lnt'):break
        time.sleep(.05)
    else:raise AssertionError('Test server did not start')
    return p

def direct_packets(wan):
    rules=json.loads(cmd(*wan,'nft','-j','list','chain','inet','witness','arrival'))['nftables']
    result=[expr['counter']['packets'] for row in rules for expr in row.get('rule',{}).get('expr',[]) if 'counter' in expr]
    assert len(result)==1
    return result[0]

def subscription(wan,crt,key,raw):
    python="""import http.server,ssl,sys
raw=sys.stdin.buffer.read()
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=='/start':
            self.send_response(302)
            self.send_header('Location','/test')
        elif self.path=='/test':
            self.send_response(200)
            self.send_header('Content-Length',str(len(raw)))
        else:
            self.send_response(404)
        self.end_headers()
        if self.path=='/test':self.wfile.write(raw)
    def log_message(self,*args):pass
server=http.server.HTTPServer((sys.argv[1],443),Handler)
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(sys.argv[2],sys.argv[3])
server.socket=tls.wrap_socket(server.socket,server_side=True)
print('ready',flush=True)
server.serve_forever()"""
    p=subprocess.Popen(wan+['python3','-u','-c',python,remote,crt,key],stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE,text=True)
    children.append(p)
    p.stdin.write(raw)
    p.stdin.close()
    assert p.stdout.readline().strip()=='ready'
    return 'https://'+remote+'/start'

def run(folder):
    N.ROOT=folder
    N.CONF=folder/'routes.json'
    N.save(dict(nodes={}))
    cmd('ip','link','set','lo','up')
    cmd('sysctl','-qw','net.ipv4.ip_forward=1','net.ipv4.conf.all.rp_filter=0')
    wan=child()
    ns=child()
    cmd('ip','link','add','wan0','type','veth','peer','name','outside')
    cmd('ip','link','set','outside','netns',wan[2])
    for prefix,dev,addr in (([],'wan0',local),(wan,'outside',remote)):
        cmd(*prefix,'ip','addr','add',addr+'/30','dev',dev)
        cmd(*prefix,'ip','link','set',dev,'up')
    cmd(*wan,'ip','addr','add',target+'/32','dev','lo')
    cmd('ip','route','add','default','via',remote)
    responder(wan)
    # Catch even a packet whose reply cannot return to the private source.
    cmd(*wan,'nft','add','table','inet','witness')
    cmd(*wan,'nft','add','chain','inet','witness','arrival','{ type filter hook input priority -70; policy accept; }')
    cmd(*wan,'nft','add','rule','inet','witness','arrival','iifname','outside','ip','daddr',target,'counter')
    assert direct_packets(wan)==0
    probe([],local,local)
    assert direct_packets(wan)>=2
    secret=secrets.token_urlsafe(24)
    options=dict(type='shadowsocks',method='aes-256-gcm',password=secret)
    server=start_server(wan,options)
    user=base64.urlsafe_b64encode(('aes-256-gcm:'+secret).encode()).decode().rstrip('=')
    record,=E.parse_outbounds(f'ss://{user}@{remote}:8443#Test')
    node=dict(ip=remote,uid=record['uid'],imported='xray',subscription=False)
    T.store_outbound(node,record)
    N.start_import(n,node)
    assert N.import_ready(n,node)
    N.attach(n,int(ns[2]),ns)
    before=direct_packets(wan)
    probe(ns,N.stub(n),target)
    probe([],N.src(n),target)
    assert direct_packets(wan)==before
    print('PASS imported Shadowsocks AEAD carries TCP and UDP via veth and bound interface',flush=True)
    paused=dict(nodes={str(n):dict(node,disabled=True)})
    for _ in range(2):N.sync_imports(paused)
    assert not N.import_ready(n,node)
    probe(ns,N.stub(n),None)
    assert direct_packets(wan)==before
    N.sync_imports(dict(nodes={str(n):node}))
    probe(ns,N.stub(n),target)
    assert direct_packets(wan)==before
    print('PASS Xray administrative stop, no automatic restart, resume',flush=True)
    server.terminate()
    server.wait(4)
    probe(ns,N.stub(n),None)
    assert direct_packets(wan)==before
    probe([],local,local)
    print('PASS remote outage blocks proxy traffic while the direct path is available',flush=True)
    N.stop_import(n)
    before=direct_packets(wan)
    probe(ns,N.stub(n),None)
    assert direct_packets(wan)==before
    probe([],local,local)
    print('PASS removed tunnel cannot fall back to main route',flush=True)
    server=start_server(wan,options)
    N.start_import(n,node)
    probe(ns,N.stub(n),target)
    N.detach(n,ns)
    server.terminate()
    server.wait(4)
    print('PASS same imported node recovers after restart',flush=True)
    # Exercise a ProxyGPT-shaped JSON with synthetic VLESS, WS and real TLS.
    # The test CA exists only for subprocesses in this disposable lab.
    domain='exit.example.org'
    crt=str(folder/'test.crt')
    key=str(folder/'test.key')
    cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN='+domain,
        '-addext','subjectAltName=DNS:'+domain+',IP:'+remote,'-keyout',key,'-out',crt,'-days','1')
    os.environ['SSL_CERT_FILE']=crt
    uid=str(uuid.uuid4())
    options=dict(type='vless',users=[dict(uuid=uid)],
                 tls=dict(enabled=True,certificate_path=crt,key_path=key),
                 transport=dict(type='ws',path='/lab'))
    start_server(wan,options)
    item=dict(tag='Synthetic',protocol='vless',settings=dict(vnext=[
        dict(address=remote,port=8443,users=[dict(id=uid,encryption='none')])]),
        streamSettings=dict(network='ws',security='tls',tlsSettings=dict(serverName=domain),
                            wsSettings=dict(path='/lab',host=domain)))
    raw=json.dumps([dict(outbounds=[dict(protocol='freedom'),item,dict(item,tag='proxygpt')])])
    url=subscription(wan,crt,key,raw)
    record,=E.parse_outbounds(E.subscription_text(url))
    node=dict(ip=remote,uid=record['uid'],imported='xray',subscription=True)
    T.store_outbound(node,record,url)
    assert T.open_outbound(node)==(record,url)
    N.start_import(n,node)
    N.attach(n,int(ns[2]),ns)
    before=direct_packets(wan)
    probe(ns,N.stub(n),target)
    assert direct_packets(wan)==before
    N.detach(n,ns)
    print('PASS HTTPS subscription with redirect, VLESS WS+TLS from Xray JSON carries TCP and UDP',flush=True)

try:
    with tempfile.TemporaryDirectory() as tmp:run(Path(tmp))
finally:
    N.stop_import(n)
    for p in reversed(children):
        if p.poll() is not None:continue
        p.terminate()
        try:p.wait(3)
        except subprocess.TimeoutExpired:p.kill();p.wait()
