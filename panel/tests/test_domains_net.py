"""Optional root integration test in an isolated Linux lab only.

Run under unshare -n, with the pinned sing-box in /usr/local/bin.
Creates three private test exits for the same IP. No external network needed.
"""
import json,os,sys,subprocess,time,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N
from network import cmd
if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net'):
    raise SystemExit('Run this test with unshare -n in an isolated test container.')
assert all(v['ifname']=='lo' or v['operstate']=='DOWN' for v in json.loads(cmd('ip','-j','link')))
assert not cmd('ip','route','show','default')
N.B=Path('/usr/local/bin')
children=[]
def child():
    p=subprocess.Popen(['unshare','-n','sleep','520'])
    children.append(p)
    for _ in range(60):
        if os.readlink('/proc/'+str(p.pid)+'/ns/net')!=os.readlink('/proc/self/ns/net'):break
        time.sleep(.02)
    ns=['nsenter','-t',str(p.pid),'-n']
    cmd(*ns,'ip','link','set','lo','up')
    return ns
def link(ns,ex,dev,peer,src,dst):
    cmd(*ns,'ip','link','add',dev,'type','veth','peer','name',peer)
    cmd(*ns,'ip','link','set',peer,'netns',ex[2])
    for prefix,name,addr in [(ns,dev,src),(ex,peer,dst)]:
        cmd(*prefix,'ip','addr','add',addr,'dev',name)
        cmd(*prefix,'ip','link','set',name,'up')
        cmd(*prefix,'sysctl','-qw','net.ipv4.conf.'+name+'.rp_filter=2')
def responder(ns,label):
    s="""import socket,socketserver,threading,http.server,sys,ssl
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        result=(sys.argv[1]+' '+self.client_address[0]).encode()
        if self.headers.get('User-Agent')=='MyProxy-Health/1':
            result=('ip=8.8.4.'+str(['entry','CZ','IL','DE'].index(sys.argv[1]))).encode()
        self.send_header('Content-Length',str(len(result)))
        self.end_headers()
        self.wfile.write(result)
    def log_message(self,*args):pass
def dns_answer(query):
    # A test-only resolver for a single A question. Each exit has a distinct answer.
    marker=socket.inet_aton('8.8.4.'+str(['entry','CZ','IL','DE'].index(sys.argv[1])))
    return query[:2]+bytes.fromhex('81800001000100000000')+query[12:]+bytes.fromhex('c00c000100010000003c0004')+marker
class TcpDNS(socketserver.StreamRequestHandler):
    def handle(self):
        size=int.from_bytes(self.rfile.read(2),'big')
        if not 12<=size<=512:return
        answer=dns_answer(self.rfile.read(size))
        self.wfile.write(len(answer).to_bytes(2,'big')+answer)
def udp(host,port):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    s.bind((host,port))
    while True:
        d,a=s.recvfrom(2000)
        if port==443:
            with open(sys.argv[4], 'a') as f:print(sys.argv[1],a[0],file=f)
        elif port==53 and len(d)>=12:s.sendto(dns_answer(d),a)
        else:s.sendto(sys.argv[1].encode(),a)
for host in ('8.8.8.8','1.1.1.1'):
    for port in (53,9889,443):threading.Thread(target=udp,args=(host,port),daemon=True).start()
tcp=socketserver.ThreadingTCPServer(('0.0.0.0',53),TcpDNS)
threading.Thread(target=tcp.serve_forever,daemon=True).start()
class TLSWebServer(http.server.ThreadingHTTPServer):
    def get_request(self):
        conn,addr=self.socket.accept()
        # Record the actual receiving namespace before attempting TLS.
        # Modified ClientHello messages cannot complete a trusted handshake.
        with open(sys.argv[5],'a') as log:print(sys.argv[1],addr[0],file=log)
        conn.settimeout(3)
        try:return ctx.wrap_socket(conn,server_side=True),addr
        except OSError:
            conn.close()
            raise
web=http.server.ThreadingHTTPServer(('0.0.0.0',80),Handler)
tls=TLSWebServer(('0.0.0.0',443),Handler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[2],sys.argv[3])
threading.Thread(target=tls.serve_forever,daemon=True).start()
print('ready',flush=True)
web.serve_forever()"""
    for host in ('8.8.8.8','1.1.1.1','1.1.1.2','1.0.0.1'):
        cmd(*ns,'ip','addr','add',host+'/32','dev','lo')
    p=subprocess.Popen(ns+['python3','-u','-c',s,label,crt,key,str(quic_log),str(tls_log)],stdout=subprocess.PIPE,text=True)
    children.append(p)
    assert p.stdout.readline().strip()=='ready'
def test(i,host,want,tls=False,destination='8.8.8.8'):
    proto,port=('https','443') if tls else ('http','80')
    # Self-signed TLS endpoint exists only in this isolated test namespace.
    resolve=[] if host[-1].isdigit() else ['--resolve',host+':'+port+':'+destination]
    probe=subprocess.run([*cs,'curl','-q','--noproxy','*','-4kfsS','--max-time','2','--interface','10.8.1.'+str(i),
               *resolve,proto+'://'+host+'/cdn-cgi/trace'],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    result=probe.stdout if not probe.returncode else None
    if want and not result:print(probe.stderr)
    print(proto,i,host,result or 'blocked',flush=True)
    assert result==want,(host,want,result)
def http_host(request_host,want,extra=()):
    result=cmd(*cs,'curl','-q','--noproxy','*','--http1.1','-4fsS','--max-time','3',
               '--interface','10.8.1.2','-H','Host: '+request_host,*extra,
               'http://1.1.1.2/cdn-cgi/trace',soft=True)
    print('HTTP Host',request_host,extra,result or 'blocked',flush=True)
    assert result==want,(request_host,want,result)
def quic(name='a.example.com',want='IL 10.221.2.1'):
    # A real QUIC Initial with a visible name. Capture the arrival of the
    # first packet, without completing an HTTP/3 handshake or using DNS.
    quic_log.unlink(missing_ok=True)
    p=subprocess.Popen(cs+['openssl','s_client','-quic','-alpn','h3','-groups','X25519','-servername',name,
                            '-connect','8.8.8.8:443'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        for _ in range(40):
            time.sleep(.05)
            if quic_log.exists() and quic_log.stat().st_size or p.poll() is not None:break
        if p.poll() is not None:print(p.stderr.read().decode()[:220])
        got=set(quic_log.read_text().splitlines()) if quic_log.exists() else set()
        assert got=={want},(name,want,got)
        print('PASS QUIC Initial',name,want,flush=True)
    finally:p.terminate();p.wait()

def udp443(client,want):
    quic_log.unlink(missing_ok=True)
    cmd(*cs,'python3','-c',"""import socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1],0))
    sock.sendto(b'unrecognized test datagram',('8.8.8.8',443))
""",'10.8.1.'+str(client))
    for _ in range(45):
        if quic_log.exists() and quic_log.stat().st_size:break
        time.sleep(.05)
    got=set(quic_log.read_text().splitlines()) if quic_log.exists() else set()
    assert got==({want} if want else set()),('UDP 443',client,want,got)
    print('UDP 443',client,want or 'blocked',flush=True)

def synthetic_tls(client,mode,want,name='front.example'):
    import ssl
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    output=ssl.MemoryBIO()
    tls=ctx.wrap_bio(ssl.MemoryBIO(),output,server_hostname=name)
    try:tls.do_handshake()
    except ssl.SSLWantReadError:pass
    packet=bytearray(output.read())
    read=lambda i:int.from_bytes(packet[i:i+2],'big')
    assert packet[0]==22 and packet[5]==1 and len(packet)==read(3)+5 and name.encode() in packet
    i=44+packet[43]    # session id
    i+=2+read(i)       # cipher suites
    i+=1+packet[i]     # compression methods
    assert i+2+read(i)==len(packet)
    split=len(packet)
    if mode in ('ech','truncated'):
        # Syntactically shaped ECH outer extension with opaque test bytes.
        # This only exercises classification, not decryption or key exchange.
        body=bytes.fromhex('0000010001010020')+os.urandom(32)+bytes.fromhex('0020')+os.urandom(32)
        ext=bytes.fromhex('fe0d')+len(body).to_bytes(2,'big')+body
        packet.extend(ext)
        packet[3:5]=(len(packet)-5).to_bytes(2,'big')
        packet[6:9]=(len(packet)-9).to_bytes(3,'big')
        packet[i:i+2]=(len(packet)-i-2).to_bytes(2,'big')
        if mode=='truncated':del packet[-14:]
    elif mode=='invalid':
        packet[5]=255
    else:assert mode=='plain'
    tls_log.unlink(missing_ok=True)
    cmd(*cs,'python3','-c',"""import socket,sys,time
raw=bytes.fromhex(sys.argv[2])
cut=int(sys.argv[3])
with socket.socket() as sock:
    sock.settimeout(2.5)
    sock.bind((sys.argv[1],0))
    try:
        sock.connect(('8.8.8.8',443))
        sock.sendall(raw[:cut])
        if len(raw)>cut:
            time.sleep(.05)
            sock.sendall(raw[cut:])
        sock.recv(4096)
    except OSError:pass
""",'10.8.1.'+str(client),packet.hex(),split)
    got=set(tls_log.read_text().splitlines()) if tls_log.exists() else set()
    print('ClientHello',mode,client,name,got or 'blocked',flush=True)
    if mode in ('invalid','truncated'):assert not got or got=={want},(mode,client,want,got)
    else:assert got==({want} if want else set()),(mode,client,want,got)

def encrypted_hello(proto,want):
    # The pinned client can build genuine ECH with an ephemeral public
    # config. The private key never leaves this process. Observe arrival
    # only; the test sink is deliberately not a provider or a TLS terminator.
    binary=N.domain_binary()
    pem=cmd(binary,'generate','ech-keypair','front.example',masked=True).split('-----BEGIN ECH KEYS-----')[0].strip()
    assert pem.startswith('-----BEGIN ECH CONFIGS-----') and pem.endswith('-----END ECH CONFIGS-----')
    tls=dict(enabled=True,server_name='hidden.example',min_version='1.3',curve_preferences=['X25519'],
             ech=dict(enabled=True,config=[pem]))
    profile=dict(type=proto,tag='trial',server='8.8.8.8',server_port=443,password='local-test',tls=tls)
    body=json.dumps(dict(outbounds=[profile]))
    cmd(binary,'check','-c','stdin',data=body,masked=True)
    target=quic_log if proto=='hysteria2' else tls_log
    target.unlink(missing_ok=True)
    proc=subprocess.Popen(cs+[binary,'tools','fetch','-o','trial','-c','stdin','http://1.1.1.1/'],
                          stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        proc.stdin.write(body.encode())
        proc.stdin.close()
        for _ in range(60):
            if target.exists() and target.stat().st_size:break
            time.sleep(.05)
        got=set(target.read_text().splitlines()) if target.exists() else set()
        assert got=={want},('ECH',proto,want,got)
        print('PASS encrypted ClientHello via',proto,want,flush=True)
    finally:
        proc.terminate()
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()

def udp(port,want,address='8.8.8.8'):
    result=cmd(*cs,'python3','-c',"""import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('10.8.1.1',0));s.settimeout(1);s.sendto(b'probe',(sys.argv[1],int(sys.argv[2])))
try:print(s.recv(100).decode())
except TimeoutError:print('blocked')""",address,port)
    print('UDP',address,port,result,flush=True)
    assert result==want

def dns_count():
    # Count even leaked packets which have no return path to the client.
    table=json.loads(cmd(*wan,'nft','-j','list','chain','inet','witness','dns'))['nftables']
    counts=[expr['counter']['packets'] for row in table for expr in row.get('rule',{}).get('expr',[]) if 'counter' in expr]
    assert len(counts)==2
    return counts

def dns_checks(expected,*,calibrate=False):
    # Both actual DNS transports in parallel, with unique transaction IDs.
    sources=['9.9.9.1'] if calibrate else ['10.8.1.'+str(i) for i in expected]
    raw=cmd(*([] if calibrate else cs),'python3','-c',"""import concurrent.futures,json,socket,sys,secrets
def request(job):
    source,proto=job
    q=secrets.token_bytes(2)+bytes.fromhex('01000001000000000000')+bytes.fromhex('047465737407696e76616c69640000010001')
    with socket.socket(socket.AF_INET,proto) as s:
        s.settimeout(1.2)
        s.bind((source,0))
        try:
            s.connect(('8.8.8.8',53))
            if proto==socket.SOCK_STREAM:
                s.sendall(len(q).to_bytes(2,'big')+q)
                with s.makefile('rb') as stream:
                    length=stream.read(2)
                    if not length:return None
                    answer=stream.read(int.from_bytes(length,'big'))
            else:
                s.sendall(q)
                answer=s.recv(512)
        except OSError:return None
    assert answer[:-4]==q[:2]+bytes.fromhex('81800001000100000000')+q[12:]+bytes.fromhex('c00c000100010000003c0004')
    return {0:'entry',1:'CZ',2:'IL',3:'DE'}[answer[-1]]
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    print(json.dumps(list(pool.map(request,[(ip,proto) for ip in sys.argv[1:] for proto in (socket.SOCK_DGRAM,socket.SOCK_STREAM)]))))
""",*sources)
    answers=json.loads(raw)
    print('DNS UDP/TCP',dict(zip(sources,zip(answers[::2],answers[1::2]))),flush=True)
    assert answers==[label for label in expected.values() for _ in range(2)],(answers,expected)
    if not calibrate:assert dns_count()==dns_baseline,'Client DNS reached direct WAN'

def ech_checks():
    # Two distinct gateways. Both the outer name and the destination have
    # explicit direct rules, and unmatched traffic can use direct as well.
    original=N.read_peers
    N.read_peers=lambda:{**original(),'10.8.1.2':('IL-Second','2'*24)}
    policy=dict(enabled=True,default='direct',unknown='direct',confirmed='direct',dns=dict(servers=[],delay=60),
                lists=[group('front','front.example',False),group('addr','8.8.8.8')],
                rules=[rule('front','direct'),rule('addr','direct')])
    state=dict(st,domainRouting=policy)
    try:
        # Omitting the flag must enable protection on existing installations.
        N.apply(state)
        initial={k:amounts(*k) for k in [(1,'direct'),(1,1),(2,2),(2,'direct')]}
        test(1,'front.example',entry,True)
        synthetic_tls(1,'plain',entry)
        synthetic_tls(1,'ech',cz)
        synthetic_tls(2,'ech',il)
        for _ in range(60):
            if all(amounts(*k)[0]>initial[k][0] for k in [(1,'direct'),(1,1),(2,2)]):break
            time.sleep(.05)
        assert all(amounts(*k)[0]>initial[k][0] for k in [(1,'direct'),(1,1),(2,2)])
        assert amounts(2,'direct')==initial[(2,'direct')]
        print('PASS график для защищённых соединений по реальному решению второй проверки')
        synthetic_tls(2,'ech',il,'different.example')
        encrypted_hello('trojan',cz)
        test(1,'8.8.8.8',cz,True)
        test(2,'8.8.8.8',il,True)
        synthetic_tls(1,'truncated',cz)
        synthetic_tls(2,'invalid',il)
        synthetic_tls(3,'ech',None)
        synthetic_tls(4,'ech',None)
        print('PASS visible SNI, split ECH, no SNI, malformed TLS, unknown prefix and paused client')
        quic('front.example',entry)
        encrypted_hello('hysteria2',cz)
        udp443(1,cz)
        udp443(2,il)
        udp(9889,'entry')
        print('PASS QUIC Initial, encrypted QUIC, unknown UDP on 443 and ordinary UDP')
        # A dead gateway must not open a direct route. Another user remains independent.
        cmd('ip','link','set',N.ifname(1),'down')
        try:
            synthetic_tls(1,'ech',None)
            udp443(1,None)
            synthetic_tls(2,'ech',il)
            test(1,'front.example',entry,True)
        finally:
            cmd('ip','link','set',N.ifname(1),'up')
            cmd('ip','route','replace','default','dev',N.ifname(1),'table',49001)
        policy.update(ech=True,rules=[rule('front','block'),rule('addr','node:2')])
        N.apply(state)
        synthetic_tls(1,'ech',None)
        synthetic_tls(1,'ech',il,'different.example')
        test(1,'8.8.8.8',il,True)
        udp443(1,il)
        print('PASS protected direct selection, dead gateway, explicit block and fixed gateway')
        policy.update(ech=False,rules=[rule('front','direct'),rule('addr','direct')])
        N.apply(state)
        encrypted_hello('trojan',entry)
        encrypted_hello('hysteria2',entry)
        synthetic_tls(1,'ech',entry)
        test(2,'8.8.8.8',entry,True)
        udp443(2,entry)
        print('PASS explicit ECH opt-out restores prior direct routing')
    finally:N.read_peers=original

try:
    tmp=tempfile.TemporaryDirectory()
    quic_log=Path(tmp.name)/'quic'
    tls_log=Path(tmp.name)/'tls'
    N.ROOT=Path(tmp.name)
    crt=tmp.name+'/test.crt';key=tmp.name+'/test.key'
    cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=example.com','-addext','subjectAltName=IP:1.1.1.1','-keyout',key,'-out',crt,'-days','1')
    cmd('ip','link','set','lo','up')
    os.environ['CURL_CA_BUNDLE']=crt
    ns=child();cs=child()
    for prefix in ([],ns):
        cmd(*prefix,'sysctl','-qw','net.ipv4.ip_forward=1')
        cmd(*prefix,'sysctl','-qw','net.ipv4.conf.all.rp_filter=0')
    link(ns,cs,'awg0','client','10.8.1.254/24','10.8.1.1/24')
    cmd(*cs,'ip','route','add','default','via','10.8.1.254')
    for n in range(2,5):cmd(*cs,'ip','addr','add','10.8.1.'+str(n)+'/32','dev','client')
    exits={}
    for n,label in enumerate(('CZ','IL','DE'),1):
        ex=child()
        exits[n]=ex
        link([],ex,N.ifname(n),'egress',N.src(n)+'/30',N.other(n)+'/30')
        cmd('ip','route','add','default','dev',N.ifname(n),'table',49000+n)
        c=dict(wan='ens3',wan6='ens3',v6='2001:db8::1',peer6='2001:db8::2',port=53200+n,peerport=51822,
               role='ru',armed=False,local=N.src(n),other=N.other(n))
        N.nft(N.outbound_guard(n,c));N.host_policy(n)
        responder(ex,label)
    wan=child()
    link([],wan,'wan0','server','9.9.9.1/30','9.9.9.2/30')
    cmd('ip','route','add','default','via','9.9.9.2')
    responder(wan,'entry')
    link(ns,wan,'eth0','docker','172.29.172.2/24','172.29.172.1/24')
    cmd(*ns,'ip','route','add','default','via','172.29.172.1')
    # The usual Docker VPN path remains guarded. This test network has no external uplink.
    cmd(*ns,'iptables','-t','nat','-A','POSTROUTING','-s','10.8.1.0/24','-j','MASQUERADE')
    N.namespace=lambda:(int(ns[2]),ns,[],30300)
    N.read_peers=lambda:{'10.8.1.'+str(i):(name,str(i)*24) for i,name in enumerate(('CZ-First','CZ-Second','ZZ-Test','CZ-Paused'),1)}
    def group(k,name,sub=True):return dict(id=k,name=k,domains=[name],subdomains=sub)
    def rule(k,to,who=''):return dict(list=k,target=to,client=who)
    d=dict(enabled=True,default='client',unknown='block',dns=dict(servers=[],delay=60),ech=False,
           lists=[group('service','example.com'),group('home','local.example',False),group('lost','gone.example')],
           rules=[rule('service','client'),rule('service','node:2','1'*24),rule('home','direct'),rule('lost','block')])
    st=dict(rules=dict(CZ='1',IL='2'),nodes={'1':{},'2':{}},default=None,routingVersion=2,domainRouting=d,paused=['4'*24])
    cz='CZ 10.221.1.1';il='IL 10.221.2.1';entry='entry 9.9.9.1'
    # This fixture has no probe loop. Keep simulated online nodes fresh even
    # under CPU emulation. Failover cases below advance their own clock.
    N.health=N.ExitHealth(lambda:0)
    for n in (1,2):N.health.record(n,st['nodes'][str(n)],True)
    N.history=N.TrafficHistory(N.ROOT/'traffic.sqlite3')
    def amounts(client,server):
        N.history.flush()
        key=N.exit_usage.key(server,{}) if type(server)==int else server
        chart=N.history.chart('hour',str(client)*24,key)
        return [sum(v[i] for v in chart['bins'] if v) for i in (0,1)]
    def received(client,server):
        for _ in range(40):
            if min(amounts(client,server))>0:return
            time.sleep(.05)
        raise AssertionError((client,server,N._domain_meter and N._domain_meter.ready,amounts(client,'')))
    N.apply(st)
    test(1,'example.com',il,True)
    test(2,'example.com',cz,True)
    test(2,'local.example',entry)
    received(1,2);received(2,1);received(2,'direct')
    assert amounts(2,2)==[0,0] and amounts(1,1)==[0,0] and amounts(4,'')==[0,0]
    print('PASS график по фактическим выходам Amnezia, правила сайта и прямой путь',flush=True)
    # Общее правило и прямой путь не должны захватить выход CZ.
    # Личное исключение клиента 1 и общий маршрут другого выхода остаются.
    scoped=N.with_skip_common(st,'CZ',True)
    scoped=N.with_exit(scoped,'3'*24,'IL')
    scoped['domainRouting']=dict(d,default='direct',confirmed='direct',unknown='block',
                                 rules=[rule('service','node:2'),*d['rules'][1:]])
    N.apply(scoped)
    test(1,'example.com',il,True)
    test(2,'example.com',cz,True)
    test(2,'local.example',cz)
    test(2,'gone.example',cz)
    test(2,'unlisted.example',cz,True)
    test(2,'1.1.1.2',cz)
    test(2,'1.1.1.2',cz,True)
    test(3,'local.example',entry)
    test(3,'gone.example',None)
    test(4,'example.com',None)
    N.apply(N.with_skip_common(scoped,'CZ',False))
    test(2,'example.com',il,True)
    test(2,'local.example',entry)
    N.apply(st)
    print('PASS Amnezia, выход без общих правил, персональное исключение и обратное переключение',flush=True)
    # Same list id and same rules. Only the last record changes. The selector
    # fast path must not keep a previous definition in a running sing-box.
    def replace_last(name):
        values=[f's{i:05d}.example.org' for i in range(9_997)]+[name]
        groups=[dict(d['lists'][0],domains=values),*d['lists'][1:]]
        N.apply(dict(st,domainRouting=dict(d,lists=groups)))
    replace_last('example.com')
    test(1,'example.com',il,True)
    test(2,'example.com',cz,True)
    test(1,'s09996.example.org',il)
    replace_last('new.example')
    test(1,'example.com',cz,True)
    test(1,'new.example',il,True)
    test(2,'new.example',cz)
    test(4,'new.example',None)
    N.apply(st)
    test(1,'example.com',il)
    test(1,'new.example',cz)
    print('PASS 10 000 entries, same-id list edit, personal vs shared, pause and rollback',flush=True)
    import panel_https
    panel_https.amnezia(N.ROOT,st,cs,ns,wan,test)
    # При потере назначения не открываем путь по префиксу. Два других
    # владельца сохраняют ручной выход и персональное правило соответственно.
    pinned=N.with_exit(st,'2'*24,'IL')
    pinned=N.with_exit(pinned,'3'*24,'CZ')
    N.apply(pinned)
    test(2,'other.test',il,True);test(3,'other.test',cz,True)
    broken=dict(pinned,clientExits={**pinned['clientExits'],'2'*24:'lost'})
    N.apply(N.runtime_routes(broken))
    test(2,'other.test',None,True);test(3,'other.test',cz,True);test(1,'example.com',il,True)
    N.apply(N.with_exit(broken,'2'*24,None))
    test(2,'other.test',cz,True);test(3,'other.test',cz,True)
    print('PASS Amnezia · ручной выход, изоляция потерянного назначения и возврат к префиксу')
    # Один обрыв. Клиент 3 использует выход по умолчанию, клиент 2 — CZ-.
    # Сверяем адрес выхода на стороне тестового HTTPS-сервера.
    original=N.health
    ticks=[0]
    N.health=N.ExitHealth(lambda:ticks[0])
    state=dict(st,default='chain:1,2',rules={'CZ':'chain:1,2@180'})
    def measure(t,online):
        ticks[0]=t
        for n in (1,2):N.health.record(n,state['nodes'][str(n)],online or n==2)
        N.apply(state)
    try:
        measure(0,True)
        test(2,'other.test',cz,True);test(3,'other.test',cz,True)
        # Порядок меняется, набор выходов тот же. Ошибка подготовки
        # не должна оставить новый выход за старым отпечатком правил.
        from unittest.mock import patch
        before=N._applied
        with patch.object(N,'domain_policy',side_effect=RuntimeError('последний шаг')):
            try:N.apply(dict(state,default='chain:2,1'))
            except RuntimeError as e:assert str(e)=='последний шаг'
            else:raise AssertionError('ожидалась ошибка применения')
        N.rollback(state,before)
        assert N._applied['base','']==1
        test(3,'other.test',cz,True)
        print('PASS после отката сервер в отчёте совпадает с фактическим выходом',flush=True)
        cmd('ip','link','set',N.ifname(1),'down')
        measure(30,False);measure(90,False)
        test(3,'other.test',il,True);test(2,'other.test',None,True)
        test(1,'example.com',il,True);test(4,'other.test',None,True)
        measure(150,False);measure(210,False)
        test(2,'other.test',il,True)
    finally:
        cmd('ip','link','set',N.ifname(1),'up')
        cmd('ip','route','replace','default','dev',N.ifname(1),'table',49001)
        N.health=original
    print('PASS разные пороги при обрыве одного канала, персональное правило и пауза',flush=True)
    # Оба пути физически доступны. Меняем только результаты проверки,
    # чтобы ответ сервера показал фактически выбранный выход.
    N.health=N.ExitHealth(lambda:ticks[0])
    ip_settings=dict(d,confirmed='chain:1,2@300',unknown='chain:1,2',lists=[],rules=[])
    state=dict(st,domainRouting=ip_settings)
    try:
        measure(0,True)
        router=N._domain_proc
        measure(30,False);measure(90,False)
        assert router is N._domain_proc
        test(1,'1.1.1.1',cz)
        test(1,'1.1.1.1',il,True)
        ip_settings['unknown']=ip_settings['confirmed']
        N.apply(state)
        assert N._applied['confirmed']==1 and N._applied['unknown']==2
        test(1,'1.1.1.1',cz)
        test(1,'1.1.1.1',il,True)
        assert router is N._domain_proc
    finally:N.health=original
    print('PASS HTTP и HTTPS по IP сохранили разные выходы после выравнивания порогов',flush=True)
    # У выключенного резерва пока нет интерфейса в пространстве клиента.
    # Это не мешает ECH у работающих выходов и переключению без перезапуска.
    N.health=N.ExitHealth(lambda:ticks[0])
    state=dict(st,default='chain:1,2,3',rules={'CZ':'chain:1,2,3'},
               nodes={**st['nodes'],'3':dict(disabled=True)},
               domainRouting=dict(d,ech=True,default='direct',unknown='client',lists=[],rules=[]))
    try:
        measure(0,True)
        router=N._domain_proc
        assert N._domain_plan is not None
        synthetic_tls(1,'ech',cz)
        measure(30,False);measure(90,False)
        synthetic_tls(1,'ech',il)
        test(1,'front.example',entry,True)
        assert router is N._domain_proc
    finally:N.health=original
    print('PASS выключенный резерв без интерфейса, ECH и переключение без перезапуска',flush=True)
    ech_checks()
    # Third exit stays in reserve. The default and shared rule both allow
    # direct access, so an incorrect fall-through is immediately visible.
    planned=dict(st,nodes={'1':{},'2':{},'3':{}},domainRouting=dict(d,default='direct',unknown='direct',
        rules=[rule('service','direct'),rule('service','chain:2,3,1','1'*24),rule('home','node:3')]))
    de='DE 10.221.3.1'
    clock=[0]
    N.health=N.ExitHealth(lambda:clock[0])
    samples={}
    def poll(n,success):
        try:observed=N.external_ip(n)
        except N.DomainError:observed=None
        assert bool(observed)==success,(n,observed)
        samples[n]=observed
        N.health.record(n,planned['nodes'][str(n)],observed)
    def flag(n,up):
        cmd('ip','link','set',N.ifname(n),'up' if up else 'down')
        if up:cmd('ip','route','replace','default','dev',N.ifname(n),'table',49000+n)
        poll(n,up)
        # Advance the policy clock only, reusing the actual HTTPS result.
        for _ in range((N.RETURN_SECONDS if up else 60)//N.CHECK_SECONDS):
            clock[0]+=N.CHECK_SECONDS
            for slot,result in samples.items():N.health.record(slot,planned['nodes'][str(slot)],result)
        N.apply(planned)
    N.apply(planned)
    test(1,'example.com',None)
    router=N._domain_proc
    assert N._domain_plan and router
    # First attempt races tunnel startup. A priority rule must use the
    # verified reserve, then switch on the very first real HTTPS reply.
    cmd('ip','link','set',N.ifname(2),'down')
    poll(2,False)
    for n in (1,3):poll(n,True)
    N.apply(planned)
    test(1,'example.com',de,True)
    received(1,3)
    cmd('ip','link','set',N.ifname(2),'up')
    cmd('ip','route','replace','default','dev',N.ifname(2),'table',49002)
    clock[0]=6
    poll(2,True)
    before=amounts(1,2)
    N.apply(planned)
    test(1,'example.com',il,True)
    for _ in range(40):
        if amounts(1,2)[0]>before[0]:break
        time.sleep(.05)
    assert amounts(1,2)[0]>before[0] and amounts(1,3)[0]>0
    print('PASS запуск с недоступным выходом, резерв и первый успешный HTTPS без ожидания',flush=True)
    test(1,'local.example',de)
    test(2,'example.com',entry,True)
    test(4,'example.com',None)
    flag(2,False);test(1,'example.com',de,True)
    flag(3,False);test(1,'example.com',cz,True)
    test(1,'local.example',None)
    flag(1,False);test(1,'example.com',None,True)
    test(1,'unlisted.example',entry)
    flag(3,True);test(1,'example.com',de)
    flag(2,True);test(1,'example.com',il)
    flag(1,True);test(1,'example.com',il)
    assert st['rules']=={'CZ':'1','IL':'2'}
    assert N._domain_proc is router and router.poll() is None
    print('PASS priority IL > DE (standby) > CZ > blocked > DE > IL with live HTTPS probes')

    # The original client gateway can be switched off too. The two
    # destinations follow their own priorities without changing prefixes.
    multi=dict(planned,nodes={'1':dict(code='IL'),'2':dict(code='IL'),'3':{}},
               domainRouting=dict(d,default='client',unknown='client',
                   rules=[rule('service','chain:1,2,3@300'),rule('home','chain:2,1@120')]))
    N.apply(multi)
    test(1,'example.com',cz,True)
    test(1,'local.example',il,True)
    multi['nodes']['1']['disabled']=True
    N.apply(multi)
    test(1,'example.com',il,True)
    test(1,'unlisted.example',None,True)
    test(4,'example.com',None,True)
    multi['nodes']['2']['disabled']=True
    N.apply(multi)
    test(1,'example.com',de,True)
    test(1,'local.example',None,True)
    multi['nodes']['3']['disabled']=True
    N.apply(multi)
    test(1,'example.com',None,True)
    del multi['nodes']['1']['disabled']
    N.apply(multi)
    test(1,'example.com',cz,True)
    assert N.gateways(multi)==N.gateways(st) and multi['rules']==st['rules']
    print('PASS exit switches bypass 300s delay, shared client and policy, all off blocks, re-enable')

    # Отключение правила должно вести к следующему совпадению. У прямого
    # резерва сохраняются проверка ECH и запреты для других соединений.
    policy=dict(d,default='chain:2,direct@300',confirmed='block',ech=True,
                rules=[rule('service','client'),rule('service','block','1'*24)])
    custom=dict(planned,nodes={'1':{},'2':{},'3':{}},domainRouting=policy)
    N.apply(custom)
    test(1,'example.com',None,True)
    test(1,'unlisted.example',il,True)
    policy['rules'][1]['enabled']=False
    N.apply(custom)
    test(1,'example.com',cz,True)
    policy['rules'][0]['enabled']=False
    N.apply(custom)
    test(1,'example.com',il,True)
    custom['nodes']['2']['disabled']=True
    N.apply(custom)
    test(1,'example.com',entry,True)
    synthetic_tls(1,'ech',cz)
    test(1,'8.8.8.8',None,True)
    test(4,'unlisted.example',None,True)
    policy['rules'][1]['enabled']=True
    N.apply(custom)
    test(1,'example.com',None,True)
    test(2,'example.com',entry,True)
    print('PASS персональное правило, общее, прямой резерв, проверка ECH и возврат блокировки',flush=True)

    # DNS-only priorities. There are no explicit node rules which could
    # otherwise mask missing monitoring of a primary or standby server.
    cmd(*wan,'nft','add','table','inet','witness')
    cmd(*wan,'nft','add','chain','inet','witness','dns','{ type filter hook input priority -70; policy accept; }')
    for proto in ('udp','tcp'):
        cmd(*wan,'nft','add','rule','inet','witness','dns',proto,'dport',53,'counter')
    assert dns_count()==[0,0]
    dns_checks({0:'entry'},calibrate=True)
    dns_baseline=dns_count()
    assert min(dns_baseline)>0
    original_peers=N.read_peers
    N.read_peers=lambda:{**original_peers(),'10.8.1.2':('IL-Second','2'*24)}
    design=dict(enabled=True,default='direct',unknown='direct',lists=[],rules=[],dns=dict(servers=[2,3],delay=60))
    dns_state=dict(st,nodes=planned['nodes'],domainRouting=design)
    assert N.dns_nodes(dns_state)=={1,2,3} and not N.dns_nodes(st)
    dns_clock=[0]
    N.dns_health=N.ExitHealth(lambda:dns_clock[0])
    dns_samples={}
    def dns_poll(n,up):
        response=N.dns_probe(n)
        assert bool(response)==up,(n,response)
        dns_samples[n]=response
        N.dns_health.record(n,dns_state['nodes'][str(n)],response)
    N.apply(dns_state)
    dns_checks({1:None,2:None})
    for n in (1,2,3):dns_poll(n,True)
    N.apply(dns_state)
    dns_checks({1:'CZ',2:'IL',3:None,4:None})
    def dns_link(n,up):
        if n==1:
            # A DNS-only outage must be detected even with a healthy HTTPS probe.
            for proto in ('udp','tcp'):
                cmd(*exits[1],'iptables','-D' if up else '-I','INPUT','-p',proto,'--dport','53','-j','DROP')
            assert N.external_ip(n)=='8.8.4.1'
        else:
            cmd('ip','link','set',N.ifname(n),'up' if up else 'down')
            if up:cmd('ip','route','replace','default','dev',N.ifname(n),'table',49000+n)
        dns_poll(n,up)
    def dns_after(seconds,expected):
        assert seconds%N.CHECK_SECONDS==0
        for _ in range(seconds//N.CHECK_SECONDS):
            dns_clock[0]+=N.CHECK_SECONDS
            for slot,result in dns_samples.items():N.dns_health.record(slot,dns_state['nodes'][str(slot)],result)
        N.apply(dns_state)
        dns_checks(expected)
    dns_link(1,False)
    dns_after(30,{1:None,2:'IL'})
    dns_after(30,{1:'IL',2:'IL'})
    # IL is now both the current fallback for CZ and the other client's
    # primary. Repeating this primary in the list must not reset its timer.
    dns_link(2,False)
    dns_after(30,{1:None,2:None})
    dns_after(30,{1:'DE',2:'DE',3:None,4:None})
    dns_link(3,False)
    dns_after(60,{1:None,2:None})
    test(1,'unlisted.example',entry)
    udp(9889,'entry')
    dns_link(2,True)
    dns_after(30,{1:'IL',2:'IL'})
    dns_after(N.RETURN_SECONDS-30,{1:'IL',2:'IL'})
    dns_link(1,True)
    dns_after(30,{1:'IL',2:'IL'})
    dns_after(N.RETURN_SECONDS-30,{1:'CZ',2:'IL'})
    dns_link(3,True)
    dns_after(N.RETURN_SECONDS,{1:'CZ',2:'IL'})
    print('PASS DNS UDP/TCP, client primaries, delay, standby, all down, recovery and zero direct packets')

    # A legacy policy with no DNS field uses automatic ordering by numeric
    # ID. In contrast, explicitly selecting no reserves needs no probes.
    dns_clock[0]=0
    N.dns_health=N.ExitHealth(lambda:dns_clock[0])
    dns_samples.clear()
    N.apply(st)
    dns_checks({1:'CZ',2:'IL'})
    auto=dict(enabled=True,default='direct',unknown='direct',lists=[],rules=[])
    dns_state=dict(st,nodes={'3':{},'2':{},'1':{}},domainRouting=auto)
    assert N.dns_nodes(dns_state)=={1,2,3}
    N.apply(dns_state)
    dns_checks({1:None,2:None})
    for n in (1,2,3):dns_poll(n,True)
    dns_after(0,{1:'CZ',2:'IL'})
    dns_link(1,False)
    dns_after(30,{1:None,2:'IL'})
    dns_after(30,{1:'IL',2:'IL'})
    # Explicit order overrides both numeric IDs and dictionary iteration.
    # The real servers remain on the network so using a stale route would
    # be observable as a successful answer from the wrong server.
    auto['dns']=dict(mode='auto')
    dns_state['dnsOrder']=[1,3,2]
    dns_after(0,{1:'DE',2:'IL',3:None,4:None})
    # DNS на 1 не отвечает, но HTTPS работает. Сервер 3 раньше 2 в
    # общей очереди. Изолированному выходу разрешены только 1 и 2.
    unrestricted=dns_state
    for n in (1,2):N.health.record(n,dns_state['nodes'][str(n)],True)
    dns_state=N.with_skip_common(dict(dns_state,rules={'CZ':'chain:1,2','IL':'1'}),'CZ',True)
    dns_after(0,{1:'IL',2:'DE',3:None,4:None})
    test(1,'unlisted.example',cz,True)
    dns_state['domainRouting']=dict(auto,dns=dict(servers=[3],delay=60))
    dns_after(0,{1:None,2:'DE'})
    test(1,'unlisted.example',cz,True)
    dns_state['domainRouting']=dict(auto,dns=dict(servers=[3,2],delay=60))
    dns_after(0,{1:'IL',2:'DE'})
    dns_state=unrestricted
    dns_after(0,{1:'DE',2:'IL'})
    print('PASS Amnezia, резерв DNS внутри выхода и общая очередь через тот же основной сервер',flush=True)
    del dns_state['nodes']['3']
    dns_state['dnsOrder'].remove(3)
    dns_samples.pop(3)
    N.dns_health.forget(3)
    assert N.dns_nodes(dns_state)=={1,2}
    dns_after(0,{1:'IL',2:'IL'})
    dns_link(2,False)
    dns_after(60,{1:None,2:None})
    test(1,'unlisted.example',entry)
    udp(9889,'entry')
    # Add an exit without editing routing. It cannot be used until the
    # first successful DNS check. No user or IP rule can open DNS directly.
    N.register_exit(dns_state,3,{})
    assert N.dns_nodes(dns_state)=={1,2,3} and dns_state['dnsOrder']==[1,2,3]
    dns_after(0,{1:None,2:None})
    dns_poll(3,True)
    dns_after(0,{1:'DE',2:'DE',3:None,4:None})
    dns_link(3,False)
    dns_after(60,{1:None,2:None})
    dns_link(1,True)
    dns_after(30,{1:'CZ',2:'CZ'})
    dns_after(N.RETURN_SECONDS-30,{1:'CZ',2:'CZ'})
    dns_link(2,True)
    dns_after(N.RETURN_SECONDS,{1:'CZ',2:'IL'})
    dns_link(3,True)
    dns_after(N.RETURN_SECONDS,{1:'CZ',2:'IL'})
    N.read_peers=original_peers
    print('PASS automatic DNS, numeric and insertion order, removal and addition, delay, recovery and zero direct packets')

    for n in (1,2):N.health.record(n,st['nodes'][str(n)],True)
    N.apply(st)
    proc=N._domain_proc
    N.apply(st,force=True)
    assert proc is N._domain_proc
    test(1,'example.com',il)
    test(1,'part.of.example.com',il,True)
    test(1,'notexample.com',cz)
    test(2,'example.com',cz)
    test(1,'local.example',entry,True)
    test(1,'sub.local.example',cz)
    test(1,'gone.example',None)
    test(3,'local.example',None)
    test(4,'local.example',None)
    udp(53,'CZ');udp(9889,'blocked')
    quic()
    d['default']='direct'
    N.apply(st)
    test(1,'unlisted.example',entry)
    test(1,'example.com',il)
    test(1,'gone.example',None)
    # Same defaults as a direct route for visible, unmatched names plus
    # a block on unnamed connections. Only the configured IPs may pass.
    test(1,'1.1.1.1',None,True)
    # Independent choices, including both IP cases on the SAME address.
    new=N.separate_routes(d)
    new.update(default='node:1',confirmed='direct',unknown='node:2')
    split=dict(st,domainRouting=new)
    N.apply(split)
    test(1,'example.org',cz,True,'1.1.1.1')
    test(1,'1.1.1.1',entry)
    test(1,'1.1.1.1',il,True)
    test(1,'example.com',il,True)
    new['default']='block'
    N.apply(split)
    test(1,'example.org',None,True,'1.1.1.1')
    test(1,'1.1.1.1',entry)
    test(1,'1.1.1.1',il,True)
    new['confirmed']='node:1'
    N.apply(split)
    test(1,'1.1.1.1',cz)
    test(1,'1.1.1.1',il,True)
    new['unknown']='block'
    N.apply(split)
    test(1,'1.1.1.1',cz)
    test(1,'1.1.1.1',None,True)
    test(1,'local.example',entry,True)
    print('PASS independent visible domain, plain HTTP IP, unnamed TLS on the same address')
    # One policy for unnamed connections, with no special-case destination.
    generic=dict(new,default='node:2',confirmed='node:1',unknown='direct',lists=[],rules=[])
    trial=dict(st,domainRouting=generic)
    N.apply(trial)
    for addr in ('1.1.1.1','1.1.1.2'):
        test(1,addr,entry,True)
        test(1,addr,cz)
        test(1,'other.example',il,True,addr)
    udp(53,'CZ','1.1.1.1')
    udp(9889,'entry','1.1.1.1')
    test(3,'1.1.1.1',None,True)
    test(4,'1.1.1.1',None,True)
    generic['confirmed']='block'
    N.apply(trial)
    test(1,'1.1.1.1',None)
    test(1,'1.1.1.1',entry,True)
    generic['confirmed']='direct'
    N.apply(trial)
    test(1,'1.1.1.1',entry)
    test(1,'1.1.1.1',entry,True)
    generic.update(lists=[group('pick','1.1.1.1')],rules=[rule('pick','block'),rule('pick','node:2','2'*24)])
    N.apply(trial)
    test(1,'1.1.1.1',None,True)
    test(2,'1.1.1.1',il,True)
    test(1,'1.1.1.2',entry,True)
    print('PASS direct unnamed policy, distinct HTTP, TLS and UDP, DNS, client blocks and higher priority rules')
    # No IP lists. The single global setting covers all permitted clients.
    d['unknown']='node:2'
    N.apply(st)
    test(1,'1.1.1.1',il,True)
    test(2,'1.1.1.2',il)
    test(2,'1.0.0.1',il,True)
    test(1,'unlisted.example',entry,True)
    test(2,'example.com',cz,True)
    test(3,'1.1.1.1',None,True)
    test(4,'1.1.1.1',None,True)
    udp(53,'CZ','1.1.1.1');udp(9889,'IL')
    print('PASS global IP route without IP lists, visible names, blocked clients and DNS')
    d['unknown']='block'
    d['lists'][0]['domains'].append('1.1.1.1')
    d['lists'].append(group('net','1.0.0.0/24',False))
    d['rules'].append(rule('net','node:2'))
    N.apply(st)
    test(1,'1.1.1.1',il,True)
    test(2,'1.1.1.1',cz,True)
    test(1,'1.1.1.2',None,True)
    test(1,'1.1.1.2',None)
    test(1,'1.0.0.1',il,True)
    test(1,'unlisted.example',il,True,'1.1.1.1')
    test(1,'unlisted.example',entry,True)
    test(1,'example.com',il,True)
    test(3,'1.1.1.1',None,True)
    test(4,'1.1.1.1',None,True)
    udp(53,'CZ','1.1.1.1');udp(9889,'IL','1.1.1.1')
    print('PASS literal IPv4, mixed rules, CIDR, no-name guard and DNS exception')
    d.update(unknown='direct',ipPolicy=dict(confirmed='direct',uncertain='node:2'))
    d['lists'][1]['domains'].append('1.1.1.2')
    N.apply(st)
    process=N._domain_proc
    N.apply(dict(st,domainRouting=N.separate_routes(d)))
    assert process is N._domain_proc
    test(2,'1.1.1.2',entry)
    test(2,'1.1.1.2',il,True)
    test(2,'local.example',il,True)
    test(2,'cloudflare-ech.com',il,True)
    quic('cover.example')
    http_host('1.1.1.2:80',entry)
    http_host('1.1.1.1',il)
    http_host('1.1.1.2:81',il)
    http_host('local.example',il)
    http_host('1.1.1.2',il,('-H','Upgrade: websocket'))
    http_host('1.1.1.2',il,('--http1.0',))
    test(2,'1.1.1.1',cz,True)
    test(2,'1.1.1.1',cz)
    test(1,'1.0.0.1',il)
    udp(53,'CZ');udp(9889,'IL')
    test(3,'1.1.1.2',None)
    test(4,'1.1.1.2',None)
    N._http_proc.kill();N._http_proc.wait()
    assert not N.domain_ready(ns)
    test(2,'1.1.1.2',None)
    test(2,'1.1.1.2',il,True)
    N.apply(st)
    test(2,'1.1.1.2',entry)
    print('PASS strict IPv4, old direct rules suspended, worker failure and recovery')
    d['ipPolicy']=dict(confirmed='direct',uncertain='block')
    N.apply(st)
    test(2,'1.1.1.2',None,True)
    http_host('1.1.1.1',None)
    test(2,'1.1.1.2',entry)
    d['ipPolicy']=dict(confirmed='node:2',uncertain='client')
    N.apply(st)
    test(2,'1.1.1.2',il)
    test(2,'1.1.1.2',cz,True)
    assert not N.domain_wan().exists()
    d['ipPolicy']=dict(confirmed='direct',uncertain='node:2')
    N.apply(st)
    cmd('ip','link','del','mpawg2')
    test(2,'1.1.1.2',None,True)
    test(2,'local.example',None,True)
    http_host('1.1.1.1',None)
    test(2,'1.1.1.2',entry)
    test(2,'1.1.1.1',cz,True)
    print('PASS strict IP policy, gateway down without direct fallback')
    del d['ipPolicy']
    d['lists'][1]['domains'].remove('1.1.1.2')
    d['default']='client'
    d['unknown']='node:2'
    N.apply(st)
    assert N._http_proc is None
    test(2,'1.1.1.2',None,True)
    test(1,'1.1.1.1',None,True)
    test(2,'1.1.1.1',cz,True)
    test(1,'example.com',None);test(2,'example.com',cz);test(1,'local.example',entry)
    N._domain_proc.kill();N._domain_proc.wait()
    test(1,'local.example',None);test(1,'other.example',None)
    N.apply(st);test(1,'other.example',cz)
    d['rules']=[rule('service','node:2','1'*24)]
    N.apply(st)
    test(1,'local.example',cz)
    assert not N.domain_wan().exists() and cmd('ip','link','show',N.a(N.DIRECT),soft=True) is None
    d['enabled']=False
    N.apply(st)
    test(1,'local.example',cz)
    assert not N.domain_running() and cmd('ip','link','show',N.a(N.DIRECT),soft=True) is None
    assert cmd('nft','list','table','inet','mp_direct',soft=True) is None
    print('PASS real TUN, HTTP, TLS, client isolation, direct, DNS, no fallback, recovery, opt-out')
finally:
    N.stop_domains()
    for p in children:
        p.terminate();p.wait()
