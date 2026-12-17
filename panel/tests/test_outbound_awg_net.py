"""Imported AWG profile in an offline Docker container under unshare -mn --mount-proc.

All IPs, including public-looking test addresses, belong to isolated namespaces.
The same web service answers via the encrypted tunnel and via a fake plain WAN.
"""
import json,os,subprocess as sp,sys,tempfile,time
from pathlib import Path
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base))
import network as N,transfer as T,reverse as P,exit_profile as E
from network import cmd

if not __debug__ or not Path('/.dockerenv').exists() or any(
        os.readlink('/proc/self/ns/'+k)==os.readlink('/proc/1/ns/'+k) for k in ('net','mnt')):
    raise SystemExit('Use an offline disposable Docker container and unshare -mn --mount-proc.')
assert all(v['operstate']=='DOWN' for v in json.loads(cmd('ip','-j','link')))
assert not cmd('ip','route','show','default')
cmd('mount','--make-rprivate','/')
cmd('mount','-t','sysfs','sysfs','/sys')
cmd('mount','-t','tmpfs','-o','mode=755','tmpfs','/run')
N.B=base/'bin'
for name,digest in N.R.HASH.items():assert N.R.hashof((N.B/name).read_bytes())==digest
awg=[N.B/'musl',N.B/'awg']
procs=[]
slot=7

def spawn(*args,**kwargs):
    p=sp.Popen(args,**kwargs)
    procs.append(p)
    return p

def isolated():
    p=spawn('unshare','-n','sleep','120')
    for _ in range(100):
        if os.readlink(f'/proc/{p.pid}/ns/net')!=os.readlink('/proc/self/ns/net'):break
        time.sleep(.02)
    else:raise AssertionError('No test namespace')
    ns=['nsenter','-t',str(p.pid),'-n']
    cmd(*ns,'ip','link','set','lo','up')
    return ns

def service(ns):
    cmd(*ns,'ip','addr','add','8.8.8.8/32','dev','lo')
    cmd(*ns,'iptables','-I','INPUT','1','-i','wire0','-d','8.8.8.8','-j','ACCEPT')
    code="""import socket,threading,http.server
class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.client_address[0].encode())
    def log_message(self,*args):pass
def udp():
    while True:
        msg,src=s.recvfrom(512)
        s.sendto(src[0].encode(),src)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('8.8.8.8',8081))
threading.Thread(target=udp,daemon=True).start()
srv=http.server.HTTPServer(('8.8.8.8',8080),Echo)
print('ready',flush=True)
srv.serve_forever()"""
    p=spawn(*ns,'python3','-u','-c',code,stdout=sp.PIPE,text=True)
    assert p.stdout.readline().strip()=='ready'

def wire_count(ns):
    rows=cmd(*ns,'iptables','-nvxL','INPUT').splitlines()
    return int(next(row for row in rows if 'wire0' in row and '8.8.8.8' in row).split()[0])

def http(ns,src):
    return cmd(*ns,'curl','-q','--noproxy','*','--interface',src,'--max-time','2','-4fsS',
               'http://8.8.8.8:8080/',soft=True)

def udp(ns):
    return cmd(*ns,'python3','-c',"""import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(.8)
try:
    s.bind((sys.argv[1],0))
    s.sendto(b'probe',('8.8.8.8',8081))
    print(s.recv(512).decode())
except OSError:print('blocked')""",N.stub(slot))

def scenario(root):
    N.ROOT=root
    N.CONF=root/'routes.json'
    N.save(dict(nodes={}))
    cmd('ip','link','set','lo','up')
    cmd('sysctl','-qw','net.ipv4.ip_forward=1','net.ipv4.conf.all.rp_filter=0')
    ns=isolated()
    vpn=isolated()
    cmd('ip','link','add','wan0','type','veth','peer','name','wire0')
    cmd('ip','link','set','wire0','netns',vpn[2])
    for pre,dev,addr,peer in [([], 'wan0','9.9.9.1','9.9.9.2'),(vpn,'wire0','9.9.9.2','9.9.9.1')]:
        cmd(*pre,'ip','addr','add',addr+'/30','dev',dev)
        cmd(*pre,'ip','link','set',dev,'up')
        cmd(*pre,'ip','route','add','default','via',peer)
    service(vpn)
    assert http([],'9.9.9.1')=='9.9.9.1'
    baseline=wire_count(vpn)
    assert baseline>0
    client_sk,client_pk=P.keypair()
    server_sk,server_pk=P.keypair()
    psk=P.shared().splitlines()[0]
    settings='Jc = 3\nJmin = 10\nJmax = 50\nS1 = 24\nS2 = 40\nH1 = 2101\nH2 = 2202\nH3 = 2303\nH4 = 2404\n'
    conf=f'[Interface]\nPrivateKey = {server_sk}ListenPort = 54555\n{settings}\n[Peer]\nPublicKey = {client_pk}\nPresharedKey = {psk}\nAllowedIPs = 10.77.3.6/32\n'
    server=spawn(*vpn,N.B/'amneziawg-go','-f','mpserver',stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    for _ in range(100):
        if cmd(*vpn,*awg,'show','mpserver','public-key',soft=True) is not None:break
        time.sleep(.05)
    else:raise AssertionError('Test AWG peer is not ready')
    cmd(*vpn,*awg,'setconf','mpserver','/dev/stdin',data=conf,masked=True)
    cmd(*vpn,'ip','addr','add','10.77.3.1/24','dev','mpserver')
    cmd(*vpn,'ip','link','set','mpserver','mtu','1376','up')
    profile=f'[Interface]\nAddress = 10.77.3.6/32\nPrivateKey = {client_sk}{settings}\n[Peer]\nPublicKey = {server_pk}\nPresharedKey = {psk}\nEndpoint = 9.9.9.2:54555\nAllowedIPs = 0.0.0.0/0\n'
    record,=E.parse_outbounds(profile)
    node=dict(name='Lab',code='CZ',ip='9.9.9.2',v6=None,builtIn=False,suggest=None,
              transport='import',imported='awg',subscription=False,uid=record['uid'])
    T.store_outbound(node,record)
    N.start_import(slot,node)
    N.attach(slot,int(ns[2]),ns)
    N.save(dict(nodes={str(slot):node}))
    usage=N.ExitUsage()
    usage.poll()
    assert http(ns,N.stub(slot))=='10.77.3.6'
    assert http([],N.src(slot))=='10.77.3.6'
    assert udp(ns)=='10.77.3.6'
    assert wire_count(vpn)==baseline and N.status(slot) is not None
    usage.poll()
    before=usage.describe(slot,node)['total']
    assert before['rx']>0 and before['tx']>0
    print('PASS pinned local binaries, fresh AWG peer, imported encrypted profile, HTTP and UDP via provider address',flush=True)
    N.save(dict(nodes={str(slot):dict(node,disabled=True)}))
    for _ in range(2):N.sync_imports(N.settings())
    assert not N.import_ready(slot,node)
    N.save(dict(nodes={str(slot):node}))
    assert not http(ns,N.stub(slot)) and udp(ns)=='blocked'
    assert wire_count(vpn)==baseline
    usage=N.ExitUsage()
    usage.poll()
    assert usage.describe(slot,node)['total']==before
    N.sync_imports(N.settings())
    assert N.import_ready(slot,node)
    assert http(ns,N.stub(slot))=='10.77.3.6'
    assert udp(ns)=='10.77.3.6'
    usage.poll()
    after=usage.describe(slot,node)['total']
    assert all(after[k]>before[k] for k in ('rx','tx'))
    print('PASS persistent upload and download counters across AWG interface and monitoring restarts',flush=True)
    server.terminate()
    server.wait(timeout=4)
    assert not http(ns,N.stub(slot)) and udp(ns)=='blocked'
    assert wire_count(vpn)==baseline
    assert http([],'9.9.9.1')=='9.9.9.1' and wire_count(vpn)>baseline
    print('PASS interface loss, automatic tunnel recreation path and remote failure, no packets leaked to the working plain path')

try:
    with tempfile.TemporaryDirectory() as folder:scenario(Path(folder))
finally:
    N.stop_import(slot)
    for p in reversed(procs):
        if p.poll() is not None:continue
        p.terminate()
        try:p.wait(timeout=3)
        except sp.TimeoutExpired:p.kill();p.wait()
