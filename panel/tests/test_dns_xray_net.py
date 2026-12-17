"""Optional VLESS + DNS integration test. Only under unshare -n in an offline container."""
import json,os,sys,subprocess,tempfile,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N
from network import cmd
if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net'):
    raise SystemExit('Run with unshare -n in a disposable offline test container.')
assert not cmd('ip','route','show','default')
assert all(x['ifname']=='lo' or x['operstate']=='DOWN' for x in json.loads(cmd('ip','-j','link')))
S='/usr/local/bin/sing-box'
children=[]
def run(args,**opts):
    p=subprocess.Popen(args,**opts)
    children.append(p)
    return p
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=3)
        except subprocess.TimeoutExpired:p.kill();p.wait()

# The same name yields a different IP at each exit. The HTTP response
# includes both the actual web exit and the last octet returned by DNS.
responder="""import socket,threading,http.server,sys
tag=sys.argv[1]
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(('1.1.1.1',53))
def answer():
    while True:
        msg,addr=sock.recvfrom(4096)
        with open(sys.argv[2],'a') as f:f.write(tag)
        q=msg[12:msg.index(b'\\0',12)+5]
        if q[-4:]!=bytes.fromhex('00010001'):continue
        data=msg[:2]+bytes.fromhex('81800001000100000000')+q+bytes.fromhex('c00c000100010000003c0004')+socket.inet_aton('8.8.4.'+tag)
        sock.sendto(data,addr)
threading.Thread(target=answer,daemon=True).start()
class HTTP(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers()
        self.wfile.write((tag+'/'+self.connection.getsockname()[0].split('.')[-1]).encode())
    def log_message(self,*args):pass
s=http.server.HTTPServer(('',80),HTTP)
print('ready',flush=True)
s.serve_forever()
"""
def create(n,log):
    child=run(['unshare','-n','sleep','90'])
    for _ in range(60):
        if os.readlink('/proc/'+str(child.pid)+'/ns/net')!=os.readlink('/proc/self/ns/net'):break
        time.sleep(.02)
    ns=['nsenter','-t',str(child.pid),'-n']
    dev=N.ifname(n)
    cmd('ip','link','add',dev,'type','veth','peer','name','peer')
    cmd('ip','link','set','peer','netns',child.pid)
    for prefix,name,addr in [([],dev,N.src(n)),(ns,'peer',N.other(n))]:
        cmd(*prefix,'ip','addr','add',addr+'/30','dev',name)
        cmd(*prefix,'ip','link','set',name,'up')
        cmd(*prefix,'sysctl','-qw','net.ipv4.conf.'+name+'.rp_filter=2')
    cmd(*ns,'ip','link','set','lo','up')
    for ip in ['1.1.1.1','8.8.4.1','8.8.4.2','8.8.4.3']:
        cmd(*ns,'ip','addr','add',ip+'/32','dev','lo')
    if n==3:cmd('ip','route','add','default','via',N.other(n),'dev',dev)
    else:
        N.host_policy(n)
        cmd('ip','route','add','default','via',N.other(n),'dev',dev,'table',49000+n)
    p=run(ns+['python3','-u','-c',responder,str(n),str(log)],stdout=subprocess.PIPE,text=True)
    assert p.stdout.readline().strip()=='ready'

def start(path,raw):
    path.write_text(raw)
    p=run([S,'run','-c',str(path)])
    time.sleep(.45)
    assert p.poll() is None
    return p

def request(i,host='example.org'):
    p=subprocess.run(['curl','-q','--noproxy','','--socks5-hostname','127.0.0.1:'+str(19000+i),
                      '--max-time','3','-fs','http://'+host+'/'],stdout=subprocess.PIPE,text=True)
    return p.stdout if not p.returncode else None

def test(base):
    log=base/'dns'
    log.touch()
    cmd('ip','link','set','lo','up')
    for n in (1,2,3):create(n,log)
    assert N.dns_probe(1) and N.dns_probe(2)
    assert log.read_text()=='12'
    policy=dict(enabled=True,default='client',unknown='client',rules=[],lists=[],dns=dict(servers=[2],delay=60))
    st=dict(active={'CZ':1,'IL':2},rules={'CZ':'CZ','IL':'IL'},default=None,
            nodes={'1':dict(uid='one'),'2':dict(uid='two')},domainRouting=policy)
    peers={'10.8.1.1':('CZ-One','a'*24),'10.8.1.2':('IL-Two','b'*24)}
    rows={};outs=[];ins=[];rules=[]
    for i,(_,owner) in enumerate(peers.values(),1):
        tag=str(i)*24
        key=str(uuid.uuid4())
        rows[tag]=dict(client=owner,uuid=key,paused=False)
        ins.append(dict(type='socks',tag='in'+tag,listen='127.0.0.1',listen_port=19000+i))
        outs.append(dict(type='vless',tag='out'+tag,server='127.0.0.1',server_port=N.XRAY_PORT,
                         uuid=key,transport=dict(type='ws',path='/xray/v1/connect')))
        rules.append(dict(inbound=['in'+tag],action='route',outbound='out'+tag))
    start(base/'client.json',json.dumps(dict(log=dict(disabled=True),inbounds=ins,outbounds=outs,route=dict(rules=rules))))
    clock=[0]
    N.dns_health=N.ExitHealth(lambda:clock[0])
    def record(good):
        for n in (1,2):N.dns_health.record(n,st['nodes'][str(n)],n in good)
    def stage(expected):
        raw,bindings=N.xray_config(st,rows,peers)
        N.nft(N.xray_guard(bindings))
        server=start(base/'entry.json',raw)
        log.write_text('')
        for i,want in enumerate(expected,1):
            got=request(i)
            assert got==want,(i,want,got,log.read_text())
        assert log.read_text()==''.join(x[-1] for x in expected if x),log.read_text()
        assert request(1,'8.8.4.2')=='1/2'
        stop(server)
        print('PASS VLESS, HTTP/DNS exits',expected,flush=True)
    record([1,2]);stage(['1/1','2/2'])
    for t in (30,60,90):clock[0]=t;record([2])
    stage(['1/2','2/2'])
    for t in (120,150,180):clock[0]=t;record([])
    stage([None,None])
    for t in (210,240,270,300,330):clock[0]=t;record([1])
    stage(['1/1',None])
    # Automatic mode allows the second owner's DNS to use exit 1 without
    # changing either HTTP path. This also covers upgrade from an empty list.
    del policy['dns']
    stage(['1/1','2/1'])
    policy['dns']=dict(mode='auto')
    stage(['1/1','2/1'])
    for t in (360,390,420):clock[0]=t;record([])
    stage([None,None])

try:
    with tempfile.TemporaryDirectory() as temp:test(Path(temp))
finally:
    for p in reversed(children):stop(p)
