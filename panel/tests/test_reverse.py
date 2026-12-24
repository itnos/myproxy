"""Offline AmneziaWG IPv4 initiation test with the installed panel binaries.

On the ingress VPS: unshare --mount --net --propagation private python3 -B tests/test_reverse.py
No production addresses, configuration files or credentials are used.
"""
import base64, hashlib, json, os, secrets, socket, subprocess as sp, sys, tempfile, time
from pathlib import Path

if not __debug__: raise SystemExit('Assertions required')
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base))
import relay as R, exit_profile as E
from relay import cmd,put

def nsid(which,pid='self'):
    return os.readlink(f'/proc/{pid}/ns/{which}')
def offline(prefix):
    links=json.loads(cmd(*prefix,'ip','-j','addr'))
    # Some kernels precreate dormant tunnel devices in each new namespace.
    return (any(d['ifname']=='lo' for d in links) and
            all(d['ifname']=='lo' or (d['operstate']=='DOWN' and not d['addr_info']) for d in links)
            and not any(cmd(*prefix,'ip',family,'route','show','default') for family in ('-4','-6')))
assert nsid('net')!=nsid('net',1) and nsid('mnt')!=nsid('mnt',1) and offline([])
assert not any('shared:' in line.split(' - ')[0] for line in Path('/proc/self/mountinfo').read_text().splitlines() if line.split()[4]=='/')
cmd('mount','--make-rprivate','/')
cmd('mount','-t','tmpfs','-o','size=8m,mode=755','tmpfs','/run')
B=base/'bin'
for filename,expected in R.HASH.items():
    assert hashlib.sha256((B/filename).read_bytes()).hexdigest()==expected
awg=[B/'musl',B/'awg']
procs=[]
def child():
    p=sp.Popen(['unshare','-n','sleep','110'])
    procs.append(p)
    for _ in range(100):
        if nsid('net',p.pid)!=nsid('net'):break
        time.sleep(.01)
    prefix=['nsenter','-t',str(p.pid),'-n']
    assert nsid('net',p.pid) not in (nsid('net'),nsid('net',1)) and offline(prefix)
    return prefix
def veth(a,dev,b,other,network):
    cmd(*a,'ip','link','add',dev,'type','veth','peer','name',other)
    cmd(*a,'ip','link','set',other,'netns',b[2])
    for n,(ns,d) in enumerate(((a,dev),(b,other)),1):
        cmd(*ns,'ip','addr','add',network+str(n)+'/30','dev',d)
        cmd(*ns,'ip','link','set',d,'up')
def endpoint():
    return cmd(*awg,'show','rlab','endpoints').split()[-1]
def tun(ns,iface,ip,cfg):
    p=sp.Popen(ns+[B/'amneziawg-go','-f',iface],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    procs.append(p)
    for _ in range(60):
        if cmd(*ns,*awg,'show',iface,'public-key',soft=True) is not None:break
        time.sleep(.05)
    cmd(*ns,*awg,'setconf',iface,cfg,masked=True)
    cmd(*ns,'ip','addr','add',ip+'/30','dev',iface)
    cmd(*ns,'ip','link','set',iface,'mtu',1376,'up')
def line(s):
    print(s,flush=True)

try:
    ru=[];out=child();site=child()
    assert nsid('net',out[2])!=nsid('net',site[2])
    for ns in (ru,out,site):
        cmd(*ns,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=1','net.ipv6.conf.default.disable_ipv6=1')
        cmd(*ns,'ip','link','set','lo','up')
    veth(ru,'under1',out,'under2','192.0.2.')
    veth(out,'wan',site,'server','198.51.100.')
    for ns in (ru,out,site):
        assert not cmd(*ns,'ip','-6','addr','show') and not cmd(*ns,'ip','route','show','default')
    line('PASS three isolated network namespaces, IPv6 off, no external connection')
    cmd(*out,'sysctl','-qw','net.ipv4.ip_forward=1')
    cmd(*out,'nft','-f','-',data="""table ip lab_nat {
      chain post {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "elab" oifname "wan" ip saddr 10.221.48.1 snat to 198.51.100.1
      }
    }
    """)
    # The ingress may only reply to UDP flows already initiated from the exit.
    cmd('nft','-f','-',data="""table ip ingress_test {
      counter from_peer {}
      counter lost_replies {}
      chain observe {
        type filter hook input priority filter; policy accept;
        iifname "under1" udp sport 54048 udp dport 53248 counter name from_peer
      }
      chain restrict {
        type filter hook output priority filter; policy accept;
        oifname "under1" udp sport 53208 udp dport 54008 counter name lost_replies drop
        oifname "under1" meta l4proto udp ct state established counter accept
        oifname "under1" meta l4proto udp counter drop
      }
    }
    """)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind(('192.0.2.1',53001))
        try:s.sendto(b'guard-test',('192.0.2.2',51001))
        except PermissionError:pass
    assert 'counter packets 1 ' in cmd('nft','list','chain','ip','ingress_test','restrict')
    line('PASS unsolicited outbound UDP blocked at ingress')
    events=[]
    offer=E.PortOffer('192.0.2.1','192.0.2.2',[8,48,62],90,events.append)
    try:
        before=time.monotonic()
        n,proof=json.loads(cmd(*out,sys.executable,'-B','-c',"""
import sys,json
sys.path.insert(0,sys.argv[1])
import exit_profile as E
print(json.dumps(E.choose_pair('192.0.2.2','192.0.2.1',json.load(sys.stdin),[])))
""",base,data=json.dumps(offer.params()),masked=True))
        assert time.monotonic()-before>=sum(E._WAITS)
        assert n==48 and offer.confirmed(n,proof) and events==[E.retry_message(8)]
    finally:offer.close()
    lost=cmd('nft','list','counter','ip','ingress_test','lost_replies')
    assert 'packets '+str(len(E._WAITS))+' ' in lost,lost
    line('PASS first pair one-way, retries paced, second pair confirmed in both directions')
    with tempfile.TemporaryDirectory(dir='/run') as folder:
        paths=[Path(folder)/d for d in ('in','exit')]
        pubs=[]
        for d in paths:
            d.mkdir(mode=0o700)
            k=cmd(*awg,'genkey')+'\n'
            put(d/'private',k)
            pubs.append(cmd(*awg,'pubkey',data=k,masked=True))
        shared=''.join(base64.b64encode(secrets.token_bytes(32)).decode()+'\n' for _ in range(2))
        for i,path in enumerate(paths):
            R.D=path
            config=dict(role=('ru','eu')[i],port=(53248,54048)[i],other='10.221.48.'+str(2-i),transport='reverse4',peer4='192.0.2.'+str(2-i),peerport=(54048,53248)[i])
            cfg=R.render(config,pubs[1-i],shared)
            assert ('Endpoint = ' in cfg)==bool(i) and ('PersistentKeepalive' in cfg)==bool(i)
            put(path/'lab.conf',cfg)
        tun(ru,'rlab','10.221.48.1',paths[0]/'lab.conf')
        assert endpoint()=='(none)'
        line('PASS ingress has no configured address for the exit peer')
        tun(out,'elab','10.221.48.2',paths[1]/'lab.conf')
        # Model both directions of the installer's startup ping. An unanswered
        # datagram can trigger a separate keepalive from the receiving peer.
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as recv:
            recv.bind(('10.221.48.1',41010))
            recv.settimeout(6)
            echo=sp.Popen(out+[sys.executable,'-B','-c',"""
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as send:
    send.bind(('10.221.48.2',41011))
    send.settimeout(8)
    send.sendto(b'reverse4'*160,('10.221.48.1',41010))
    assert send.recvfrom(1500)==(b'reply'*256,('10.221.48.1',41010))
"""])
            procs.append(echo)
            assert recv.recvfrom(1500)==(b'reverse4'*160,('10.221.48.2',41011))
            recv.sendto(b'reply'*256,('10.221.48.2',41011))
            assert echo.wait(timeout=9)==0
        assert endpoint()=='192.0.2.2:54048'
        assert int(cmd(*awg,'show','rlab','latest-handshakes').split()[-1])>0
        line('PASS exit initiated over IPv4, ingress learned the authenticated peer endpoint')
        def from_peer():
            data=json.loads(cmd('nft','-j','list','counter','ip','ingress_test','from_peer'))
            return next(e['counter']['packets'] for e in data['nftables'] if 'counter' in e)
        time.sleep(1)
        before=from_peer()
        time.sleep(30)
        idle_packets=from_peer()-before
        assert idle_packets>0
        line('PASS packets from exit during 30s of application idle time: '+str(idle_packets))
        cmd('nft','insert','rule','ip','ingress_test','restrict','udp','sport','53248','udp','dport','54048','drop')
        def exchange(wait=3):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as recv:
                recv.bind(('10.221.48.1',41020))
                recv.settimeout(wait+2)
                client=sp.Popen(out+[sys.executable,'-B','-c',"""
import socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.bind(('10.221.48.2',41021))
    s.settimeout(float(sys.argv[1]))
    s.sendto(b'test',('10.221.48.1',41020))
    try:assert s.recvfrom(64)==(b'ack',('10.221.48.1',41020))
    except TimeoutError:sys.exit(2)
""",str(wait)])
                procs.append(client)
                packet,source=recv.recvfrom(64)
                assert (packet,source)==(b'test',('10.221.48.2',41021))
                recv.sendto(b'ack',source)
                return client.wait(timeout=5)
        assert exchange()==2
        # Change only the ports. The two interfaces, keys and /30 survive.
        cmd(*out,*awg,'set','elab','listen-port','54062','peer',pubs[0],'endpoint','192.0.2.1:53262',masked=True)
        cmd(*awg,'set','rlab','listen-port','53262')
        assert exchange()==0
        assert endpoint()=='192.0.2.2:54062'
        assert cmd(*awg,'show','rlab','listen-port')=='53262'
        assert cmd(*out,*awg,'show','elab','listen-port')=='54062'
        assert cmd(*awg,'show','rlab','peers')==pubs[1] and cmd(*out,*awg,'show','elab','peers')==pubs[0]
        line('PASS previous pair blocked, confirmed live port change on the same tunnel')
        # A long outage requires a fresh handshake. The exit starts first,
        # before the panel can open the new port, so the first attempt is lost.
        cmd(*out,*awg,'set','elab','peer',pubs[0],'remove',masked=True)
        fresh=paths[1]/'cold.conf'
        put(fresh,R.render(dict(config,port=54068,peerport=53268),pubs[0],shared))
        cmd(*out,*awg,'setconf','elab',fresh,masked=True)
        cmd(*out,sys.executable,'-B','-c',"""
import socket,time
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.sendto(b'cold',('10.221.48.1',41055))
    time.sleep(.3)
""")
        assert cmd(*out,*awg,'show','elab','latest-handshakes').split()[-1]=='0'
        cmd(*awg,'set','rlab','listen-port','53268')
        assert exchange(wait=13)==0
        assert endpoint()=='192.0.2.2:54068'
        assert int(cmd(*out,*awg,'show','elab','latest-handshakes').split()[-1])>0
        line('PASS new handshake after a lost first attempt during port change')
        cmd('ip','route','add','198.51.100.2/32','dev','rlab','src','10.221.48.1')
        cmd('ip','route','add','unreachable','198.51.100.2/32','metric','500')
        cmd('ip','route','add','198.51.100.2/32','via','192.0.2.2','dev','under1','metric','900')
        assert 'dev rlab' in cmd('ip','route','get','198.51.100.2')
        server=sp.Popen(site+[sys.executable,'-B','-u','-c',"""
import socket
with socket.socket() as s:
    s.bind(('198.51.100.2',18080));s.listen(1);s.settimeout(10);print('ready')
    c,addr=s.accept()
    with c:c.sendall(addr[0].encode())
"""],stdout=sp.PIPE,text=True)
        procs.append(server)
        assert server.stdout.readline().strip()=='ready'
        with socket.create_connection(('198.51.100.2',18080),timeout=5) as s:
            assert s.recv(64)==b'198.51.100.1'
        assert server.wait(timeout=3)==0
        line('PASS TCP from ingress through AWG to isolated test service, service observed exit IPv4')
        cmd('ip','link','set','rlab','down')
        cmd('ip','route','del','198.51.100.2/32','dev','rlab',soft=True)
        assert cmd('ip','route','get','198.51.100.2',soft=True) is None
        line('PASS isolated test route unreachable after tunnel down despite secondary direct route')
        cmd('ip','route','del','unreachable','198.51.100.2/32','metric','500')
        assert 'dev under1' in cmd('ip','route','get','198.51.100.2')
        line('PASS negative control, alternate path exists in the lab when the guard is removed')
finally:
    for p in reversed(procs):
        if p.poll() is not None:continue
        p.terminate()
        try:p.wait(3)
        except sp.TimeoutExpired:p.kill();p.wait()
