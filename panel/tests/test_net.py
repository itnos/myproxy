"""Run as unshare -n python3 -B tests/test_net.py. Never in initial network namespace."""
import os, sys, json, subprocess, time, socket
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N
from network import cmd
if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net'):
    raise SystemExit('Только в отдельном сетевом пространстве имён.')
# В чистом пространстве имён ядро может создать выключенные туннели.
assert not cmd('ip','route') and not cmd('ip','-6','route')
assert all(v['ifname']=='lo' or (v['operstate']=='DOWN' and 'UP' not in v['flags']
           and v['ifname'] in {'tunl0','gre0','gretap0','erspan0','ip_vti0','ip6_vti0','sit0','ip6tnl0','ip6gre0'})
           for v in json.loads(cmd('ip','-j','link')))
cmd('ip','link','set','lo','up')
def child():
    proc=subprocess.Popen(['unshare','-n','sleep','75'])
    for i in range(30):
        time.sleep(.02)
        if os.readlink('/proc/'+str(proc.pid)+'/ns/net')!=os.readlink('/proc/self/ns/net'): break
    return proc,['nsenter','-t',str(proc.pid),'-n']
vpn,ns=child()
client,cs=child()
exitp,ex=child()
def link(p1,p2,name,remote,addr,peer):
    cmd(*p1,'ip','link','add',name,'type','veth','peer','name',remote)
    cmd(*p1,'ip','link','set',remote,'netns',str(p2[2]))
    for space,dev,ip in [(p1,name,addr),(p2,remote,peer)]:
        cmd(*space,'ip','addr','add',ip,'dev',dev)
        cmd(*space,'ip','link','set',dev,'up')
try:
    for space in ([],ns,cs,ex):
        cmd(*space,'ip','link','set','lo','up')
        cmd(*space,'sysctl','-qw','net.ipv4.ip_forward=1')
        cmd(*space,'sysctl','-qw','net.ipv4.conf.all.rp_filter=0')
    link(ns,cs,'awg0','client','10.8.1.254/24','10.8.1.1/24')
    cmd(*cs,'ip','route','add','default','via','10.8.1.254')
    for j in (2,3): cmd(*cs,'ip','addr','add','10.8.1.'+str(j)+'/32','dev','client')
    # Simulated original IL and independent CZ endpoints
    link(ns,ex,'eth1','original','172.29.172.2/24','172.29.172.1/24')
    cmd(*ns,'ip','route','add','default','via','172.29.172.1')
    cmd(*ns,'iptables','-t','nat','-A','POSTROUTING','-o','eth1','-j','MASQUERADE')
    link([],ex,'mpawg1','alternate','10.221.1.1/30','10.221.1.2/30')
    cmd(*ex,'ip','addr','add','198.51.100.100/32','dev','lo')
    cmd('ip','route','add','default','dev','mpawg1','table','49001')
    cmd('sysctl','-qw','net.ipv4.conf.mpawg1.rp_filter=2')
    c=dict(wan='ens3',wan6='ens3',v6='2001:db8::1',peer6='2001:db8::2',port=53201,peerport=51822,role='ru',armed=False,local=N.src(1),other=N.other(1))
    N.nft(N.outbound_guard(1,c))
    N.host_policy(1)
    N.attach(1,vpn.pid,ns)
    N.attach(1,vpn.pid,ns)
    N.nft(N.classifier({'10.8.1.1':0,'10.8.1.2':1,'10.8.1.3':None}),ns)
    code="import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('198.51.100.100',9458));print('ok',flush=True)\nwhile True:\n d,a=s.recvfrom(120);s.sendto(a[0].encode(),a)"
    responder=subprocess.Popen(ex+['python3','-u','-c',code],stdout=subprocess.PIPE,text=True)
    assert responder.stdout.readline().strip()=='ok'
    def probe(i,expected):
        script="import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1);s.bind(('10.8.1."+str(i)+"',27135));s.sendto(b'test',('198.51.100.100',9458))\ntry: print(s.recvfrom(90)[0].decode())\nexcept OSError: print('blocked')"
        got=cmd(*cs,'python3','-c',script)
        assert got==expected,(i,expected,got)
    probe(1,'172.29.172.2');probe(2,'10.221.1.1');probe(3,'blocked')
    # Два клиента используют один и тот же первый сервер, но разные пороги.
    # Сверяем реальный источник UDP на другой стороне, включая исходный выход 0.
    clock=[0]
    N.health=N.ExitHealth(lambda:clock[0])
    st=dict(nodes={'0':{},'1':{}},rules={'HQ':'chain:1,0@300'},default='chain:1,0',paused=['off'])
    peers={'10.8.1.1':('Office-Router','a'),'10.8.1.2':('HQ-Phone','b'),'10.8.1.3':('HQ-PC','off')}
    def switch(at,good=True):
        clock[0]=at
        N.health.record(0,st['nodes']['0'],True)
        N.health.record(1,st['nodes']['1'],good)
        snap=N.snapshot(st)
        N.nft(N.classifier(N.assignments(snap,peers)),ns)
        N._applied=N.routing_health(snap)
    switch(0)
    probe(1,'10.221.1.1');probe(2,'10.221.1.1')
    switch(30,False);switch(90,False)
    probe(1,'172.29.172.2');probe(2,'10.221.1.1');probe(3,'blocked')
    switch(120);switch(180);switch(239)
    probe(1,'172.29.172.2');probe(2,'10.221.1.1')
    switch(240)
    probe(1,'10.221.1.1')
    st['nodes']['1']['disabled']=True
    switch(241)
    probe(1,'172.29.172.2');probe(2,'172.29.172.2')
    st['nodes']['0']['disabled']=True
    switch(242)
    probe(1,'blocked');probe(2,'blocked')
    print('PASS независимые задержки, возврат, пауза, ручное выключение и блокировка всех выходов')
    N.nft(N.classifier({}),ns)
    for addr in (1,2,3):probe(addr,'blocked')
    N.nft(N.classifier({'10.8.1.1':0,'10.8.1.2':1,'10.8.1.3':None}),ns)
    probe(1,'172.29.172.2');probe(2,'10.221.1.1');probe(3,'blocked')
    cmd('ip','link','set','mpawg1','down')
    probe(2,'blocked'); probe(1,'172.29.172.2')
    cmd('ip','link','del','mpawg1')
    probe(2,'blocked')
    cmd(*ns,'ip','link','del',N.b(1))
    probe(2,'blocked'); probe(1,'172.29.172.2')
    print('PASS IL path, separate exit, unmatched, link down, interface gone, bridge gone, IL preserved')
finally:
    for p in (vpn,client,exitp,locals().get('responder')):
        if p: p.terminate();p.wait()
