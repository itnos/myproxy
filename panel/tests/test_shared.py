"""Offline AmneziaWG IPv4 initiation test with the installed panel binaries.

On the ingress VPS: unshare --mount --net --propagation private python3 -B tests/test_shared.py
No production addresses, configuration files or credentials are used.
"""
import base64, hashlib, json, os, secrets, socket, subprocess as sp, sys, tempfile, time
from pathlib import Path

if not __debug__: raise SystemExit('Assertions required')
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base))
import relay as R
from relay import cmd,put

def nsid(which,pid='self'):
    return os.readlink(f'/proc/{pid}/ns/{which}')
def offline(prefix):
    return [d['ifname'] for d in json.loads(cmd(*prefix,'ip','-j','link'))]==['lo']
assert nsid('net')!=nsid('net',1) and nsid('mnt')!=nsid('mnt',1) and offline([])
assert not any('shared:' in line.split(' - ')[0] for line in Path('/proc/self/mountinfo').read_text().splitlines() if line.split()[4]=='/')
cmd('mount','--make-rprivate','/')
cmd('mount','-t','tmpfs','-o','size=8m,mode=755','tmpfs','/run')
cmd("mount","-t","sysfs","-o","ro,nosuid,nodev,noexec","sysfs","/sys")
B=base/'bin'
for filename,expected in R.HASH.items():
    assert hashlib.sha256((B/filename).read_bytes()).hexdigest()==expected
awg=[B/'musl',B/'awg']
procs=[]
def child():
    p=sp.Popen(['unshare','-n','sleep','75'])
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

import exit_profile as E, reverse_exit as installer, reverse as P, network as N
from unittest.mock import patch
try:
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        E.ROOT=d/'profiles';E.BIN=d/'lib';E.UNITS=d/'units';E.LEGACY=d/'legacy';E.FORWARD=d/'sysctl'
        E.UNITS.mkdir();E.LEGACY.mkdir()
        put(E.LEGACY/'settings.json',json.dumps(dict(local='10.221.1.2',port=51822)))
        files={name:(B/name).read_bytes() for name in R.HASH}
        for name in ('relay.py','exit_profile.py'):files[name]=(base/name).read_bytes()
        cmd('ip','link','set','lo','up')
        owners={};running={};others={}
        def isolated(*args,**kwargs):
            if args[0]=='systemctl':
                if args[1]=='disable':
                    assert args[-1]==E.service(3)
                    running[3].terminate();running[3].wait(3)
                return ''
            return cmd(*args,**kwargs)
        def connected(n):
            return cmd(*others[n],'ping','-4','-I',N.ifname(n),'-c','2','-W','2',N.other(n))
        with patch.object(R,'cmd',isolated):
            for n in (2,3):
                ingress=child();others[n]=ingress
                for ns in ([],ingress):
                    cmd(*ns,'ip','link','set','lo','up')
                    cmd(*ns,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=1','net.ipv6.conf.default.disable_ipv6=1')
                wan='w'+str(n);network='192.0.'+str(n)+'.'
                veth([],wan,ingress,'eth0',network)
                assert set(E.unavailable())==set(range(1,n))
                c=dict(wan=wan,role='eu',transport='reverse4',port=E.port(n),peerport=53200+n,local=N.other(n),other=N.src(n),v4=network+'1',peer4=network+'2',armed=False)
                inbound=dict(c,role='ru',wan='eth0',local=N.src(n),other=N.other(n),v4=c['peer4'],peer4=c['v4'],port=c['peerport'],peerport=c['port'])
                sk,pub=E.keypair(B);remote,pk=E.keypair(B);keys=P.shared()
                owners[n]=P.fingerprint(pk)
                R.D=d/('peer'+str(n));R.D.mkdir();put(R.D/'private',remote)
                cfg=R.D/'link.conf';put(cfg,R.render(inbound,pub,keys))
                N.nft(N.outbound_guard(n,inbound),ingress)
                tun(ingress,N.ifname(n),N.src(n),cfg)
                E.install(n,c,sk,pk,keys,files)
                E.activate(n,'guard')
                p=sp.Popen([R.B/'amneziawg-go','-f',R.IF],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
                procs.append(p);running[n]=p
                E.activate(n,'up')
                assert connected(n)
                assert n in E.unavailable()
                if n==2:
                    objects=[R.UNIT,R.CFG,R.D/'private',R.STATE,E.LEGACY/'settings.json']
                    original=[p.read_bytes() for p in objects]
                    line('PASS old slot reserved, first new pair online')
            assert connected(2) and connected(3)
            try:E.install(2,c,sk,pk,keys,files)
            except RuntimeError:pass
            else:raise AssertionError('occupied slot accepted')
            assert [p.read_bytes() for p in objects]==original and running[2].poll() is None
            line('PASS two independent IPv4 tunnels on one exit, duplicate slot refused')
            with patch('builtins.input',return_value='mpx3'):
                installer.leave(owners[3])
            assert not (E.ROOT/'3').exists() and 3 not in E.unavailable()
            assert [p.read_bytes() for p in objects]==original and running[2].poll() is None and connected(2)
            line('PASS second removed by key, first still passes traffic with unchanged config and process')
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
            try:p.wait(3)
            except sp.TimeoutExpired:p.kill();p.wait()
