"""Smoke test a new pair over isolated IPv6. Run only in unshare -mn."""
import os,sys,subprocess as sp,time,base64,json,secrets,tempfile,types
from pathlib import Path
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base))
import network as N
from relay import cmd,put
assert all(os.readlink('/proc/self/ns/'+n)!=os.readlink('/proc/1/ns/'+n) for n in ['mnt','net'])
assert len(json.loads(cmd('ip','-j','link')))==1
cmd('mount','--make-rprivate','/')
cmd('mount','-t','tmpfs','-o','mode=755','tmpfs','/run')
cmd('ip','link','set','lo','up')
peer=sp.Popen(['unshare','-n','sleep','55'])
procs=[peer]
try:
    ns=['nsenter','-t',str(peer.pid),'-n']
    for _ in range(50):
        time.sleep(.015)
        if os.readlink(f'/proc/{peer.pid}/ns/net')!=os.readlink('/proc/self/ns/net'): break
    cmd('ip','link','add','left','type','veth','peer','name','right')
    cmd('ip','link','set','right','netns',peer.pid)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);N.B=base/'bin'
        shared=''.join(base64.b64encode(secrets.token_bytes(32)).decode()+'\n' for _ in range(2))
        R=N.R
        configs=[]
        for i,(pre,dev,iface) in enumerate([([], 'left','mpawg1'),(ns,'right','mpaway')]):
            cmd(*pre,'ip','link','set','lo','up')
            cmd(*pre,'ip','link','set',dev,'up')
            cmd(*pre,'ip','-6','addr','add','2001:db8::'+str(i+1)+'/64','dev',dev,'nodad')
            role='ru' if not i else 'eu'
            c=dict(role=role,armed=False,port=53201 if not i else 51822,peerport=51822 if not i else 53201,
                v6='2001:db8::'+str(i+1),peer6='2001:db8::'+str(2-i),wan=dev,wan6=dev,v4='192.0.2.2',
                local='10.221.1.'+str(1+i),other='10.221.1.'+str(2-i))
            sec=cmd(N.B/'musl',N.B/'awg','genkey')+'\n'
            pub=cmd(N.B/'musl',N.B/'awg','pubkey',data=sec,masked=True)
            folder=d/role;folder.mkdir();put(folder/'private',sec)
            configs.append((pre,iface,c,folder,pub))
        for i,(pre,iface,c,folder,pub) in enumerate(configs):
            R.D=folder
            put(folder/'link.conf',R.render(c,configs[1-i][4],shared))
            if i==0:
                N.nft(N.outbound_guard(1,c));N.host_policy(1)
            else:
                R.TABLE='test_egress';R.IF=iface;N.nft(R.firewall(c),ns)
            procs.append(sp.Popen(pre+[str(N.B/'amneziawg-go'),'-f',iface],stdout=sp.DEVNULL,stderr=sp.DEVNULL))
            for _ in range(65):
                if cmd(*pre,N.B/'musl',N.B/'awg','show',iface,'public-key',soft=True) is not None:break
                time.sleep(.1)
            cmd(*pre,N.B/'musl',N.B/'awg','setconf',iface,folder/'link.conf',masked=True)
            cmd(*pre,'ip','addr','add',c['local']+'/30','dev',iface)
            cmd(*pre,'ip','link','set',iface,'mtu',1376,'up')
            if i==0: cmd('ip','-4','route','replace','default','dev',iface,'src',c['local'],'table',49001)
        ok=cmd('ping','-I','mpawg1','-W','2','-c','4','10.221.1.2',soft=True)
        assert ok and N.status(1) is not None, 'No reply on tunnel'
        print('PASS real AWG binaries, new keys, IPv6 transport and tunneled ping in isolated namespaces')
finally:
    for proc in reversed(procs):
        proc.terminate()
        try: proc.wait(3)
        except sp.TimeoutExpired: proc.kill();proc.wait()
