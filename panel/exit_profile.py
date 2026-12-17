"""One independent exit-side installation per peer. Never reuse another ingress's directory."""
import base64,fcntl,hashlib,ipaddress as ip,json,os,re,secrets,shutil,socket,subprocess as sp,sys
from pathlib import Path
import relay as R

ROOT=Path('/etc/myproxy-exits')
BIN=Path('/usr/local/lib/myproxy-exits')
UNITS=Path('/etc/systemd/system')
LEGACY=Path('/etc/awg-link')
FORWARD=Path('/etc/sysctl.d/82-myproxy-exit.conf')
def require(b,why):
    if not b:raise RuntimeError(why)
def ident(n):
    require(type(n) is int and 1<=n<=220,'Invalid tunnel slot')
    return 'mpx'+str(n)
def port(n):return 54000+n
def service(n):return 'myproxy-exit-'+ident(n)+'.service'
def net(n):return ip.ip_network(f'10.221.{n}.0/30')
def init(n):
    R.IF=ident(n);R.TABLE='myproxy_exit_'+str(n);R.OWNER='myproxy-exit-v1-'+str(n)
    R.D=ROOT/str(n);R.B=BIN/str(n);R.STATE=R.D/'settings.json';R.CFG=R.D/'link.conf'
    R.UNIT=UNITS/service(n)
def lock():
    if os.geteuid()!=0 or os.uname().machine!='x86_64' or not Path('/dev/net/tun').is_char_device() or not Path('/run/systemd/system').is_dir():
        raise RuntimeError('Нужен Debian x86_64, root, systemd и TUN.')
    fd=open('/run/myproxy-exit.lock','w')
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return fd
def deps():
    if not all(shutil.which(x) for x in ('ip','iptables','curl','nft','sysctl','ping')):
        env=dict(os.environ,DEBIAN_FRONTEND='noninteractive',NEEDRESTART_MODE='l')
        for args in (['apt-get','-qq','update'],['apt-get','--no-remove','-y','--no-install-recommends','install','iptables','nftables','iproute2','curl','ca-certificates','procps','iputils-ping']):
            sp.run(args,env=env,check=True,stdout=sp.DEVNULL,timeout=180)
def unavailable():
    routes=[ip.ip_network(r['dst'],strict=False) for r in json.loads(R.cmd('ip','-j','-4','route')) if r.get('dst','default')!='default']
    tables=set(R.cmd('nft','list','tables').splitlines())
    used=set()
    for n in range(1,221):
        if any(p.exists() for p in (ROOT/str(n),BIN/str(n),UNITS/service(n),Path('/sys/class/net')/ident(n))) or 'table inet myproxy_exit_'+str(n) in tables or any(net(n).overlaps(r) for r in routes):
            used.add(n)
    # A stopped peer keeps its reservation as well.
    for d in [LEGACY,*ROOT.glob('[0-9]*')]:
        if not (d/'settings.json').is_file():continue
        c=json.loads((d/'settings.json').read_text())
        for n in range(1,221):
            if ip.ip_address(c['local']) in net(n) or c['port']==port(n):used.add(n)
    for ln in R.cmd('ss','-H','-uan').splitlines():
        value=ln.split()[3].rsplit(':',1)[-1]
        if value.isdigit() and 54000<int(value)<=54220:used.add(int(value)-54000)
    return sorted(used)
def keypair(location):
    sk=R.cmd(location/'musl',location/'awg','genkey')+'\n'
    return sk,R.cmd(location/'musl',location/'awg','pubkey',data=sk,masked=True)
def fingerprint(pub):
    return 'SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(R.key(pub))).digest()).decode().rstrip('=')
def config(n,mode,peer):
    require(mode in ('reverse4','ssh6'),'Mode')
    wan,v4=R.route('-4',peer if mode=='reverse4' else '1.1.1.1')
    require(ip.IPv4Address(v4).is_global,'Public IPv4 required')
    c=dict(role='eu',port=port(n),peerport=53200+n,transport=mode,wan=wan,v4=v4,exit4=v4,
           local=str(net(n)[2]),other=str(net(n)[1]),armed=False,container='',paths=[],inside_port=0)
    if mode=='reverse4':c.update(peer4=str(ip.IPv4Address(peer)))
    else:
        dev,v6=R.route('-6',peer)
        require(ip.IPv6Address(v6).is_global,'Global IPv6 required')
        c.update(peer6=str(ip.IPv6Address(peer)),wan6=dev,v6=v6)
    return c
def unit(n):
    return f"""# {R.OWNER}
[Unit]
Description=MyProxy exit {n}
After=network-online.target nftables.service docker.service
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=exec
ExecStartPre=/usr/bin/python3 -B {R.B}/exit_profile.py guard {n}
ExecStart={R.B}/amneziawg-go -f {R.IF}
ExecStartPost=/usr/bin/python3 -B {R.B}/exit_profile.py up {n}
Restart=always
RestartSec=5
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
ProtectHome=yes
PrivateTmp=yes
LimitCORE=0
UMask=0077
[Install]
WantedBy=multi-user.target
"""
def install(n,c,private,pub,shared,files):
    init(n)
    require(n not in unavailable(),'Slot already in use')
    require(not R.D.exists() and not R.B.exists() and not R.UNIT.exists(),'Already installed')
    family=socket.AF_INET if c['transport']=='reverse4' else socket.AF_INET6
    with socket.socket(family,socket.SOCK_DGRAM) as s:s.bind(('0.0.0.0' if family==socket.AF_INET else '::',port(n)))
    for name,digest in R.HASH.items():require(R.hashof(files[name])==digest,'Checksum '+name)
    R.nft(c,True)
    R.D.mkdir(mode=0o700,parents=True);R.B.mkdir(mode=0o700,parents=True)
    for d in (R.D,R.B):R.put(d/'.owner',R.OWNER)
    for name in (*R.HASH,'relay.py','exit_profile.py'):R.put(R.B/name,files[name],0o755 if name in R.HASH else 0o600)
    R.put(R.D/'private',R.key(private.strip())+'\n')
    R.put(R.D/'shared',shared)
    R.put(R.CFG,R.render(c,pub,shared))
    R.save(c)
    if not FORWARD.exists():R.put(FORWARD,'net.ipv4.ip_forward = 1\n',0o644)
    if R.cmd('sysctl','-n','net.ipv4.ip_forward')!='1':
        R.cmd('sysctl','-qw','net.ipv4.ip_forward=1')
    R.put(R.UNIT,unit(n),0o644)
    R.cmd('systemctl','daemon-reload')
    R.cmd('systemctl','enable','--now',service(n),timeout=60)
def activate(n,action):
    init(n)
    require((R.D/'.owner').read_text()==R.OWNER and (R.B/'.owner').read_text()==R.OWNER,'Not a managed profile')
    c=R.state()
    require(c['role']=='eu' and c['port']==port(n) and c['local']==str(net(n)[2]) and c['other']==str(net(n)[1]),'Mismatched profile')
    if action=='guard':R.nft(c)
    elif action=='up':
        R.ready(c)
        if c['transport']=='reverse4':
            R.cmd('ping','-4','-I',R.IF,'-c','1','-W','2',c['other'],soft=True)
    else:raise ValueError('action')
if __name__=='__main__':activate(int(sys.argv[2]),sys.argv[1])
