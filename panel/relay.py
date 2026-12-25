#!/usr/bin/python3
"""Privileged half of the two-host AWG relay installer. No private keys on stdout."""
import base64, hashlib, ipaddress as ip, json, os, re, shutil, socket, subprocess as sp, sys, tempfile, time
from pathlib import Path
os.umask(0o077)
os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
os.environ['LC_ALL']='C'
D=Path('/etc/awg-link')
B=Path('/usr/local/lib/awg-link')
UNIT=Path('/etc/systemd/system/awg-link.service')
GUARD=Path('/etc/systemd/system/awg-link-guard.service')
CHECK_DOCKER=Path('/etc/systemd/system/docker.service.d/84-awg-link.conf')
PASS='0xbc22'
STATE=D/'settings.json'
CFG=D/'link.conf'
IF='awg-link'
TAB='48161'
SINKTAB='48162'
SINK='awg-sink'
MARK='0xbc21'
TABLE='awg_link'
OWNER='awg-link-pair-v1'
HASH={
    'amneziawg-go':'4e2993bab96f521f8a04a1a312da732db97b8f1dca10fdd78d524fa891283258',
    'awg':'9a4db8f57e562fd5a8f3347343b9b6366cdf34ce876a52a55d2414d2969cbeeb',
    'musl':'0ad2aef352c25467ccc2958c254d6c68e5925bc8265700fc109430f54db0b8e6'}
def need(ok,why):
    if not ok: raise RuntimeError(why)
def cmd(*args, data=None, soft=False, binary=False, masked=False, timeout=35):
    p=sp.run([str(x) for x in args],input=data,stdout=sp.PIPE,stderr=sp.PIPE,
             text=not binary,timeout=timeout)
    if p.returncode and not soft:
        msg='private input hidden' if masked else str(p.stderr or p.stdout)[:600]
        raise RuntimeError(str(args[0])+' '+str(args[1] if len(args)>1 else '')+' '+msg)
    if soft and p.returncode: return None
    return p.stdout if binary else p.stdout.strip()
def put(p,s,mode=0o600):
    raw=s.encode() if isinstance(s,str) else s
    if p.is_file() and not p.is_symlink() and p.read_bytes()==raw:
        os.chmod(p,mode)
        return False
    fd,t=tempfile.mkstemp(dir=p.parent,prefix='.new.')
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.chmod(t,mode); os.replace(t,p)
    finally:
        if os.path.exists(t): os.unlink(t)
    return True
def save(c): put(STATE,json.dumps(c,indent=2,sort_keys=True)+'\n')
def hashof(b): return hashlib.sha256(b).hexdigest()
def awg(*args,**kw): return cmd(B/'musl',B/'awg',*args,**kw)
def state():
    need(STATE.exists(),'Not initialized')
    return json.loads(STATE.read_text())
def ours():
    for d in (D,B):
        if d.exists():
            need(not d.is_symlink() and (d/'.owner').is_file() and (d/'.owner').read_text()==OWNER,'Not managed: '+str(d))
    for u in (UNIT,GUARD,CHECK_DOCKER):
        if u.exists(): need(not u.is_symlink() and u.read_text().startswith('# '+OWNER+'\n'),'Unit already used')
def netinfo(name,inside=None,*,timeout=35):
    need(re.fullmatch('[a-zA-Z0-9_.-]+',name) is not None,'Container name')
    raw=cmd('docker','inspect','-f','{{.State.Pid}} {{json .NetworkSettings.Networks}} {{json .NetworkSettings.Ports}}',name,timeout=timeout)
    pid,net,ports=raw.split(' ',2)
    need(int(pid)>0,'AWG container stopped')
    ports=[int(x.split('/')[0]) for x,v in json.loads(ports).items() if x.endswith('/udp') and v]
    if inside:ports=[p for p in ports if p==inside]
    need(len(ports)==1,'Unable to confirm VPN port')
    paths=[]
    for key,v in json.loads(net).items():
        addr=str(ip.IPv4Address(v['IPAddress']))
        via=json.loads(cmd('ip','-j','-4','route','get',addr,timeout=timeout))[0]
        dev=via['dev']
        need('gateway' not in via and re.fullmatch('[A-Za-z0-9_.-]{1,15}',dev),'Docker interface')
        paths.append([dev,addr])
    need(paths,'No Docker IPv4 addresses')
    return int(pid),sorted(paths),ports[0]
def route(family,peer):
    r=json.loads(cmd('ip','-j',family,'route','get',peer))[0]
    need(re.fullmatch('[A-Za-z0-9_.-]{1,15}',r['dev']),'Invalid interface')
    return r['dev'],r['prefsrc']
def pre(q):
    ours()
    for t in ('docker','nsenter','curl','iptables','ip','nft','systemctl','sysctl'):
        need(shutil.which(t),'Missing '+t)
    need(os.uname().machine=='x86_64' and Path('/dev/net/tun').is_char_device(),'Linux amd64 and TUN required')
    need(cmd('sysctl','-n','net.ipv4.ip_forward')=='1','IPv4 forwarding required')
    need(cmd('sysctl','-n','net.ipv4.conf.all.rp_filter')!='1','Strict rp_filter on all')
    need(q['role'] in ('ru','eu'),'Unknown role')
    v4=str(ip.IPv4Address(q['v4']))
    dev4,src4=route('-4','1.1.1.1')
    need(v4==src4,'Check public IPv4, expected '+v4+' got '+src4)
    addrs=[x['local'] for e in json.loads(cmd('ip','-j','-6','addr','show','scope','global')) for x in e['addr_info'] if x.get('local') and ip.IPv6Address(x['local']).is_global and 'tentative' not in x.get('flags',[])]
    if q.get('v6'):
        v6=str(ip.IPv6Address(q['v6']))
        need(v6 in addrs,'IPv6 missing')
    else:
        need(len(addrs)==1,'Specify v6 for host with multiple addresses')
        v6=addrs[0]
    port=q['port']
    need(type(port)==int and 1024<=port<=65535,'Port')
    sub=ip.IPv4Network(q['net'])
    need(sub.prefixlen==30 and sub.is_private,'Need a private /30')
    local=str(sub[1 if q['role']=='ru' else 2])
    other=str(sub[2 if q['role']=='ru' else 1])
    pid,paths,inner=netinfo(q['container']) if q['role']=='ru' else (0,[],0)
    need(inner!=port,'UDP port conflict')
    old=state() if STATE.exists() else {}
    if old:
        for k,v in [('role',q['role']),('v4',v4),('v6',v6),('port',port),('local',local),('container',q['container'])]:
            need(old[k]==v,'Existing link has different '+k)
    else:
        need(not Path('/sys/class/net/'+IF).exists() and cmd('nft','list','table','inet',TABLE,soft=True) is None,'Link resources already in use')
        for tab in (TAB,SINKTAB):
            need(not cmd('ip','-4','route','show','table',tab,soft=True),'Route table already in use')
        need(not Path('/sys/class/net/'+SINK).exists(),'Reserved interface in use')
        need(not any(x['priority'] in range(4809,4814+2*len(paths)) for x in json.loads(cmd('ip','-j','-4','rule','show'))),'Routing priority already in use')
        for r in json.loads(cmd('ip','-j','-4','route','show','table','main')):
            if r.get('dst','default')!='default':
                need(not sub.overlaps(ip.ip_network(r['dst'],strict=False)),'Route overlap')
    if not Path('/sys/class/net/'+IF).exists():
        with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as s: s.bind(('::',port))
    return dict(role=q['role'],wan=dev4,v4=v4,v6=v6,port=port,local=local,other=other,
                paths=paths,inside_port=inner,container=q['container'],armed=old.get('armed',False))
def prepare(q,source):
    c=pre(q)
    dev6,src=route('-6',str(ip.IPv6Address(q['peer6'])))
    need(src==c['v6'],'Unexpected IPv6 route')
    c.update(wan6=dev6,peer6=q['peer6'],peerport=q['peerport'],exit4=q['exit4'])
    nft(c,True)
    if c["role"]=="ru": nft({**c,"armed":True},True)
    for d in (D,B):
        if not d.exists():
            d.mkdir(mode=0o700,parents=True)
            put(d/'.owner',OWNER)
    for name,digest in HASH.items():
        path=B/name
        if path.exists():
            need(hashof(path.read_bytes())==digest,'Changed binary '+name)
        else:
            src='/lib/ld-musl-x86_64.so.1' if name=='musl' else '/usr/bin/'+name
            body=cmd('docker','exec',q['container'],'cat',src,binary=True)
            need(hashof(body)==digest,'Verify installed AWG version and hash before use: '+name)
            put(path,body,0o700)
    put(B/'node.py',source,0o700)
    need('v3.1.' in awg('--version'),'AWG 3.1 required')
    if not (D/'private').exists():
        put(D/'private',awg('genkey')+'\n')
    pub=awg('pubkey',data=(D/'private').read_text(),masked=True)
    keyid=hashof((D/'shared').read_bytes()) if (D/'shared').exists() else None
    return {'details':c,'pub':pub,'shared_id':keyid,'active':CFG.exists()}
def key(s):
    need(len(base64.b64decode(s,validate=True))==32,'Invalid key')
    return s
def render(c,pub,shared):
    private=key((D/'private').read_text().strip())
    psk,hpk=[key(v) for v in shared.splitlines()]
    allowed='0.0.0.0/0' if c['role']=='ru' else c['other']+'/32'
    keep='PersistentKeepalive = 18-24\n' if c['role']=='eu' else ''
    if c.get('transport')=='reverse4':
        # The listener only learns the endpoint from an authenticated packet.
        endpoint='' if c['role']=='ru' else f"Endpoint = {ip.IPv4Address(c['peer4'])}:{int(c['peerport'])}\n"
    else:
        endpoint=f"Endpoint = [{c['peer6']}]:{c['peerport']}\n"
    return f"""[Interface]
PrivateKey = {private}
ListenPort = {c['port']}
Jc = 4
Jmin = 64
Jmax = 980
S1 = 16
S2 = 16
S3 = 16
S4 = 16
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = {hpk}
ContentPaddingAddition = 8-80
RandomTrailers = on
RekeyAfterTime = 100-118
RekeyTimeout = 4-6
RejectAfterTime = 174-185
KeepaliveTimeout = 9-12
MaxHandshakeAttempts = 18-22
DisableCookies = off

[Peer]
PublicKey = {key(pub)}
PresharedKey = {psk}
AllowedIPs = {allowed}
{endpoint}{keep}"""

def firewall(c):
    # Replace only our table in one atomic transaction. Keep the guard when TUN disappears.
    ru=c['role']=='ru'
    table=[f'add table inet {TABLE}',f'delete table inet {TABLE}',f'table inet {TABLE} {{']
    def chain(name,hook,priority,lines,typ='filter'):
        table.append(f' chain {name} {{')
        if hook: table.append(f'  type {typ} hook {hook} priority {priority}; policy accept;')
        table.extend('  '+x for x in lines)
        table.append(' }')
    wan,local,peer=c['wan'],c['local'],c['other']
    ipv4=c.get('transport')=='reverse4'
    family='ip' if ipv4 else 'ip6'
    local_ip=c['v4'] if ipv4 else c['v6']
    far_ip=c['peer4'] if ipv4 else c['peer6']
    uplink=c['wan'] if ipv4 else c['wan6']
    allowed=f'{family} saddr {far_ip} {family} daddr {local_ip} udp sport {c["peerport"]} udp dport {c["port"]}'
    chain('ingress','input',-12,[
        f'iifname "{uplink}" {allowed} counter accept',
        f'iifname != "lo" udp dport {c["port"]} counter drop',
        f'iifname "{IF}" ct state established,related accept',
        f'iifname "{IF}" ip saddr {peer} ip daddr {local} icmp type echo-request accept',
        f'iifname "{IF}" counter drop'])
    chain('outbound','output',-12,[
        f'{family} saddr {local_ip} {family} daddr {far_ip} udp sport {c["port"]} udp dport {c["peerport"]} counter accept',
        f'udp sport {c["port"]} counter drop'])
    if ru:
        # Lower advertised MSS for both SYN and SYN-ACK across the smaller TUN.
        filters=[f'iifname "{IF}" ct state != {{ established, related }} counter drop',
                 f'oifname "{IF}" tcp flags & (syn | rst) == syn tcp option maxseg size > 1336 counter tcp option maxseg size set 1336',
                 f'iifname "{IF}" tcp flags & (syn | rst) == syn tcp option maxseg size > 1336 counter tcp option maxseg size set 1336']
        if c['armed']:
            # Replies to the public Amnezia UDP mapping must go back to the devices.
            # No exception based on source port alone.
            match=[f'iifname "{dev}" ip saddr {addr}' for dev,addr in c['paths']]
            exc=f'ct direction reply ct status dnat udp sport {c["inside_port"]} counter return'
            chain('client_mark',None,0,[exc.replace('counter return',f'counter meta mark set {PASS} return'),f'counter meta mark set {MARK}'])
            chain('select_traffic','prerouting',-145,[m+' jump client_mark' for m in match])
            chain('block_leaks',None,0,[exc,f'oifname != "{IF}" counter drop',f'meta mark != {MARK} counter drop'])
            filters.extend(m+' jump block_leaks' for m in match)
            chain('restrict_host','input',-13,[f'meta mark {MARK} counter drop'])
        chain('protect','forward',-12,filters)
        chain('source_nat','postrouting',90,[f'oifname "{IF}" meta mark {MARK} counter snat ip to {local}'],'nat')
    else:
        private='0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4'
        chain('protect','forward',-12,[
            f'iifname "{IF}" oifname != "{wan}" counter drop',
            f'iifname "{IF}" ip daddr {{ {private} }} counter drop',
            f'iifname "{IF}" ip saddr != {peer} counter drop',
            f'oifname "{IF}" ct state != {{ established, related }} counter drop'])
        chain('source_nat','postrouting',90,[f'iifname "{IF}" oifname "{wan}" ip saddr {peer} counter snat ip to {c["v4"]}'],'nat')
    return '\n'.join(table+['}',''])
def nft(c,check=False):
    rules=firewall(c)
    cmd('nft','--check','-f','-',data=rules)
    if not check: cmd('nft','-f','-',data=rules)
def forward(c,remove=False):
    # The Docker FORWARD policy is DROP. Allow only this interface pair.
    if c['role']!='eu': return
    rules=[['-i',IF,'-o',c['wan'],'-s',c['other']+'/32'],
           ['-i',c['wan'],'-o',IF,'-d',c['other']+'/32','-m','conntrack','--ctstate','ESTABLISHED,RELATED']]
    for rule in rules:
        rule+=['-m','comment','--comment',OWNER,'-j','ACCEPT']
        exists=cmd('iptables','-w','5','-C','FORWARD',*rule,soft=True) is not None
        if remove and exists: cmd('iptables','-w','5','-D','FORWARD',*rule)
        if not remove and not exists: cmd('iptables','-w','5','-I','FORWARD','1',*rule)
def policy(c,remove=False):
    if c['role']!='ru': return
    rules=[('4812',['fwmark',MARK,'unreachable']),
           ('4811',['fwmark',MARK,'lookup',TAB]),
           ('4810',['from',c['local']+'/32','lookup',TAB])]
    # Fail closed if a firewall reload loses the packet mark. Only real, DNATed
    # replies to the existing clients are given PASS before routing.
    if c['armed']:
        rules.insert(0,('4809',['fwmark',PASS,'lookup','main']))
        # A valid route to a dummy device satisfies loose Linux reverse-path
        # checks without allowing unmarked packets to reach a real uplink.
        link=cmd('ip','-j','-d','link','show','dev',SINK,soft=True)
        if link is not None:
            info=json.loads(link)[0]
            need(info.get('ifalias')==OWNER and info.get('linkinfo',{}).get('info_kind')=='dummy','Reserved interface conflict')
        if not remove:
            if link is None:
                cmd('ip','link','add',SINK,'type','dummy')
                cmd('ip','link','set','dev',SINK,'alias',OWNER)
            cmd('ip','link','set','dev',SINK,'up')
            cmd('ip','-4','route','replace','default','dev',SINK,'table',SINKTAB)
        for i,(dev,addr) in enumerate(c['paths']):
            sel=['from',addr+'/32','iif',dev]
            rules += [(str(4813+2*i),sel+['lookup',SINKTAB]),
                      (str(4814+2*i),sel+['unreachable'])]
    for prio,rule in rules:
        args=['pref',prio]+rule
        existing=cmd('ip','-4','rule','show','pref',prio)
        if remove:
            if existing: cmd('ip','-4','rule','del',*args,soft=True)
            continue
        if not existing:
            cmd('ip','-4','rule','add',*args)
        else:
            need(all(word.replace('/32','') in existing for word in rule) and
                 len(existing.splitlines())==1,'Address policy conflict '+prio)
    if remove and c['armed'] and link is not None:
        cmd('ip','link','del',SINK)
def docker_check(c):
    # Only necessary at the ingress. Validate the guard before a *future* Docker start.
    if c['role']!='ru' or not c['armed']: return
    CHECK_DOCKER.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    if put(CHECK_DOCKER,f"""# {OWNER}
[Service]
ExecStartPre=/usr/bin/python3 {B}/node.py guard
""",0o644):
        cmd('systemctl','daemon-reload')

def guard(c):
    nft(c)
    policy(c)
def ready(c):
    for _ in range(80):
        if Path('/sys/class/net/'+IF).exists() and awg('show',IF,'public-key',soft=True) is not None: break
        time.sleep(.1)
    else: raise RuntimeError('AWG userspace socket not ready')
    forward(c)
    awg('setconf',IF,CFG,masked=True)
    cmd('ip','link','set','dev',IF,'mtu','1376')
    cmd('ip','-4','addr','replace',c['local']+'/30','dev',IF)
    cmd('sysctl','-q','-w','net.ipv4.conf.'+IF+'.rp_filter=2')
    cmd('ip','link','set','dev',IF,'up')
    if c['role']=='ru':
        cmd('ip','-4','route','replace','default','dev',IF,'src',c['local'],'table',TAB)

def units():
    a=put(GUARD,f"""# {OWNER}
[Unit]
Description=AWG relay firewall and route guard
After=local-fs.target nftables.service
Before=docker.service awg-link.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {B}/node.py guard
RemainAfterExit=yes
UMask=0077
[Install]
WantedBy=multi-user.target docker.service
""",0o644)
    b=put(UNIT,f"""# {OWNER}
[Unit]
Description=MyProxy AWG transit
Requires=awg-link-guard.service
After=network-online.target awg-link-guard.service
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=exec
UMask=0077
ExecStart={B}/amneziawg-go -f {IF}
ExecStartPost=/usr/bin/python3 {B}/node.py up
Restart=always
RestartSec=4
TimeoutStartSec=45
TimeoutStopSec=10
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
ProtectHome=yes
PrivateTmp=yes
LimitCORE=0
[Install]
WantedBy=multi-user.target
""",0o644)
    return a or b
def install(c,req):
    shared=req.get('shared') or (D/'shared').read_text()
    conf=render(c,req['peerkey'],shared)
    nft(c,True)
    changed=(not CFG.exists() or CFG.read_text()!=conf or not STATE.exists() or state()!=c)
    put(D/'shared',shared)
    put(CFG,conf)
    save(c)
    updated=units()
    if updated: cmd('systemctl','daemon-reload')
    for unit in (GUARD,UNIT):
        if cmd('systemctl','is-enabled',unit.name,soft=True)!='enabled':
            cmd('systemctl','enable',unit.name)
    if cmd('systemctl','is-active',GUARD.name,soft=True)!='active':
        cmd('systemctl','start',GUARD.name)
    else: guard(c)
    docker_check(c)
    if changed or updated or cmd('systemctl','is-active',UNIT.name,soft=True)!='active':
        cmd('systemctl','restart',UNIT.name,timeout=60)
    else:
        forward(c)
        if c['role']=='ru':
            cmd('ip','-4','route','replace','default','dev',IF,'src',c['local'],'table',TAB)
    return {'running':True,'reconfigured':changed or updated}
def public(c,mode):
    prefix=[]
    bind=[]
    if mode=='client':
        pid,paths,port=netinfo(c['container'])
        need(paths==c['paths'] and port==c['inside_port'],'Docker addresses changed; re-run install')
        prefix=['nsenter','-t',str(pid),'-n']
    if mode=='tunnel': bind=['--interface',c['local']]
    for attempt in range(3):
        s=cmd(*prefix,'curl','-q','-4fsS','--noproxy','*','--max-time','7','--connect-timeout','4',
              *bind,'https://1.1.1.1/cdn-cgi/trace',soft=True)
        if s:
            found=re.search('^ip=([0-9.]+)',s,re.M)
            if found: return str(ip.IPv4Address(found[1]))
        time.sleep(1)
    raise RuntimeError('No IPv4 response for '+mode)
def test(c,mode):
    ip4=public(c,mode)
    want=c['v4'] if mode=='host' else c['exit4']
    need(ip4==want,mode+' source '+ip4+', expected '+want)
    return {mode:ip4}
def arm(c):
    need(c['role']=='ru','Only ingress can switch')
    test(c,'tunnel')
    pid,paths,port=netinfo(c['container'])
    need(paths==c['paths'] and port==c['inside_port'],'Docker state changed')
    if not c['armed']:
        c['armed']=True
        nft(c,True)
        save(c)
    guard(c)
    docker_check(c)
    return test(c,'client')
def report(c):
    def last(field):
        t=awg('show',IF,field,soft=True)
        return t.split()[1:] if t else []
    h=last('latest-handshakes')
    ep=last('endpoints')
    return {'service':cmd('systemctl','is-active',UNIT.name,soft=True),
            'auto':cmd('systemctl','is-enabled',UNIT.name,soft=True),
            'guard':cmd('nft','list','table','inet',TABLE,soft=True) is not None,
            'armed':c['armed'],'endpoint':ep,'port':c['port'],
            'ipv6_peer_ok':ep==[f'[{c["peer6"]}]:{c["peerport"]}'],
            'handshake_seconds':int(time.time())-int(h[0]) if h and int(h[0]) else None,
            'transfer':last('transfer'),'mtu':cmd('cat','/sys/class/net/'+IF+'/mtu',soft=True)}
def remove(c):
    ours()
    if c['role']=='ru': CHECK_DOCKER.unlink(missing_ok=True)
    for u in (UNIT,GUARD):
        if u.exists(): cmd('systemctl','disable','--now',u.name)
    forward(c,True)
    policy(c,True)
    if cmd('nft','list','table','inet',TABLE,soft=True) is not None: cmd('nft','delete','table','inet',TABLE)
    for u in (UNIT,GUARD): u.unlink(missing_ok=True)
    cmd('systemctl','daemon-reload')
    c['armed']=False
    save(c)
    return {'disabled':True,'secrets_preserved':True}
def job(a,r):
    need(os.geteuid()==0,'Root required')
    if a=='pre': return pre(r)
    if a=='prepare': return prepare(r['options'],r['source'])
    if a=='install': return install(r['details'],r)
    c=state()
    if a=='guard': guard(c)
    elif a=='up': ready(c)
    elif a=='arm': return arm(c)
    elif a=='report': return report(c)
    elif a=='test': return test(c,r['mode'])
    elif a=='remove': return remove(c)
    else: raise RuntimeError('Unknown action')
if __name__=='__main__':
    try:
        action=sys.argv[1]
        result=job(action,{} if action in ('up','guard') else json.load(sys.stdin))
        if result is not None: print(json.dumps(result))
    except Exception as e:
        print(type(e).__name__,str(e)[:650],file=sys.stderr)
        sys.exit(1)
