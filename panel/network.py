"""Independent, fail-closed per-exit routing. No edits to Docker or Amnezia files."""
import ipaddress as ip, json, os, re, sys, time, hashlib, subprocess
from pathlib import Path
import relay as R
from relay import cmd, need, put
ROOT=Path('/etc/myproxy-panel')
BASE=Path('/opt/myproxy-panel')
B=BASE/'bin'
CONF=ROOT/'routes.json'
LEG=Path('/etc/awg-link/settings.json')
CT=None
AWGIF='awg0'
CONFNAME=FOLDER=None
INSIDE=OUTSIDE=None
def use_ingress(data):
    from ingress import checked
    global CT,AWGIF,CONFNAME,FOLDER,INSIDE,OUTSIDE
    d=checked(data)
    CT=d['name'];AWGIF=d['interface'];CONFNAME=d['config']
    FOLDER=d['folder'];INSIDE=d['inside'];OUTSIDE=d['outside']
if Path(__file__).resolve().parent==BASE and (ROOT/'ingress.json').is_file():
    use_ingress(json.loads((ROOT/'ingress.json').read_text()))
def settings():
    return json.loads(CONF.read_text())
def save(st):
    put(CONF,json.dumps(st,ensure_ascii=False,sort_keys=True)+'\n')
def ifname(n): return 'mpawg'+str(n) if n else 'awg-link'
def path(n): return ROOT/('n'+str(n))
def src(n): return f'10.221.{n}.1'
def other(n): return f'10.221.{n}.2'
def gate(n): return f'10.222.{n}.1'
def stub(n): return f'10.222.{n}.2'
def a(n): return 'mpin'+str(n)
def b(n): return 'mpout'+str(n)
def mark(n): return str(0x4d500000+n)
def policy(pref,rule,ns=(),remove=False):
    args=['pref',str(pref)]+rule.split()
    actual=cmd(*ns,'ip','-4','rule','show','pref',pref)
    if remove:
        if actual: cmd(*ns,'ip','-4','rule','del',*args,soft=True)
    elif not actual: cmd(*ns,'ip','-4','rule','add',*args)
    else:
        need(len(actual.splitlines())==1 and all(x.replace('/32','') in actual for x in rule.split()),'Rule conflict')
def host_policy(n,remove=False):
    pos=7000+n*4
    for i,sel in enumerate(['from '+src(n)+'/32','iif '+a(n)]):
        policy(pos+i*2+1,sel+' unreachable',remove=remove)
        policy(pos+i*2,sel+' lookup '+str(49000+n),remove=remove)
def nft(rules,ns=(),check=False):
    cmd(*ns,'nft','--check','-f','-',data=rules,masked=True)
    if not check: cmd(*ns,'nft','-f','-',data=rules,masked=True)
def configure(n):
    need(1<=n<=220,'ID')
    R.B=B; R.D=path(n); R.CFG=path(n)/'link.conf'; R.IF=ifname(n)
    R.TABLE='mp_tunnel_'+str(n); R.TAB=str(49000+n)
def outbound_guard(n,c):
    configure(n)
    rules=R.firewall(c).rstrip()
    dev=ifname(n); inlet=a(n)
    rules=rules[:-1]+f"""
 chain block_host {{
  type filter hook input priority -24; policy accept;
  iifname "{inlet}" drop
 }}
 chain veth_guard {{
  type filter hook forward priority -22; policy accept;
  iifname "{inlet}" oifname != "{dev}" counter drop
  iifname "{inlet}" ip saddr != {stub(n)} counter drop
  iifname "{inlet}" meta nfproto != ipv4 drop
  oifname "{inlet}" iifname != "{dev}" drop
  oifname "{inlet}" ct state != {{ established, related }} drop
  iifname "{dev}" oifname != "{inlet}" drop
 }}
 chain ingress_snat {{
  type nat hook postrouting priority 89; policy accept;
  iifname "{inlet}" oifname "{dev}" ip saddr {stub(n)} snat ip to {src(n)}
 }}
}}
"""
    return rules
def forwarding(n,remove=False):
    for dev1,dev2,extra in [(a(n),ifname(n),['-s',stub(n)+'/32']),(ifname(n),a(n),['-d',stub(n)+'/32','-m','conntrack','--ctstate','RELATED,ESTABLISHED'])]:
        args=['-i',dev1,'-o',dev2]+extra+['-m','comment','--comment','mp-egress-'+str(n),'-j','ACCEPT']
        exists=cmd('iptables','-w','3','-C','FORWARD',*args,soft=True) is not None
        if remove and exists: cmd('iptables','-w','3','-D','FORWARD',*args)
        elif not remove and not exists: cmd('iptables','-w','3','-I','FORWARD','1',*args)
def startup(n,action):
    configure(n)
    c=json.loads((path(n)/'settings.json').read_text())
    if action=='guard':
        nft(outbound_guard(n,c)); host_policy(n)
    elif action=='up': R.ready(c)
    else: raise ValueError()
def ns_rules(n,ns,remove=False):
    table=50000+n
    for i,sel in enumerate(['fwmark '+hex(int(mark(n))),'from '+stub(n)+'/32']):
        pos=9000+4*n+2*i
        policy(pos+1,sel+' unreachable',ns,remove)
        policy(pos,sel+' lookup '+str(table),ns,remove)
    if not remove:
        cmd(*ns,'ip','-4','route','replace','default','via',gate(n),'dev',b(n),'table',table)
def attach(n,pid,ns):
    alias='myproxy-bridge-'+str(n)
    dev=cmd('ip','-j','link','show','dev',a(n),soft=True)
    if dev:
        need(json.loads(dev)[0].get('ifalias')==alias,'Interface name conflict')
        if cmd(*ns,'ip','link','show','dev',b(n),soft=True) is None:
            cmd('ip','link','del',a(n)); dev=None
    if not dev:
        cmd('ip','link','add',a(n),'type','veth','peer','name',b(n))
        cmd('ip','link','set',a(n),'alias',alias)
        cmd('ip','link','set',b(n),'netns',pid)
    host_policy(n)
    for prefix,iface,addr in [([],a(n),gate(n)),(ns,b(n),stub(n))]:
        cmd(*prefix,'ip','addr','replace',addr+'/30','dev',iface)
        cmd(*prefix,'ip','link','set',iface,'mtu','1376','up')
        cmd(*prefix,'sysctl','-qw','net.ipv4.conf.'+iface+'.rp_filter=2')
    forwarding(n)
    ns_rules(n,ns)
def detach(n,ns):
    if ns: ns_rules(n,ns,True)
    dev=cmd('ip','-j','link','show','dev',a(n),soft=True)
    if dev and json.loads(dev)[0].get('ifalias')=='myproxy-bridge-'+str(n):
        cmd('ip','link','del',a(n))
    unit='mp-tunnel@'+str(n)+'.service'
    cmd('systemctl','disable','--now',unit)
    forwarding(n,True); host_policy(n,True)
    cmd('nft','delete','table','inet','mp_tunnel_'+str(n),soft=True)
def classify(name,st):
    name=name.strip()
    match=re.fullmatch(r'([A-Za-z][A-Za-z0-9]{1,9})-(.+)',name)
    if match and match[2].strip():
        return st['rules'].get(match[1].upper())
    if re.match(r'^[^\s-]*-',name): return None
    return st['default']
def _named_peers():
    rows=json.loads(cmd('docker','exec',CT,'sh','-c','if test -s "$1"; then cat "$1"; else echo "[]"; fi','read',FOLDER+'/clientsTable',masked=True))
    allowed=cmd('docker','exec',CT,'awg','show',AWGIF,'allowed-ips',masked=True)
    addr={}
    for line in allowed.splitlines():
        pub,*rest=line.split()
        ips=[ip.ip_network(i.rstrip(',')) for i in rest if '.' in i]
        if len(ips)==1 and ips[0].prefixlen==32: addr[pub]=str(ips[0].network_address)
    peers={}
    for row in rows:
        key=row.get('clientId')
        if key in addr:
            name=(row.get('userData') or {}).get('clientName')
            if isinstance(name,str) and name.strip():
                peers[addr[key]]=(name[:128],key)
    return peers
def _ref(key):
    return hashlib.sha256(key.encode()).hexdigest()[:24]
def read_peers():
    return {addr:(name,_ref(key)) for addr,(name,key) in _named_peers().items()}
def _peer_stats(field,count):
    # Never request 'dump': it also contains private and preshared keys.
    try:
        text=cmd('docker','exec',CT,'awg','show',AWGIF,field,masked=True,soft=True,timeout=3)
    except (OSError,subprocess.TimeoutExpired,UnicodeError):
        return {}
    result={}
    for line in (text or '').splitlines():
        parts=line.split()
        if len(parts)!=count+1 or not all(re.fullmatch('[0-9]{1,20}',v) for v in parts[1:]):
            continue
        result[parts[0]]=tuple(map(int,parts[1:]))
    return result
def client_rows(st):
    peers=_named_peers()
    if not peers:return []
    # Statistics are only collected for the admin view. Routing does not
    # depend on the counters, their availability, or the order of the peers.
    traffic=_peer_stats('transfer',2)
    handshakes=_peer_stats('latest-handshakes',1)
    rows=[]
    for addr in sorted(peers,key=ip.IPv4Address):
        name,key=peers[addr]
        # Server RX is the client's upload. Keep missing values distinct from zero.
        up,down=traffic.get(key,(None,None))
        last=handshakes.get(key,(None,))[0]
        ref=_ref(key)
        paused=ref in st.get('paused',())
        rows.append(dict(address=addr,name=name,ref=ref,paused=paused,code=classify(name,st),
                         entry=st.get('clientEntries',{}).get(ref),
                         downloadBytes=down,uploadBytes=up,lastHandshake=last))
    return rows
def namespace():
    pid,paths,port=R.netinfo(CT,INSIDE)
    return pid,['nsenter','-t',str(pid),'-n'],paths,port
def assignments(st,peers):
    result={}
    for addr,(name,ident) in peers.items():
        code=classify(name,st)
        result[addr]=None if ident in st.get('paused',()) else st['active'].get(code)
    return result
def classifier(choices):
    # A private nft table in the network namespace sees the /32 before Docker SNAT.
    lines=['add table inet mp_select','delete table inet mp_select','table inet mp_select {',
           ' chain choose { type filter hook prerouting priority -151; policy accept;',
           f'  iifname != "{AWGIF}" return','  meta nfproto != ipv4 counter drop']
    checks=[' chain verify { type filter hook forward priority -31; policy accept;']
    nat=[' chain bind { type nat hook postrouting priority 89; policy accept;']
    for n in sorted(set(choices.values())-{None}):
        sources=', '.join(str(ip.IPv4Address(key)) for key,v in choices.items() if v==n)
        test='ip saddr { '+sources+' }'
        if n==0:
            lines.append('  '+test+' counter return')
            checks.append(f'  iifname "{AWGIF}" '+test+' oifname { "eth0", "eth1" } return')
        else:
            lines.append('  '+test+' counter meta mark set '+mark(n)+' return')
            checks.append(f'  iifname "{AWGIF}" '+test+' oifname "'+b(n)+'" meta mark '+mark(n)+' return')
            nat.append('  oifname "'+b(n)+'" '+test+' snat ip to '+stub(n))
    return '\n'.join(lines+['  counter drop',' }']+checks+[f'  iifname "{AWGIF}" counter drop',' }']+nat+[' }','}',''])
def guard_legacy(st,paths,port):
    if '0' in st['nodes']:
        c=json.loads(LEG.read_text())
        need(c['paths']==paths and c['inside_port']==port and c['armed'],'Ingress changed')
        rules=cmd('nft','list','table','inet','awg_link')
        need('block_leaks' in rules and 'restrict_host' in rules,'Missing transit guard')
def host_block(paths,port):
    lines=['add table inet mp_fresh','delete table inet mp_fresh','table inet mp_fresh {']
    for hook in ['forward','input']:
        lines+=[' chain protect_'+hook+' { type filter hook '+hook+' priority -26; policy accept;']
        for dev,addr in paths:
            need(re.fullmatch('[a-zA-Z0-9_.-]{1,15}',dev) and ip.IPv4Address(addr),'Ingress')
            cond='  iifname "'+dev+'" ip saddr '+addr
            lines+=[cond+' ct direction reply ct status dnat udp sport '+str(int(port))+' return',cond+' counter drop']
        lines+=[' }']
    return '\n'.join(lines+['}',''])
def apply(st,force=False):
    pid,ns,paths,port=namespace()
    if '0' not in st['nodes']: nft(host_block(paths,port))
    guard_legacy(st,paths,port)
    peers=read_peers()
    data=classifier(assignments(st,peers))
    nft(data,ns,check=True)
    for n in set(st['active'].values())-{0}:
        if cmd(*ns,'ip','link','show','dev',b(n),soft=True) is None or force:
            attach(n,pid,ns)
    nft(data,ns)
    return peers
def tunnel_probe(n,want):
    ns=[] if n==0 else namespace()[1]
    source='awg-link' if n==0 else stub(n)
    value=cmd(*ns,'curl','-q','--noproxy','*','--interface',source,'--max-time','8','-4fsS','https://1.1.1.1/cdn-cgi/trace',soft=True)
    got=re.search(r'^ip=(\S+)',value or '',re.M)
    need(got and got[1]==want,'IPv4 probe')
    return want
def status(n):
    raw=cmd(B/'musl',B/'awg','show',ifname(n),'latest-handshakes',soft=True)
    if not raw: return None
    last=int(raw.split()[1])
    return int(time.time())-last if last else None
if __name__=='__main__':
    if sys.argv[1]=='fresh':
        p=ROOT/'fresh.nft'
        if p.exists(): nft(p.read_text())
    else: startup(int(sys.argv[2]),sys.argv[1])
