"""One independent exit-side installation per peer. Never reuse another ingress's directory."""
import base64,fcntl,hashlib,hmac,ipaddress as ip,json,os,re,secrets,selectors,shutil,socket,subprocess as sp,sys,threading,time
from contextlib import ExitStack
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
def pair_ok(index):
    return type(index) is int and 1<=index<=220

def pair(c,index):
    """The tunnel index continues to identify the interface and subnet."""
    ident(index)
    a,b=53200+index,port(index)
    if c['role']=='eu':a,b=b,a
    return dict(c,port=a,peerport=b)

def valid_pair(c):
    index=c['port']-54000
    return pair_ok(index) and c['peerport']==53200+index

# Installation and explicit repair only. Two authenticated round trips.
# A fresh session key travels over pinned SSH or HTTPS. Neither the invitation
# code nor any AWG secrets are part of the datagrams.
NO_PAIR='Нет двусторонней связи UDP на свободных парах портов. Сервер не добавлен. Проверьте доступность UDP между VPS.'
ALREADY_UP='Туннель уже отвечает. Порты не изменены.'
NO_SLOT='Нет общей свободной пары портов и подсети на двух VPS.'
PORT_TIMEOUT='Время проверки UDP истекло. Сервер не добавлен.'
_SIZES=(96,1400)
_WAITS=(.4,.6)
_PAUSE=1.
_PROBE_LIMIT=270
def retry_message(n):
    return f'Не удалось связаться напрямую по UDP через {port(n)} → {53200+n}. Пробую другие свободные порты по очереди.'
def pair_message(n):
    return f'Оба VPS подтвердили обмен UDP на портах {port(n)} → {53200+n}.'
def _packet(key,n,kind,nonce,value,size):
    payload=(kind+bytes([n])+nonce+value).ljust(size-32,b'\0')
    return payload+hmac.digest(key,payload,'sha256')

class PortOffer:
    """Short-lived listener for exactly one installer, never an established tunnel."""
    def __init__(self,local,peer,slots,ttl,report=None):
        self.peer=str(ip.IPv4Address(peer))
        self.report=report
        self.retried=False
        self.key=secrets.token_bytes(32)
        self.secret=secrets.token_bytes(32)
        self.until=time.monotonic()+ttl
        self.stop=threading.Event()
        self.slots=[]
        self.poll=selectors.DefaultSelector()
        self.thread=threading.Thread(target=self._serve,daemon=True,name='reverse4-setup')
        with ExitStack() as stack:
            stack.enter_context(self.poll)
            for n in slots:
                ident(n)
                s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
                try:s.bind((local,53200+n))
                except OSError:
                    s.close()
                    continue
                stack.enter_context(s)
                s.setblocking(False)
                self.poll.register(s,selectors.EVENT_READ,n)
                self.slots.append(n)
            require(self.slots,NO_SLOT)
            self.thread.start()
            stack.pop_all()
    def close(self):
        self.stop.set()
        self.thread.join()
    def params(self):
        return dict(slots=self.slots,probe=self.key.hex(),
                    seconds=max(0,min(_PROBE_LIMIT,int(self.until-time.monotonic())-25)))
    def _cookie(self,n,phase,nonce):
        return hmac.digest(self.secret,bytes([n,phase])+nonce,'sha256')[:16]
    def confirmed(self,n,proof):
        if (type(n) is not int or n not in self.slots or self.stop.is_set() or time.monotonic()>=self.until
                or not isinstance(proof,str) or not re.fullmatch('[a-f0-9]{64}',proof)):return False
        data=bytes.fromhex(proof)
        return hmac.compare_digest(data[16:],self._cookie(n,2,data[:16]))
    def _reply(self,n,source,raw):
        if source!=(self.peer,port(n)) or len(raw) not in _SIZES:return
        size=len(raw)
        nonce=raw[2:18]
        phase=1 if size==_SIZES[0] else 2
        # The next signed request also reports the last unsuccessful pair.
        # Never depend on a final message over the path that just failed.
        previous=raw[18] if phase==1 else 0
        if previous and (previous==n or previous not in self.slots):return
        value=bytes([previous])+bytes(15) if phase==1 else self._cookie(n,1,nonce)
        if not hmac.compare_digest(raw,_packet(self.key,n,b'Q',nonce,value,size)):return
        if previous and not self.retried:
            self.retried=True
            if self.report:self.report(retry_message(previous))
        return _packet(self.key,n,b'A',nonce,self._cookie(n,phase,nonce),size)
    def _serve(self):
        try:
            while not self.stop.is_set() and time.monotonic()<self.until:
                for item,_ in self.poll.select(.1):
                    if self.stop.is_set() or time.monotonic()>=self.until:return
                    try:
                        raw,src=item.fileobj.recvfrom(_SIZES[-1]+1)
                        answer=self._reply(item.data,src,raw)
                        if answer:item.fileobj.sendto(answer,src)
                    except OSError:continue
        finally:
            self.stop.set()
            for item in self.poll.get_map().values():item.fileobj.close()
            self.poll.close()

def _round(s,key,n,nonce,value,size,deadline):
    packet=_packet(key,n,b'Q',nonce,value,size)
    for delay in _WAITS:
        if time.monotonic()>=deadline:return
        end=min(deadline,time.monotonic()+delay)
        try:
            s.send(packet)
            while (left:=end-time.monotonic())>0:
                s.settimeout(left)
                raw=s.recv(size+1)
                if len(raw)!=size:continue
                answer=raw[18:34]
                if hmac.compare_digest(raw,_packet(key,n,b'A',nonce,answer,size)):return answer
        except OSError:
            # Even an immediate ICMP error must not accelerate port changes.
            time.sleep(max(0,end-time.monotonic()))

def choose_pair(local,gateway,offer,used,report=None,timeout=_PROBE_LIMIT):
    slots=offer['slots']
    require(type(slots) is list and len(slots)<=220 and all(type(n) is int and 1<=n<=220 for n in slots)
            and len(set(slots))==len(slots) and re.fullmatch('[a-f0-9]{64}',offer['probe']),'Неверные параметры проверки UDP.')
    key=bytes.fromhex(offer['probe'])
    slots=[n for n in slots if n not in used]
    require(slots,NO_SLOT)
    deadline=time.monotonic()+min(_PROBE_LIMIT,timeout,offer['seconds'])
    previous=missed=0
    for n in slots:
        if time.monotonic()>=deadline:raise RuntimeError(PORT_TIMEOUT)
        # A single socket, closed before trying the next pair. The exit
        # always goes first. No background task runs this on a working link.
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            try:
                s.bind((local,port(n)))
                s.connect((gateway,53200+n))
            except OSError:continue
            if previous:
                if missed==1 and report:report(previous)
                if missed%5==0:time.sleep(min(_PAUSE,max(0,deadline-time.monotonic())))
                if time.monotonic()>=deadline:raise RuntimeError(PORT_TIMEOUT)
            nonce=secrets.token_bytes(16)
            first=_round(s,key,n,nonce,bytes([previous])+bytes(15),_SIZES[0],deadline)
            if first:
                final=_round(s,key,n,nonce,first,_SIZES[1],deadline)
                if final:return n,(nonce+final).hex()
            previous=n
            missed+=1
    raise RuntimeError(NO_PAIR if missed else NO_SLOT)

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
def check_port(c):
    family=socket.AF_INET if c['transport']=='reverse4' else socket.AF_INET6
    with socket.socket(family,socket.SOCK_DGRAM) as s:
        try:s.bind(('0.0.0.0' if family==socket.AF_INET else '::',c['port']))
        except OSError:raise RuntimeError('Порт выхода занят или недоступен.') from None

def install(n,c,private,pub,shared,files):
    init(n)
    require(n not in unavailable(),'Slot already in use')
    require(not R.D.exists() and not R.B.exists() and not R.UNIT.exists(),'Already installed')
    check_port(c)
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
    require(c['role']=='eu' and c['port']==port(c.get('portPair',n)) and valid_pair(c)
            and c['local']==str(net(n)[2]) and c['other']==str(net(n)[1]),'Mismatched profile')
    pending=R.D/'.repair-ports'
    if pending.exists():
        # The state file and link.conf are each atomic. A power loss between
        # the two writes must not leave the listener on a different port.
        peer=R.key(pending.read_text())
        require(c['transport']=='reverse4' and 'PublicKey = '+peer+'\n' in R.CFG.read_text(),'Mismatched peer')
        R.put(R.CFG,R.render(c,peer,(R.D/'shared').read_text()))
        pending.unlink()
    if action=='guard':R.nft(c)
    elif action=='up':
        R.ready(c)
        if c['transport']=='reverse4':
            R.cmd('ping','-4','-I',R.IF,'-c','1','-W','2',c['other'],soft=True)
    else:raise ValueError('action')
if __name__=='__main__':activate(int(sys.argv[2]),sys.argv[1])


# Imported profiles are data. Never install a supplied wg-quick file, full Xray
# configuration, DNS settings, shell hooks or routes on the ingress machine.
import uuid,zlib
from urllib.parse import parse_qsl,unquote,urljoin,urlsplit

_MAX_SOURCE=4_000_000
_MAX_PROFILES=256
_IMPORT_ERROR='Не найден совместимый выход. Проверьте конфиг AmneziaWG или Xray.'
_URL_ERROR='Нужна прямая ссылка на HTTPS-подписку на публичном сервере с портом 443.'

def _check(condition):
    if not condition:raise ValueError()

def _string(value,limit=256):
    _check(isinstance(value,str) and 0<len(value)<=limit and value.isprintable())
    return value

def _num(value,low=1,high=65535):
    _check(type(value) is int or isinstance(value,str) and re.fullmatch('[0-9]{1,10}',value))
    _check(low<=int(value)<=high)
    return int(value)

def _decode(value):
    raw=value.encode('ascii')
    return base64.b64decode(raw+b'='*(-len(raw)%4),altchars=b'-_',validate=True)

def _public(addr):
    if not addr.is_global or addr.is_reserved or addr.is_multicast:return False
    if addr.version==4:
        return not (addr in ip.ip_network('192.0.0.0/24') or addr in ip.ip_network('192.88.99.0/24'))
    return addr in ip.ip_network('2000::/3') and addr.sixtofour is None and addr.teredo is None

def _host(value,*,public=True):
    host=_string(value,253).lower()
    _check('%' not in host and host.isascii())
    try:addr=ip.ip_address(host)
    except ValueError:
        parts=host.split('.')
        _check(len(parts)>1 and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in parts))
        _check(not parts[-1].isdigit() and not host.endswith(('.local','.localhost','.localdomain','.internal')))
        try:socket.inet_aton(host)
        except OSError:return host
        raise ValueError()
    _check(not public or _public(addr))
    return str(addr)

def _local_ips():
    own=set()
    if os.environ.get('MP_IP'):own.add(ip.ip_address(os.environ['MP_IP']))
    if sys.platform.startswith('linux'):
        own.update(ip.ip_address(a['local']) for dev in json.loads(R.cmd('ip','-j','addr',timeout=4))
                   for a in dev.get('addr_info',[]) if a.get('local'))
    return own

def outbound_addresses(host):
    """Validate the complete answer before allowing any address from it."""
    try:
        host=_host(host)
        own=_local_ips()
        answers=socket.getaddrinfo(host,None,socket.AF_UNSPEC,socket.SOCK_STREAM)
        addresses=[ip.ip_address(a[4][0]) for a in answers]
        _check(addresses and all(_public(a) and a not in own for a in addresses))
        return addresses
    except Exception:
        raise ValueError('Адрес выхода должен указывать на другой публичный сервер.') from None

def resolve_outbound(host):
    """Use only the returned numeric address to dial."""
    return str(min(outbound_addresses(host),key=lambda a:a.version))

def subscription_url(url):
    try:
        _check(_string(url,4096).isascii() and url.startswith('https://') and not re.search(r'[\\# ]',url))
        part=urlsplit(url)
        _check(part.username is None and part.port in (None,443) and _host(part.hostname))
        _check(not re.fullmatch('/xray/[a-f0-9]{64}/sub',part.path))
        return url
    except Exception:raise ValueError(_URL_ERROR) from None

def subscription_text(url,dial=None,deadline=None):
    """Pinned HTTPS with the original TLS hostname and no proxy, cookies or redirects to LAN."""
    import http.client
    deadline=deadline or time.monotonic()+20
    try:
        for _ in range(4):
            part=urlsplit(subscription_url(url))
            address=None if dial else resolve_outbound(part.hostname)
            def pinned(unused,timeout,source_address=None):
                if dial:return dial(part.hostname,timeout)
                sock=socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET,socket.SOCK_STREAM)
                try:
                    sock.settimeout(timeout)
                    sock.connect((address,443))
                    return sock
                except Exception:
                    sock.close()
                    raise
            remaining=deadline-time.monotonic()
            _check(remaining>0)
            conn=http.client.HTTPSConnection(part.hostname,443,timeout=min(8,remaining))
            conn._create_connection=pinned
            try:
                path=part.path or '/'
                if part.query:path+='?'+part.query
                conn.request('GET',path,headers={'User-Agent':'Happ/3.0','Accept-Encoding':'identity'})
                with conn.getresponse() as response:
                    if response.status in (301,302,303,307,308):
                        url=urljoin(url,_string(response.getheader('Location'),4096))
                        continue
                    _check(response.status==200 and response.getheader('Content-Encoding','identity')=='identity')
                    _check(response.length is None or response.length<=_MAX_SOURCE)
                    raw=bytearray()
                    while time.monotonic()<deadline:
                        chunk=response.read1(65536)
                        if not chunk:
                            _check(raw and response.length in (None,0))
                            return raw.decode('utf-8-sig')
                        raw.extend(chunk)
                        _check(len(raw)<=_MAX_SOURCE)
                    raise TimeoutError()
            finally:conn.close()
        raise ValueError()
    except Exception:
        raise ValueError('Не удалось получить HTTPS-подписку. Проверьте ссылку и доступ с сервера.') from None

def _record(label,kind,host,number,config):
    label=_string(label or host,512).strip()[:96].rstrip() or host[:96]
    # Exclude credentials, link order and transient DNS results from identity.
    stable=[config.get('type',kind),host,number,label]
    uid=hashlib.sha256(json.dumps(stable,separators=(',',':')).encode()).hexdigest()[:32]
    return dict(label=label,kind=kind,host=host,port=number,config=config,uid=uid)

def _key(value):
    raw=base64.b64decode(value,validate=True)
    _check(len(raw)==32 and any(raw) and base64.b64encode(raw).decode()==value)

def _range(value,low,high):
    parts=value.split('-')
    _check(1<=len(parts)<=2)
    _check(_num(parts[0],low,high)<=_num(parts[-1],low,high))

def _signature(value):
    # Limit CPS packet lengths even when an untrusted input is restored.
    length=0
    remaining=value
    while remaining:
        tag=re.match(r'<(b 0x(?:[0-9A-Fa-f]{2})+|t|r[cd]? [0-9]{1,4})>',remaining)
        _check(tag)
        item=tag.group(1)
        if item=='t':length+=4
        elif item.startswith('b '):length+=(len(item)-4)//2
        else:length+=_num(item.split()[1],1,1000)
        remaining=remaining[tag.end():]
    _check(0<length<=1450)

def _awg(label,host,number,data):
    address=ip.IPv4Address(data['address'])
    _check(not (address.is_loopback or address.is_link_local or address.is_multicast or address.is_reserved or
                address.is_unspecified or address in ip.ip_network('0.0.0.0/8')))
    mtu=_num(data['mtu'],576,9000)
    interface,peer=data['interface'],data['peer']
    _check('PrivateKey' in interface and 'PublicKey' in peer and peer['AllowedIPs']=='0.0.0.0/0')
    _check(set(peer)<={'PublicKey','PresharedKey','AllowedIPs','PersistentKeepalive'})
    for k,v in peer.items():
        if k=='PersistentKeepalive':_range(v,0,65535)
        elif k!='AllowedIPs':_key(v)
    for k,v in interface.items():
        _string(v,4096)
        if k in ('PrivateKey','HeaderProtectionKey'):_key(v)
        elif k in ('RandomTrailers','DisableCookies'):_check(v in ('on','off'))
        elif k=='Jc':_num(v,0,128)
        elif k in ('Jmin','Jmax','S1','S2','S3','S4'):_num(v,0,1500)
        elif k in ('H1','H2','H3','H4'):_range(v,0,4294967295)
        elif k in ('I1','I2','I3','I4','I5'):_signature(v)
        elif k=='ContentPaddingAddition':_range(v,0,1500)
        elif k in ('RekeyAfterTime','RekeyTimeout','RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts'):
            _range(v,1,65535)
        else:raise ValueError()
    _check(int(interface.get('Jmin',0))<=int(interface.get('Jmax',1500)))
    return _record(label,'awg',host,number,dict(address=str(address),mtu=mtu,interface=interface,peer=peer))

def _awg_text(conf,label=''):
    _check(len(conf)<=65536)
    sections={}
    section=None
    for raw in conf.splitlines():
        line=raw.partition('#')[0].strip()
        if not line or line.startswith(';'):continue
        if line in ('[Interface]','[Peer]'):
            _check(line not in sections)
            section=sections[line]={}
            continue
        key,sep,value=line.partition('=')
        key=key.strip()
        _check(section is not None and sep and key not in section)
        section[key]=_string(value.strip(),4096)
    interface,peer=sections['[Interface]'],sections['[Peer]']
    endpoint=re.fullmatch(r'(\[[a-fA-F0-9:]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})',peer.pop('Endpoint'))
    host=_host(endpoint[1].strip('[]'))
    addresses=[ip.ip_interface(s.strip()).ip for s in interface.pop('Address').split(',')]
    addr,=[str(a) for a in addresses if a.version==4]
    # Import only full IPv4 tunnels. Never broaden a provider's narrower ACL.
    allowed=[ip.ip_network(s.strip()) for s in peer['AllowedIPs'].split(',')]
    _check(list(ip.collapse_addresses([net for net in allowed if net.version==4]))==[ip.ip_network('0.0.0.0/0')])
    peer['AllowedIPs']='0.0.0.0/0'
    peer.setdefault('PersistentKeepalive','25')
    interface.pop('DNS',None)
    interface.pop('ListenPort',None)
    for k in ('RandomTrailers','DisableCookies'):
        if k in interface:
            v=interface[k].lower()
            interface[k]={'true':'on','1':'on','false':'off','0':'off'}.get(v,v)
    mtu=interface.pop('MTU',1376)
    return _awg(label,host,_num(endpoint[2]),dict(address=addr,mtu=mtu,interface=interface,peer=peer))

def _amnezia(link):
    blob=_decode(link[6:])
    _check(4<len(blob)<=262144)
    if not blob.startswith(b'{'):
        length=int.from_bytes(blob[:4],'big')
        _check(0<length<=262144)
        decoder=zlib.decompressobj()
        blob=decoder.decompress(blob[4:],length+1)
        _check(decoder.eof and not decoder.unused_data and len(blob)==length)
    data=json.loads(blob)
    _check(len(data['containers'])<=16)
    for item in data['containers']:
        for proto in ('awg','wireguard','wg'):
            if proto not in item:continue
            last=item[proto]['last_config']
            if isinstance(last,str):last=json.loads(last)
            yield _awg_text(last['config'],data.get('description',''))

_XRAY=('vless','vmess','trojan','shadowsocks')
_SS_METHODS=('2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305',
             'aes-128-gcm','aes-192-gcm','aes-256-gcm','chacha20-ietf-poly1305','xchacha20-ietf-poly1305')

def _xray(label,host,number,proto,user,options):
    # Both external formats and restored records go through this constructor.
    host,number=_host(host),_num(number)
    _check(proto in _XRAY)
    config=dict(type=proto,server=host,server_port=number)
    security=options.get('security') or 'none'
    network=options.get('type') or 'tcp'
    _check(network in ('tcp','raw','ws','grpc','httpupgrade'))
    _check(security in ('none','tls','reality'))
    for key in ('allowInsecure','insecure','skip-cert-verify'):
        _check(options.get(key) in (None,'',False,'0','false'))
    _check(options.get('headerType') in (None,'','none'))
    if proto in ('vless','trojan'):_check(security!='none')
    if proto in ('vless','vmess'):
        uid=uuid.UUID(_string(user,36))
        _check(uid.int)
        config['uuid']=str(uid)
        if proto=='vless':
            _check(options.get('encryption') in (None,'','none'))
            if options.get('flow'):
                _check(options['flow']=='xtls-rprx-vision' and network in ('raw','tcp'))
                config['flow']=options['flow']
        else:
            cipher=options.get('scy') or 'auto'
            _check(cipher in ('auto','aes-128-gcm','chacha20-poly1305'))
            config.update(security=cipher,alter_id=_num(options.get('aid') or 0,0))
    else:
        config['password']=_string(user,1024)
        if proto=='shadowsocks':
            method=options['method']
            _check(method in _SS_METHODS and not options.get('plugin') and network in ('raw','tcp') and security=='none')
            if method.startswith('2022-'):
                size=16 if 'aes-128' in method else 32
                _check(all(len(base64.b64decode(part,validate=True))==size for part in user.split(':')))
            config['method']=method
    if security!='none':
        name=_host(options.get('sni') or options.get('host') or host,public=False)
        tls=dict(enabled=True,server_name=name)
        fp=options.get('fp') or ('chrome' if security=='reality' else '')
        if fp:
            _check(fp in ('chrome','firefox','edge','safari','ios','android','qq','360','random','randomized'))
            tls['utls']=dict(enabled=True,fingerprint=fp)
        if options.get('alpn'):
            alpn=options['alpn']
            if isinstance(alpn,str):alpn=alpn.split(',')
            _check(isinstance(alpn,list) and 1<=len(alpn)<=8 and all(a in ('h2','http/1.1','h3') for a in alpn))
            tls['alpn']=alpn
        if security=='reality':
            key=options['pbk']
            _check(re.fullmatch('[A-Za-z0-9_-]{43}',key) and any(_decode(key)))
            sid=options.get('sid') or ''
            _check(re.fullmatch('(?:[a-fA-F0-9]{2}){0,8}',sid))
            tls['reality']=dict(enabled=True,public_key=key,short_id=sid)
        config['tls']=tls
    if network in ('ws','httpupgrade'):
        path=_string(options.get('path') or '/',2048)
        _check(path.startswith('/') and not path.startswith('//') and ' ' not in path and '\\' not in path)
        transport=dict(type=network,path=path)
        authority=_host(options.get('host') or options.get('sni') or host,public=False)
        if network=='ws':transport['headers']={'Host':authority}
        else:transport['host']=authority
        config['transport']=transport
    if network=='grpc':
        _check(options.get('mode') in (None,'','gun') and not options.get('multiMode'))
        service=options.get('serviceName') or ''
        _check(re.fullmatch(r'[a-zA-Z0-9/_+.-]{0,256}',service))
        config['transport']=dict(type='grpc',service_name=service)
    return _record(label,'xray',host,number,config)

def _xray_uri(link):
    _check(len(link)<=32768 and not re.search(r'[\x00-\x1f\x7f]',link))
    if link.startswith('vmess://') and '@' not in link:
        vm=json.loads(_decode(link[8:].partition('#')[0]))
        opts=dict(vm,type=vm.get('net'),security=vm.get('tls'),headerType=vm.get('type'),
                  serviceName=vm.get('path'))
        return _xray(vm.get('ps'),vm['add'],vm['port'],'vmess',vm['id'],opts)
    if link.startswith('ss://') and '@' not in link:
        body,_,label=link[5:].partition('#')
        link='ss://'+_decode(body).decode()+'#'+label
    part=urlsplit(link)
    _check(part.path in ('','/'))
    pairs=parse_qsl(part.query,keep_blank_values=True,max_num_fields=64)
    opts=dict(pairs)
    _check(len(opts)==len(pairs))
    proto=part.scheme
    user=unquote(part.netloc.rsplit('@',1)[0],errors='strict')
    _check(part.username is not None)
    if proto=='ss':
        if ':' not in user:user=_decode(user).decode()
        method,user=user.split(':',1)
        opts['method']=method
        proto='shadowsocks'
    if proto=='trojan':opts.setdefault('security','tls')
    if proto=='vmess':opts['scy']=opts.get('encryption','auto')
    return _xray(unquote(part.fragment,errors='strict'),part.hostname,part.port,proto,user,opts)

def _xray_json(item,label):
    proto=item.get('protocol')
    if proto not in _XRAY or item.get('tag') in ('mp-receiver','mp-loop','mp-deny','proxygpt','proxygpt-loop'):return
    settings=item['settings']
    stream=item.get('streamSettings',{})
    _check(not item.get('proxySettings') and not stream.get('sockopt',{}).get('dialerProxy'))
    security=stream.get('security','none')
    tls=stream.get(security+'Settings',{})
    _check(not any(tls.get(k) for k in ('allowInsecure','insecure','certificates','pinnedPeerCertificateChainSha256',
                                        'pinnedPeerCertificatePublicKeySha256','pinnedPeerCertSha256','verifyPeerCertByName')))
    network=stream.get('network','tcp')
    transport=stream.get(network+'Settings',{})
    options=dict(type=network,security=security,fp=tls.get('fingerprint'),sni=tls.get('serverName'),
                 alpn=tls.get('alpn'),pbk=tls.get('publicKey') or tls.get('password'),sid=tls.get('shortId'),
                 host=transport.get('host') or transport.get('headers',{}).get('Host'),
                 path=transport.get('path'),serviceName=transport.get('serviceName'),
                 multiMode=transport.get('multiMode'),headerType=transport.get('header',{}).get('type'))
    for server in settings.get('vnext') or settings.get('servers') or [settings]:
        for user in server.get('users') or [server]:
            if proto in ('vless','vmess'):
                key=user['id']
                opts=dict(options,flow=user.get('flow'),encryption=user.get('encryption'),
                          aid=user.get('alterId'),scy=user.get('security'))
            else:
                key=user['password']
                opts=dict(options,method=user.get('method'),plugin=user.get('plugin'))
            yield _xray(label or item.get('tag'),server['address'],server['port'],proto,key,opts)

def _restore_xray(label,host,number,config):
    tls=config.get('tls',{})
    reality=tls.get('reality',{})
    transport=config.get('transport',{})
    opts=dict(type=transport.get('type'),path=transport.get('path'),serviceName=transport.get('service_name'),
              host=transport.get('host') or transport.get('headers',{}).get('Host'),
              security='reality' if reality else 'tls' if tls else 'none',sni=tls.get('server_name'),
              fp=tls.get('utls',{}).get('fingerprint'),alpn=tls.get('alpn'),
              pbk=reality.get('public_key'),sid=reality.get('short_id'),scy=config.get('security'),
              aid=config.get('alter_id'),flow=config.get('flow'),method=config.get('method'))
    return _xray(label,host,number,config['type'],config.get('uuid') or config.get('password'),opts)

def validate_outbound(record):
    try:
        label,host,number,config=record['label'],_host(record['host']),_num(record['port']),record['config']
        if record['kind']=='awg':clean=_awg(label,host,number,config)
        else:clean=_restore_xray(label,host,number,config)
        _check(json.dumps(clean,sort_keys=True,allow_nan=False)==json.dumps(record,sort_keys=True,allow_nan=False))
        return clean
    except Exception:raise ValueError(_IMPORT_ERROR) from None

def _parse_records(text):
    text=text.strip().lstrip('\ufeff').strip()
    if not text.startswith(('[','{','#',';')) and '://' not in text:
        text=_decode(''.join(text.split())).decode('utf-8-sig').strip()
    if text.startswith('[Interface]') or re.search(r'(?m)^\s*\[Interface\]\s*$',text):
        yield _awg_text(text)
        return
    if text.startswith(('[','{')):
        data=json.loads(text)
        rows=data if isinstance(data,list) else [data]
        _check(len(rows)<=_MAX_PROFILES)
        for row in rows:
            if isinstance(row,str):
                try:yield _xray_uri(row)
                except (ValueError,KeyError,TypeError,AttributeError):continue
                continue
            if not isinstance(row,dict):continue
            items=row.get('outbounds',[row])
            if not isinstance(items,list):continue
            _check(len(items)<=1024)
            for item in items:
                label=row.get('remarks')
                if len(items)>1 and label and isinstance(item,dict) and item.get('tag'):
                    label=f"{label} · {item['tag']}"
                try:yield from _xray_json(item,label)
                except (ValueError,KeyError,TypeError,AttributeError):continue
        return
    _check(text.count('\n')<4096 and text.count('vpn://')<=_MAX_PROFILES)
    for line in text.splitlines():
        link=line.strip()
        if not link or link.startswith(('#',';')):continue
        try:
            if link.startswith('vpn://'):yield from _amnezia(link)
            else:yield _xray_uri(link)
        except (ValueError,KeyError,TypeError,AttributeError,zlib.error):continue

def parse_outbounds(text):
    """Extract compatible, independent exits. Never resolve/fetch a URL from the contents."""
    try:
        _check(isinstance(text,str) and 0<len(text.encode())<=_MAX_SOURCE)
        result={}
        for count,record in enumerate(_parse_records(text),1):
            _check(count<=1024)
            entry=validate_outbound(record)
            old=result.setdefault(entry['uid'],entry)
            _check(old==entry and len(result)<=_MAX_PROFILES)
        _check(result)
        return list(result.values())
    except Exception:raise ValueError(_IMPORT_ERROR) from None
