"""Independent, fail-closed per-exit routing. No edits to Docker or Amnezia files."""
import ipaddress as ip, json, os, re, sys, time, hashlib, subprocess
from pathlib import Path
from functools import lru_cache
import collections,threading
_http_worker=__name__=='__main__' and sys.argv[1:]==['http-ip']
_probe_worker=__name__=='__main__' and sys.argv[1:]==['route-probe']
if not (_http_worker or _probe_worker):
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
if not (_http_worker or _probe_worker) and Path(__file__).resolve().parent==BASE and (ROOT/'ingress.json').is_file():
    use_ingress(json.loads((ROOT/'ingress.json').read_text()))
def server_routes(st):
    """Старые назначения читаем по сохранённому номеру, никогда по подписи узла."""
    if 'active' not in st:return st
    legacy=st['active']
    domain_check(isinstance(legacy,dict) and 'routingVersion' not in st and
                 all(isinstance(k,str) and re.fullmatch('[A-Z]{2}',k) and
                     type(n) is int and 0<=n<=220 and str(n) in st['nodes'] for k,n in legacy.items()),
                 'Проверьте прежние назначения серверов.')
    def assigned(k):
        domain_check(isinstance(k,str) and k in legacy,'В старом маршруте нет назначенного сервера.')
        return str(legacy[k])
    result=dict(st,routingVersion=2,rules={p:assigned(k) for p,k in st['rules'].items()},
                default=assigned(st['default']) if st['default'] is not None else None)
    del result['active']
    if 'domainRouting' in st:
        def resolve(t):
            if isinstance(t,str) and re.fullmatch('country:[A-Z]{2}',t):
                # Отсутствовавшее направление было закрыто. Позднее добавление
                # сервера с такой же подписью не должно открыть его.
                return 'node:'+assigned(t[8:]) if t[8:] in legacy else 'block'
            return t
        policy=dict(st['domainRouting'])
        for k in ('default','unknown','confirmed'):
            if k in policy:policy[k]=resolve(policy[k])
        if 'ipPolicy' in policy:policy['ipPolicy']={k:resolve(v) for k,v in policy['ipPolicy'].items()}
        policy['rules']=[dict(r,target=resolve(r['target'])) for r in policy['rules']]
        result['domainRouting']=policy
    return result

# Одиночное назначение остаётся строкой с номером, как в старых копиях.
# Для группы используем тот же порядок и время, что в правилах сайтов.
def gateway_ids(key):
    if not isinstance(key,str):return ()
    if re.fullmatch('0|[1-9][0-9]{0,2}',key) and int(key)<=220:return (int(key),)
    if key.startswith('chain:') and not direct_reserve(key):return target_nodes(key)
    return ()

def gateway_value(ids,delay):
    if len(ids)==1:return str(ids[0])
    return 'chain:'+','.join(map(str,ids))+('@'+str(delay) if delay!=60 else '')

def gateway_groups(st):
    return {k:ids for k in (*st.get('rules',{}).values(),st.get('default'))
            if len(ids:=gateway_ids(k))>1}

def configured(st,key):
    ids=gateway_ids(key)
    return bool(ids) and all(str(n) in st.get('nodes',{}) for n in ids)

def destinations(st):
    # Пустая строка зарезервирована под общий выход. Совпадающие списки
    # двух префиксов могут иметь разный действующий сервер после правки.
    return {'':st.get('default'),**st.get('rules',{})}

def gateway(st,key,prefix=None):
    if not configured(st,key):return None
    if key in st['nodes']:
        return None if int(key) in st.get('_healthy',{}).get('unusable',_broken_bridges) else int(key)
    live=snapshot(st)['_healthy']
    if prefix is None:return live['gateways'].get(key)
    return live['assigned'].get(prefix) if destinations(st).get(prefix)==key else None

def applied_assignments(st):
    result={}
    for prefix,key in destinations(st).items():
        ids=gateway_ids(key)
        if not configured(st,key):
            if prefix or key is not None:result[prefix]=None
            continue
        if len(ids)==1:
            result[prefix]=None if ids[0] in _broken_bridges else key
            continue
        n=_applied.get(('base',prefix))
        result[prefix]=str(n) if n in ids and not exit_off(st,n) else None
    return result

def applied_gateways(st):
    # Для старых открытых панелей не выдаём выбор одного клиента за чужой.
    assigned=applied_assignments(st)
    result={}
    for prefix,n in assigned.items():
        key=destinations(st)[prefix]
        if len(gateway_ids(key))<2:continue
        if result.setdefault(key,n)!=n:result[key]=None
    return result

def gateways(st):
    return {n for key in (*st.get('rules',{}).values(),st.get('default')) for n in gateway_ids(key)}

def settings():
    # Миграция в памяти. Файл заменяется атомарно при следующем сохранении.
    return clean_local_exits(server_routes(json.loads(CONF.read_text())))
def save(st):
    need(not {'_healthy','_suspended','_dnsClosed'}.intersection(st),'Runtime snapshot')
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
def forwarding(n,remove=False,wan=None):
    dev=wan or ifname(n)
    for dev1,dev2,extra in [(a(n),dev,['-s',stub(n)+'/32']),(dev,a(n),['-d',stub(n)+'/32','-m','conntrack','--ctstate','RELATED,ESTABLISHED'])]:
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
def ns_rules(n,ns,remove=False,destination='default'):
    table=50000+n
    for i,sel in enumerate(['fwmark '+hex(int(mark(n))),'from '+stub(n)+'/32']):
        pos=9000+4*n+2*i
        policy(pos+1,sel+' unreachable',ns,remove)
        policy(pos,sel+' lookup '+str(table),ns,remove)
    if not remove:
        cmd(*ns,'ip','-4','route','replace',destination,'via',gate(n),'dev',b(n),'table',table)
def attach(n,pid,ns,wan=None,*,panel=None):
    need((n==PANEL)==bool(panel),'Panel interface')
    need((n==DIRECT)==bool(wan),"Direct interface")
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
    if not wan and n!=PANEL:host_policy(n)
    for prefix,iface,addr in [([],a(n),gate(n)),(ns,b(n),stub(n))]:
        cmd(*prefix,'ip','addr','replace',addr+'/30','dev',iface)
        cmd(*prefix,'ip','link','set',iface,'mtu','1376','up')
        cmd(*prefix,'sysctl','-qw','net.ipv4.conf.'+iface+'.rp_filter=2')
    if n!=PANEL:forwarding(n,wan=wan)
    ns_rules(n,ns,destination=public_v4(panel)+'/32' if panel else 'default')
def detach(n,ns):
    stop_import(n)
    health.forget(n)
    dns_health.forget(n)
    if ns: ns_rules(n,ns,True)
    dev=cmd('ip','-j','link','show','dev',a(n),soft=True)
    if dev and json.loads(dev)[0].get('ifalias')=='myproxy-bridge-'+str(n):
        cmd('ip','link','del',a(n))
    unit='mp-tunnel@'+str(n)+'.service'
    if path(n).exists():cmd('systemctl','disable','--now',unit)
    forwarding(n,True); host_policy(n,True)
    cmd('nft','delete','table','inet','mp_tunnel_'+str(n),soft=True)
def exit_profiles(st):
    # В прежних настройках ключи — сами префиксы. Сохраняем идентификаторы
    # и позиции переключателей даже при последующем переименовании.
    if 'exitProfiles' in st:return st['exitProfiles']
    profiles={}
    for key,target in st.get('rules',{}).items():
        ids=gateway_ids(target)
        node=st.get('nodes',{}).get(str(ids[0]),{}) if ids else {}
        label=' '.join(str(node.get('name','')).split())[:48]
        profiles[key]=dict(name=key+' · '+label if label and label.isprintable() else key,prefix=key)
    return profiles

def prefix_index(st):
    return {v['prefix']:k for k,v in exit_profiles(st).items() if v['prefix']}

def skip_common(st,key):
    # Идентификатор выхода стабилен при смене имени, префикса и серверов.
    # Пустая строка обозначает «По умолчанию».
    return key in st.get('skipCommonRules',())

def clean_local_exits(st):
    # После отката старая версия могла удалить выход, не зная про его
    # отметку. Исправляем только местные данные. Архивы проверяем строго.
    keys=st.get('skipCommonRules')
    if not isinstance(keys,list) or not keys:return st
    rules=st.get('rules',{})
    kept=[k for k in keys if not isinstance(k,str) or not k or k in rules]
    if len(kept)==len(keys):return st
    fresh=dict(st)
    if kept:fresh['skipCommonRules']=kept
    else:del fresh['skipCommonRules']
    return fresh

def with_skip_common(st,key,enabled):
    domain_check(type(enabled) is bool and key in destinations(st),'Проверьте режим общих правил выхода.')
    keys=set(st.get('skipCommonRules',()))
    if enabled:keys.add(key)
    else:keys.discard(key)
    fresh=dict(st)
    if keys:fresh['skipCommonRules']=sorted(keys)
    else:fresh.pop('skipCommonRules',None)
    return fresh

def check_exits(st):
    rules=st.get('rules',{})
    profiles=exit_profiles(st)
    domain_check(isinstance(profiles,dict) and set(profiles)==set(rules) and len(profiles)<=128,
                 'Проверьте список выходов. Можно создать до 128 выходов.')
    prefixes=set()
    names={'по умолчанию','выход по умолчанию','автоматически'}
    for key,item in profiles.items():
        domain_check(isinstance(key,str) and re.fullmatch(r'[A-Z][A-Z0-9]{1,9}|e[0-9a-f]{16}',key)
                     and isinstance(item,dict) and set(item)=={'name','prefix'},'Некорректный выход в настройках.')
        name,p=item['name'],item['prefix']
        domain_check(isinstance(name,str) and name==name.strip() and 1<=len(name)<=64 and name.isprintable(),
                     'Задайте название выхода до 64 символов.')
        domain_check(name.casefold() not in names,'Название выхода уже используется.')
        names.add(name.casefold())
        domain_check(isinstance(p,str) and (not p or re.fullmatch('[A-Z][A-Z0-9]{1,9}',p)),'Проверьте префикс выхода.')
        domain_check(not p or p not in prefixes,'Этот префикс уже используется другим выходом.')
        prefixes.add(p)
    skipped=st.get('skipCommonRules',[])
    domain_check(type(skipped) is list and all(isinstance(k,str) and (k=='' or k in rules) for k in skipped)
                 and len(skipped)==len(set(skipped)),'Проверьте выходы без общих правил.')
    pins=st.get('clientExits',{})
    domain_check(isinstance(pins,dict) and all(isinstance(ref,str) and re.fullmatch('[0-9a-f]{24}',ref)
                 and isinstance(key,str) for ref,key in pins.items()),'Проверьте ключи назначений клиентов.')
    domain_check(not missing_exits(st),'Есть потерянные назначения. Выберите выход для клиента или удалите устаревшее назначение в настройках.')

def client_prefix(name,st):
    match=re.fullmatch(r'([A-Za-z][A-Za-z0-9]{1,9})-(.+)',name.strip())
    if not match or not match[2].strip():return ''
    p=match[1].upper()
    if 'exitProfiles' not in st:return p if p in st.get('rules',{}) else ''
    index=st.get('_healthy',{}).get('prefixes')
    return (prefix_index(st) if index is None else index).get(p,'')

def client_exit(name,st,ref=None):
    pins=st.get('clientExits',{})
    # Отсутствие назначения означает автовыбор. Пустая строка закрепляет общий выход.
    if ref in pins:return pins[ref]
    return client_prefix(name,st)

def classify(name,st,ref=None):
    if not name.strip():return None
    key=client_exit(name,st,ref)
    if key=='':return st['default']
    return st.get('rules',{}).get(key)

def with_exit(st,ref,key):
    domain_check(key is None or isinstance(key,str) and (key=='' or key in st['rules']),'Выход не найден. Обновите страницу.')
    pins=dict(st.get('clientExits',{}))
    if key is None:pins.pop(ref,None)
    else:pins[ref]=key
    # При первом ручном назначении закрепляем подписи прежних выходов.
    if pins and 'exitProfiles' not in st:st=dict(st,exitProfiles=exit_profiles(st))
    return dict(st,clientExits=pins)

# One container invocation per fresh snapshot. No cached assignments between
# routing passes. A literal NUL cannot occur in JSON or the awg text output.
_READ_PEERS=r'''set -e
if test -s "$1"; then cat "$1"; else printf '[]'; fi
printf '\000'
awg show "$2" allowed-ips
printf '\000ok'
'''

def _peer_table():
    data=cmd('docker','exec',CT,'sh','-c',_READ_PEERS,'read',FOLDER+'/clientsTable',AWGIF,masked=True)
    need(data.count('\0')==2 and data.endswith('\0ok'),'Incomplete Amnezia client list')
    table,allowed,_=data.split('\0')
    return json.loads(table),allowed.strip()

def _named_peers():
    rows,allowed=_peer_table()
    # A writer may temporarily truncate the table while peers are still up.
    # Re-read both sources once. Never reuse a previous assignment.
    if rows==[] and allowed:rows,allowed=_peer_table()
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
def _parse_stats(text,count):
    result={}
    for line in (text or '').splitlines():
        parts=line.split()
        if len(parts)!=count+1 or not all(re.fullmatch('[0-9]{1,20}',v) for v in parts[1:]):
            continue
        result[parts[0]]=tuple(map(int,parts[1:]))
    return result

# Only the two public counters. Do not use "dump" (it includes private keys).
# Keep the exit status of each read so one failed counter cannot erase another.
_READ_STATS=r'''awg show "$1" transfer
printf '\000%s\000' "$?"
awg show "$1" latest-handshakes
printf '\000%s' "$?"'''

def _peer_stats():
    # Keep the old budget of up to 3 s per field. If the combined read
    # stalls, use only a completed first frame and retry the second alone.
    try:
        data=cmd('docker','exec',CT,'sh','-c',_READ_STATS,'stats',AWGIF,masked=True,soft=True,timeout=3)
    except subprocess.TimeoutExpired as exc:
        data=exc.stdout
        if isinstance(data,bytes):data=data.decode('ascii','replace')
    except (OSError,UnicodeError):
        data=None
    fields=(data or '').split('\0')
    if len(fields)>4:return {},{}
    traffic=_parse_stats(fields[0],2) if len(fields)>=3 and fields[1]=='0' else {}
    if len(fields)==4 and fields[3].isdigit():
        return traffic,_parse_stats(fields[2],1) if fields[3]=='0' else {}
    try:
        times=cmd('docker','exec',CT,'awg','show',AWGIF,'latest-handshakes',masked=True,soft=True,timeout=3)
    except (OSError,subprocess.TimeoutExpired,UnicodeError):
        times=None
    return traffic,_parse_stats(times,1)
# Stored per Amnezia public-key reference. Only byte counts, timestamps and
# the last raw AWG counters survive restart. No addresses or flow history.
class ClientUsage:
    def __init__(self,path=None):
        self.path=path
        self.lock=threading.RLock()
        self.writer=threading.Lock()
        self.sample=threading.Lock()
        self.records={}
        self.periods={}
        self.day_stamp=None
        self.latest=None
        self.dirty=False
        self.error=False
        if not path:return
        try:
            data=json.loads(path.read_bytes())
            if data['version']!=1:raise ValueError()
            for ref,r in data['clients'].items():
                if not re.fullmatch('[a-f0-9]{24}',ref):raise ValueError()
                for k,n in [('a',3),('x',3),('raw',2)]:
                    v=r[k]
                    if not isinstance(v,list) or len(v)!=n or any(type(i)!=int or i<0 for i in v):raise ValueError()
                self.records[ref]={k:r[k] for k in ('a','x','raw')}
            if data['boot']!=self.boot():
                for r in self.records.values():r['raw']=[0,0]
            # Older snapshots only contain lifetime totals. A missing or bad
            # calendar row must never discard those totals or another client.
            periods=data.get('periods')
            if isinstance(periods,dict):
                for ref,p in periods.items():
                    if ref in self.records and self.valid_period(p,self.records[ref]):
                        self.periods[ref]=p
        except FileNotFoundError:pass
        except Exception:
            # Never overwrite an unreadable snapshot or break routing for stats.
            self.records={};self.periods={};self.error=True;self.path=None
    @staticmethod
    def valid_period(p,r):
        if not isinstance(p,dict) or type(p.get('native'))!=bool:return False
        if type(p.get('since'))!=int or p['since']<0:return False
        if not isinstance(p.get('date'),str) or not re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}',p['date']):return False
        for key in ('today','month'):
            v=p.get(key)
            if not isinstance(v,list) or len(v)!=4 or any(type(i)!=int for i in v):return False
        return all(0<=d<=m<=t for d,m,t in zip(p['today'],p['month'],r['a'][:2]+r['x'][:2]))
    def period(self,ref):
        # Same local calendar as ExitUsage. Each interval stores Amnezia
        # upload/download followed by Xray upload/download, never raw totals.
        now=int(time.time())
        # Many Xray deltas can arrive in one second. Convert local time once
        # for the whole batch, under the same lock as the counters.
        if now!=self.day_stamp:
            self.day=time.strftime('%Y-%m-%d',time.localtime(now))
            self.day_stamp=now
        day=self.day
        p=self.periods.get(ref)
        if p is None:
            p=self.periods[ref]=dict(since=now,date=day,native=False,today=[0]*4,month=[0]*4)
        elif p['date']!=day:
            p['today']=[0]*4
            if p['date'][:7]!=day[:7]:p['month']=[0]*4
            p['date']=day
        return p
    @staticmethod
    def boot():
        try:return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        except OSError:return ''
    def flush(self):
        if not self.path:return
        with self.writer:
            with self.lock:
                if not self.dirty:return
                payload=json.dumps(dict(version=1,boot=self.boot(),clients=self.records,periods=self.periods),separators=(',',':'))
                self.dirty=False
            try:
                put(self.path,payload,0o600)
                self.error=False
            except OSError:
                with self.lock:self.error=True;self.dirty=True
    def row(self,ref):
        if ref not in self.records:
            self.records[ref]=dict(a=[0,0,0],x=[0,0,0],raw=[0,0])
        return self.records[ref]
    def rekey(self,ref,new_ref):
        with self.sample,self.lock:
            if history is not None and new_ref:history.replace_client(ref,new_ref)
            old=self.records.pop(ref,None)
            if not old:return
            if new_ref:
                dest=self.row(new_ref)
                for key in ('a','x'):
                    dest[key][0]+=old[key][0]
                    dest[key][1]+=old[key][1]
                    dest[key][2]=max(dest[key][2],old[key][2])
                if ref in self.periods:
                    src=self.period(ref)
                    target=self.period(new_ref)
                    target['since']=min(src['since'],target['since'])
                    target['native']|=src['native']
                    for k in ('today','month'):
                        target[k]=[a+b for a,b in zip(target[k],src[k])]
            self.periods.pop(ref,None)
            self.dirty=True
        self.flush()
    def xray(self,ref,up,down,started):
        with self.lock:
            values=self.row(ref)['x']
            if up or down or started>values[2]:
                # Deltas can arrive long after the connection started.
                p=self.period(ref)
                for k in ('today','month'):
                    p[k][2]+=up;p[k][3]+=down
                values[0]+=up;values[1]+=down
                values[2]=max(values[2],started)
                self.dirty=True
    def amnezia(self,ref,pair,last):
        with self.lock:
            r=self.row(ref)
            if pair is not None:
                p=self.period(ref)
                if list(pair)!=r['raw'] or not p['native']:
                    # The first sample may cover months before installation.
                    # Keep it in lifetime totals and use it as the baseline,
                    # even if zero. A recreated peer restarts both counters.
                    base=r['raw'] if all(i>=v for i,v in zip(pair,r['raw'])) else (0,0)
                    for i in (0,1):
                        delta=pair[i]-base[i]
                        r['a'][i]+=delta
                        if p['native']:
                            p['today'][i]+=delta;p['month'][i]+=delta
                    p['native']=True
                    r['raw']=list(pair)
                    self.dirty=True
            if last is not None and last>r['a'][2]:
                r['a'][2]=last;self.dirty=True
    def poll(self):
        # Serialize periodic and user-requested reads so older counters cannot
        # arrive out of order and be mistaken for a reset.
        with self.sample:
            paths=history.plain if history is not None else None
            traffic,times=_peer_stats()
            measured={}
            for key in traffic.keys()|times.keys():
                ref=_ref(key)
                last=times.get(key,(None,))[0]
                self.amnezia(ref,traffic.get(key),last)
                measured[ref]=(key in traffic,last)
            if paths is not None and history is not None:
                history.native({_ref(k):v for k,v in traffic.items()},paths)
            # Для фонового чтения нужны только результаты последнего замера, без ключей.
            self.latest=(int(time.time()),measured)
            return traffic,times
    def describe(self,ref,known,handshake,connected):
        with self.lock:
            r=self.row(ref)
            au,ad,at=r['a']
            xu,xd,xt=r['x']
            # Preserve known combined amounts during a partial outage. Never
            # substitute a measured zero for an unavailable source.
            def figures(au,ad,xu,xd):
                total=known or bool(xt)
                return dict(uploadBytes=au+xu if total else None,downloadBytes=ad+xd if total else None,
                            amnezia=dict(uploadBytes=au if known else None,downloadBytes=ad if known else None),
                            xray=dict(uploadBytes=xu if connected or xt else None,downloadBytes=xd if connected or xt else None))
            result=figures(au,ad,xu,xd)
            result['amnezia']['lastSeen']=at if handshake is not None else None
            result['xray'].update(lastSeen=xt if connected or xt else None,available=connected)
            p=self.period(ref) if ref in self.periods else None
            result.update(periods=dict(since=p['since'],today=figures(*p['today']),month=figures(*p['month'])) if p else None,
                          lastHandshake=handshake,lastSeen=max(at,xt) or (0 if connected and handshake is not None else None),
                          incomplete=not known or handshake is None or not connected or self.error)
            return result

usage=ClientUsage()
class ExitUsage:
    """Один счётчик на туннель. Переименование и смена подписи его не сбрасывают."""
    def __init__(self):
        self.lock=threading.Lock()
        self.loaded=False
        self.rows={}
    @staticmethod
    def key(n,node):
        return R.hashof(json.dumps([n,node.get('uid') or node.get('ownerKey') or
                                   [node.get('ip'),node.get('v6')]]).encode())
    @staticmethod
    def sample(n):
        folder=Path('/sys/class/net')/ifname(n)
        ident=Path('/proc/sys/kernel/random/boot_id').read_text().strip()+':'+(folder/'ifindex').read_text().strip()
        return ident,*[int((folder/'statistics'/(x+'_bytes')).read_text()) for x in ('rx','tx')]
    def count(self,n,node,sample,now):
        key=self.key(n,node)
        day=time.strftime('%Y-%m-%d',time.localtime(now))
        ident,*current=sample
        with self.lock:
            row=self.rows.setdefault(key,dict(since=now,total=[0,0]))
            previous=row.get('last',current)
            if row.get('dev',ident)!=ident:previous=[0,0]
            delta=[v-old if v>=old else v for v,old in zip(current,previous)]
            if row.get('date')!=day:row['today']=[0,0]
            if row.get('date','')[:7]!=day[:7]:row['month']=[0,0]
            for k in ('today','month','total'):row[k]=[a+b for a,b in zip(row[k],delta)]
            row.update(date=day,last=current,dev=ident)
    def describe(self,n,node):
        with self.lock:
            row=self.rows.get(self.key(n,node))
            if not row:return None
            today=time.strftime('%Y-%m-%d')
            def pair(k,size):
                a,b=row[k] if row['date'][:size]==today[:size] else (0,0)
                return dict(rx=a,tx=b)
            return dict(since=row['since'],today=pair('today',10),month=pair('month',7),total=pair('total',0))
    def poll(self):
        p=ROOT/'exit-usage.json'
        if not self.loaded:
            if p.exists():
                with self.lock:self.rows=json.loads(p.read_text())
            self.loaded=True
        nodes=settings()['nodes']
        for k,node in nodes.items():
            try:self.count(int(k),node,self.sample(int(k)),int(time.time()))
            except (ValueError,OSError):pass
        keys={self.key(int(k),v) for k,v in nodes.items()}
        with self.lock:
            self.rows={k:v for k,v in self.rows.items() if k in keys}
            raw=json.dumps(self.rows,sort_keys=True)
        put(p,raw)
exit_usage=ExitUsage()

# Independent of routes.json and the lifetime counters. Never query live
# connections or hold the routing lock on behalf of a graph request.
history=None

def traffic_keys(st):
    return {**{'exit'+str(n):exit_usage.key(int(n),row) for n,row in st['nodes'].items()},
            'exit'+str(DIRECT):'direct'}

class TrafficHistory:
    """Sparse UTC minutes. A sample exists even during a measured idle minute."""
    def __init__(self,path):
        self.path=path
        self.lock=threading.Lock()
        self.writer=threading.Lock()
        self.pending={}
        self.moves=[]
        self.plain={}
        self.raw={}
        self.error=False
        self.ready=False
        self.partial=False

    def add(self,ref,key,up,down):
        if (not up and not down) or not ref:return
        if min(up,down)<0 or max(up,down)>2**60:return
        with self.lock:
            self._add(int(time.time())//60,ref,key,up,down)

    def _add(self,m,ref,key,up,down):
        # A failed disk or an unbounded number of pairs must not exhaust RAM.
        if key=='other':self.partial=True
        k=(m,ref,key)
        if len(self.pending)>=50000 and k not in self.pending:
            self.partial=True
            return
        pair=self.pending.setdefault(k,[0,0])
        pair[0]+=down
        pair[1]+=up

    def replace_client(self,ref,new):
        if ref!=new:
            with self.lock:
                self.moves.append((ref,new))
                self.raw.pop(ref,None)

    def ordinary(self,paths):
        # Only AFTER a successful classifier commit. No domain traffic can
        # be counted here as well as in the connection event stream.
        with self.lock:
            if self.plain!=paths:
                for ref in list(self.raw):
                    if self.plain.get(ref)!=paths.get(ref):
                        self.raw.pop(ref)
                        self.partial=True
                self.plain=paths

    def native(self,counters,expected=None):
        # Without a site router, a peer has exactly one allowed gateway.
        # Never charge a new exit with the lifetime total or a delta across
        # a policy change, peer reset or loss of the previous measurement.
        now=int(time.time())
        with self.lock:
            # A route may have switched while we were querying WireGuard.
            if expected is not None and expected is not self.plain:
                self.partial=True
                return
            for ref,key in self.plain.items():
                if ref not in counters:
                    self.partial=True
                    self.raw.pop(ref,None)
                    continue
                up,down=counters[ref]
                prior=self.raw.get(ref)
                self.raw[ref]=(up,down,now)
                if not prior:continue
                a,b,t=prior
                if up<a or down<b or not 0<=now-t<=45:
                    self.partial=True
                elif up!=a or down!=b:
                    self._add(now//60,ref,key,up-a,down-b)

    def flush(self,partial=False):
        # A single writer, no disk access from traffic forwarding threads.
        with self.writer:
            now=int(time.time())
            minute=now//60
            with self.lock:
                batch,self.pending=self.pending,{}
                moves,self.moves=self.moves,[]
                partial,self.partial=partial or self.partial,False
            try:
                import sqlite3,contextlib
                fd=os.open(self.path,os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                try:os.fchmod(fd,0o600)
                finally:os.close(fd)
                with contextlib.closing(sqlite3.connect(self.path,timeout=.5)) as db,db:
                    db.execute('PRAGMA secure_delete=ON')
                    db.execute('CREATE TABLE IF NOT EXISTS minutes(m INTEGER PRIMARY KEY, at INTEGER, partial INTEGER)')
                    db.execute('CREATE TABLE IF NOT EXISTS bytes(m INTEGER, client TEXT, node TEXT, down INTEGER, up INTEGER, '
                               'PRIMARY KEY(m,client,node)) WITHOUT ROWID')
                    for table in ('minutes','bytes'):
                        db.execute('DELETE FROM '+table+' WHERE m<? OR m>?',(minute-1439,minute))
                    db.execute('INSERT INTO minutes VALUES(?,?,?) ON CONFLICT(m) DO UPDATE SET at=excluded.at, '
                               'partial=max(partial,excluded.partial)',(minute,now,int(partial)))
                    merge=' ON CONFLICT(m,client,node) DO UPDATE SET down=down+excluded.down, up=up+excluded.up'
                    db.executemany('INSERT INTO bytes VALUES(?,?,?,?,?)'+merge,
                                   ((*k,*v) for k,v in batch.items() if minute-1439<=k[0]<=minute))
                    for old,new in moves:
                        db.execute('INSERT INTO bytes SELECT m,?,node,down,up FROM bytes WHERE client=?'+merge,(new,old))
                        db.execute('DELETE FROM bytes WHERE client=?',(old,))
                self.ready=True
                self.error=False
            except Exception:
                with self.lock:
                    self.partial=True
                    self.moves[:0]=moves
                    for (m,ref,key),(d,u) in batch.items():
                        if minute-1439<=m<=minute:self._add(m,ref,key,u,d)
                if not self.error:print('MyProxy: не удалось записать историю трафика',flush=True)
                self.error=True

    def chart(self,period,client,node):
        if not self.ready or self.error:return None
        import sqlite3,contextlib
        step,count=(1,60) if period=='hour' else (60,24)
        end=int(time.time())//60+1
        start=end-step*count
        bins=[None]*count
        quality=[0]*count
        at=0
        first=end
        try:
            with contextlib.closing(sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True,timeout=.4)) as db:
                db.execute('BEGIN')
                for m,ts,bad in db.execute('SELECT m,at,partial FROM minutes WHERE m>=? AND m<?',(start,end)):
                    i=(m-start)//step
                    bins[i]=[0,0]
                    quality[i]+=int(not bad)
                    at=max(at,ts)
                    first=min(first,m)
                sql='SELECT (m-?)/?,sum(down),sum(up) FROM bytes WHERE m>=? AND m<?'
                args=[start,step,start,end]
                if client:
                    sql+=' AND client=?'
                    args.append(client)
                if node:
                    sql+=' AND node=?'
                    args.append(node)
                for i,d,u in db.execute(sql+' GROUP BY 1',args):
                    bins[i]=[d,u]
        except (ValueError,OSError,sqlite3.Error):return None
        return dict(at=at,start=start*60,since=first*60,step=step*60,bins=bins,
                    partial=[i for i,b in enumerate(bins) if b is not None and
                             quality[i]<start+(i+1)*step-max(first,start+i*step)])


def watch_usage():
    while True:
        partial=False
        try:
            usage.poll()
            usage.flush()
        except Exception:
            partial=True
            print('MyProxy: client counters unavailable',flush=True)
        try:health.flush_history()
        except Exception:pass
        try:exit_usage.poll()
        except Exception:pass
        if history is not None:
            try:
                missing=any(p is not None and not (m and m.ready)
                            for p,m in ((_domain_proc,_domain_meter),(_xray_proc,_xray_meter)))
                history.flush(partial or missing)
            except Exception:pass
        time.sleep(10)


def client_stats(peers,now):
    """Снимок для открытой панели. Не запускает docker и не ждёт сбора статистики."""
    if not peers:return now,{}
    sample=usage.latest
    if not sample or not 0<=now-sample[0]<35:return None,None
    at,measured=sample
    if not measured:return None,None
    missing=_xray_owners if not (_xray_meter and _xray_meter.ready) else ()
    result={}
    for addr,(name,ref) in peers.items():
        known,last=measured.get(ref,(False,None))
        result[ref]=dict(name=name,address=addr,**usage.describe(ref,known,last,ref not in missing))
    return at,result

def client_rows(st):
    peers=_named_peers()
    if not peers:return []
    # Statistics are only collected for the admin view. Routing does not
    # depend on the counters, their availability, or the order of the peers.
    traffic,handshakes=usage.poll()
    missing=_xray_owners if not (_xray_meter and _xray_meter.ready) else ()
    rows=[]
    active=applied_assignments(st)
    for addr in sorted(peers,key=ip.IPv4Address):
        name,key=peers[addr]
        # Server RX is the client's upload. Keep missing values distinct from zero.
        last=handshakes.get(key,(None,))[0]
        ref=_ref(key)
        paused=ref in st.get('paused',())
        slot=client_exit(name,st,ref)
        route=classify(name,st,ref)
        rows.append(dict(address=addr,name=name,ref=ref,paused=paused,exitId=slot,autoExit=client_prefix(name,st),
                         manual=ref in st.get('clientExits',{}),serverId=active.get(slot,route) if name.strip() else None,
                         entry=st.get('clientEntries',{}).get(ref),
                         **usage.describe(ref,key in traffic,last,ref not in missing)))
    return rows
def namespace(*,timeout=35):
    pid,paths,port=R.netinfo(CT,INSIDE,timeout=timeout)
    return pid,['nsenter','-t',str(pid),'-n'],paths,port
def exit_off(st,n):
    return st.get('nodes',{}).get(str(n),{}).get('disabled') is True

def assignments(st,peers):
    result={}
    if gateway_groups(st):st=snapshot(st)
    for addr,(name,ident) in peers.items():
        primary=gateway(st,classify(name,st,ident),client_exit(name,st,ident))
        # With site rules, retain the client's identity. Each matching rule
        # independently chooses its own eligible exit or rejects the traffic.
        blocked=ident in st.get('paused',()) or (not domain_enabled(st) and exit_off(st,primary))
        result[addr]=None if blocked else primary
    return result
def classifier(choices,panel=None):
    # A private nft table in the network namespace sees the /32 before Docker SNAT.
    lines=['add table inet mp_select','delete table inet mp_select','table inet mp_select {',
           ' chain choose { type filter hook prerouting priority -151; policy accept;',
           f'  iifname != "{AWGIF}" return','  meta nfproto != ipv4 counter drop']
    # Отдельный контекст NAT на каждый выход. Обратный пакет приходит
    # с того же mpoutN. Для узла 0 и панели остаётся стандартная зона.
    zones=[' chain sessions { type filter hook prerouting priority -300; policy accept;']
    checks=[' chain verify { type filter hook forward priority -31; policy accept;']
    nat=[' chain bind { type nat hook postrouting priority 89; policy accept;']
    permitted=sorted(str(ip.IPv4Address(addr)) for addr,n in choices.items() if n is not None)
    if panel and permitted:
        # Без маршрутизации по сайтам сохраняем те же ограничения по клиенту.
        target=f"ip saddr {{ {', '.join(permitted)} }} ip daddr {public_v4(panel)} tcp dport 443"
        zones.append(f'  iifname "{AWGIF}" {target} return')
        lines.append(f'  {target} counter meta mark set {mark(PANEL)} return')
        checks.append(f'  iifname "{AWGIF}" {target} oifname "{b(PANEL)}" meta mark {mark(PANEL)} return')
        nat.append(f'  oifname "{b(PANEL)}" {target} snat ip to {stub(PANEL)}')
    for n in sorted(set(choices.values())-{None}):
        sources=', '.join(str(ip.IPv4Address(key)) for key,v in choices.items() if v==n)
        test='ip saddr { '+sources+' }'
        if n==0:
            lines.append('  '+test+' counter return')
            checks.append(f'  iifname "{AWGIF}" '+test+' oifname { "eth0", "eth1" } return')
        else:
            zones.extend([f'  iifname "{AWGIF}" {test} ct zone set {49000+n}',
                          f'  iifname "{b(n)}" ip daddr {stub(n)} ct zone set {49000+n}'])
            lines.append('  '+test+' counter meta mark set '+mark(n)+' return')
            checks.append(f'  iifname "{AWGIF}" '+test+' oifname "'+b(n)+'" meta mark '+mark(n)+' return')
            nat.append('  oifname "'+b(n)+'" '+test+' snat ip to '+stub(n))
    # Ответы со старого выхода после смены маршрута или паузы отбрасываем.
    for n in sorted(set(choices.values())-{None}):
        sources=', '.join(str(ip.IPv4Address(key)) for key,v in choices.items() if v==n)
        incoming='"'+b(n)+'"' if n else '{ "eth0", "eth1" }'
        checks.append(f'  oifname "{AWGIF}" iifname {incoming} ip daddr {{ {sources} }} return')
    if panel and permitted:checks.append(f'  oifname "{AWGIF}" iifname "{b(PANEL)}" ip daddr {{ {", ".join(permitted)} }} return')
    checks.append(f'  oifname "{AWGIF}" counter drop')
    zones+=[' }',' chain origin { type filter hook postrouting priority 110; policy accept;',
            '  oifname { "eth0", "eth1" } ip saddr 10.222.0.0/16 counter drop']
    return '\n'.join(lines+['  counter drop',' }']+checks+[f'  iifname "{AWGIF}" counter drop',' }']+nat+[' }']+zones+[' }','}',''])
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
# Domain lists are shared. Rules refer to a stable list ID and a hash of the
# peer key, never to a display name or to a recyclable tunnel IP.
DIRECT=221  # Node IDs end at 220.
DOMAIN_DEVICE='mpdomain'
DOMAIN_MARK='0x4d50ff00'
DOMAIN_VERSION='1.14.9'
DOMAIN_ENTRIES=10_000
# A pin is a manual entry even when a service publishes the same value.
# Catalog capacity is reserved per signed source, independent of grouping.
CATALOG_ENTRIES=100_000
LIST_ENTRIES=DOMAIN_ENTRIES+CATALOG_ENTRIES
MANUAL_LIMIT_ERROR='Вручную можно добавить до 10 000 записей во всех списках вместе.'
CATALOG_LIMIT_ERROR='В готовых списках доступно до 100 000 записей суммарно.'
ROUTE_RULE_BYTES=4_000_000
DOMAIN_HASH={
    'x86_64':('amd64','24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33',
              '82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f'),
    'aarch64':('arm64','4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505',
               '6c197cce43fd8c7aeeb409576d5a507a1a943b17ef586abac07ba321237e4dec')}
def domain_enabled(st):
    return st.get('domainRouting',{}).get('enabled',False)

class DomainError(Exception):pass
class AddressError(DomainError):
    """Full validation error and a shorter reason beside an omitted IP."""
    def __init__(self,message,reason):
        super().__init__(message)
        self.reason=reason

def domain_check(ok,message='Проверьте настройки маршрутизации по доменам.'):
    if not ok:raise DomainError(message)

def domain_name(value):
    name=value.strip().removesuffix('.').lower()
    try:
        name=name.encode('idna').decode('ascii')
    except UnicodeError:
        name=''
    parts=name.split('.')
    domain_check(len(parts)>1 and len(name)<=253 and not parts[-1].isdigit() and
                 all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in parts),
                 'Проверьте «'+value[:70]+'». Введите домен без https://, пути и порта или публичный IPv4.')
    return name

def is_ipv4_item(value):
    return bool(re.fullmatch(r'[0-9.]+(?:/[0-9]+)?',value))

def public_v4(value,allow_network=False):
    # Require canonical CIDR. Never silently expand a host into a subnet.
    address,slash,bits=value.partition('/')
    domain_check(not slash or allow_network,'Для проверки укажите один адрес из подсети.')
    if slash and not re.fullmatch(r'(?:[0-9]|[12][0-9]|3[0-2])',bits):
        raise AddressError('Длина префикса IPv4 должна быть числом от 0 до 32.','Нужна маска от /0 до /32')
    try:
        host=ip.IPv4Address(address)
        net=ip.IPv4Network((host,int(bits) if slash else 32),strict=False)
    except ValueError:
        raise AddressError('Проверьте IPv4 «'+value[:70]+'». Пример адреса — 1.1.1.1.','Неверный IPv4') from None
    if host!=net.network_address:
        raise AddressError('Укажите один IP без маски или начало подсети — '+str(net)+'.','Начало подсети — '+str(net))
    blocked=next((part for part in NON_PUBLIC_V4 if net.overlaps(part)),None)
    if blocked or not net.network_address.is_global or not net.broadcast_address.is_global:
        if blocked and not net.subnet_of(blocked):reason='Пересечение с '+str(blocked)
        elif host.is_loopback:reason='Обратная петля'
        elif host.is_link_local:reason='Локальный адрес канала'
        elif host.is_multicast:reason='Многоадресная рассылка'
        elif str(blocked)=='100.64.0.0/10':reason='Адрес провайдера (CGNAT)'
        elif str(blocked) in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'):reason='Частная сеть'
        else:reason='Служебный или зарезервированный диапазон'
        raise AddressError('Можно добавлять только публичные адреса и подсети IPv4. Проверьте «'+value[:70]+'».',reason)
    return str(host) if net.prefixlen==32 else str(net)

def domain_item(raw,subdomains):
    value=raw.strip()
    if is_ipv4_item(value):return public_v4(value,True)
    domain_check(':' not in value or value.count(':')<2,'Списки поддерживают только IPv4. IPv6 между серверами работает как прежде.')
    if value.startswith('*.'):
        domain_check(subdomains,'Для *. включите поддомены или укажите точное имя.')
        value=value[2:]
    return domain_name(value)

# Revalidation happens in the same control process on each routing pass.
# Cache only immutable, bounded individual values, never a policy or a decision.
_short_item=lru_cache(maxsize=LIST_ENTRIES)(domain_item)

def target_nodes(value):
    if not isinstance(value,str) or len(value)>145:return ()
    key,_,ids=value.partition(':')
    if key not in ('node','chain'):return ()
    ids,sep,delay=ids.partition('@')
    if sep and (key!='chain' or delay not in DELAY_SUFFIXES):return ()
    parts=ids.split(',')
    if (len(parts)==1)!=(key=='node'):return ()
    # Прямой выход допускается только последним, вне нумерации VPN-серверов.
    if key=='chain' and parts[-1]=='direct':parts.pop()
    if not 1<=len(parts)<=32:return ()
    if any(not re.fullmatch('0|[1-9][0-9]{0,2}',x) for x in parts):return ()
    numbers=tuple(map(int,parts))
    if len(set(numbers))!=len(numbers) or max(numbers)>220:return ()
    return numbers

def direct_reserve(value):
    return bool(target_nodes(value)) and value.partition('@')[0].endswith(',direct')

def domain_target(value,*,allow_reserve=False):
    return isinstance(value,str) and (value in ('client','direct','block') or
                bool(target_nodes(value)) and (allow_reserve or not direct_reserve(value)))

def fixed_targets(st,*,active_only=False):
    d=st.get('domainRouting')
    if not d:return set()
    values=[d['default'],d['unknown'],d.get('confirmed'),*d.get('ipPolicy',{}).values()]
    values.extend(r['target'] for r in d['rules'] if not active_only or r.get('enabled',True))
    return {t for t in values if target_nodes(t)}

def referenced_nodes(st):
    reserve=set(st.get('domainRouting',{}).get('dns',{}).get('servers',()))
    return reserve | {n for t in fixed_targets(st) for n in target_nodes(t)}

def check_targets(st):
    check_exits(st)
    for p,key in destinations(st).items():
        if not p and key is None:continue
        if key is None and p in st.get('_suspended',()):continue
        domain_check(configured(st,key),'Проверьте серверы и задержку. '+('Выход «'+exit_profiles(st)[p]['name']+'»' if p else 'Выход по умолчанию')+'.')
    domain_check(all(str(n) in st['nodes'] for n in referenced_nodes(st)),
                 'Один из выбранных серверов удалён. Проверьте приоритеты и правила.')

def missing_exits(st):
    return {ref for ref,key in st.get('clientExits',{}).items()
            if key!='' and (not isinstance(key,str) or key not in st.get('rules',{}))}

def isolate_missing(st):
    # Блокировка действует только в рабочем снимке. Не менять сохранённую паузу
    # и не отправлять владельца потерянного выхода на общий маршрут.
    unknown=missing_exits(st)
    if not unknown:return st
    pins=st.get('clientExits',{})
    return dict(st,paused=sorted(set(st.get('paused',()))|unknown),
                clientExits={r:k for r,k in pins.items() if r not in unknown})

def runtime_routes(st):
    # Только рабочий снимок для монитора, отката и исправления назначений.
    # Не записывать временные блокировки в постоянные настройки.
    st=isolate_missing(clean_local_exits(st))
    suspended={p for p,k in destinations(st).items() if (p or k is not None) and not configured(st,k)}
    missing={n for n in referenced_nodes(st) if str(n) not in st['nodes']}
    if not (suspended or missing):return st
    view=dict(st,_suspended=sorted(suspended),rules=dict(st['rules']))
    for p in suspended:
        if p:view['rules'][p]=None  # сохраняем сам префикс, чтобы не попасть на общий выход
        else:view['default']=None
    if missing:
        d=separate_routes(st['domainRouting'])
        def safe(t):return 'block' if missing.intersection(target_nodes(t)) else t
        d=dict(d,**{k:safe(d[k]) for k in ('default','confirmed','unknown')})
        d['rules']=[dict(r,target=safe(r['target'])) for r in d['rules']]
        if not dns_auto(d):
            dns=d['dns']
            servers=[n for n in dns['servers'] if n not in missing]
            if dns['servers'] and not servers:view['_dnsClosed']=True
            d['dns']=dict(servers=servers,delay=dns['delay'] if servers else 60)
        view['domainRouting']=d
    return view

def _identity(n,row):
    # A replacement cannot inherit the last successful probe of the old exit.
    data=(n,row.get('uid'),row.get('ownerKey'),row.get('ip'),row.get('v6'),row.get('outboundBox'))
    return R.hashof(json.dumps(data).encode())

def monitored(st):
    expected={n for t in fixed_targets(st,active_only=True) for n in target_nodes(t)} if domain_enabled(st) else set()
    for ids in gateway_groups(st).values():expected.update(ids)
    expected.update(int(k) for k,v in st.get('nodes',{}).items() if v.get('imported'))
    return {n for n in expected if not exit_off(st,n)}

# The dashboard probes all enabled exits. Only explicit routing targets
# participate in the rule health snapshot. Probing never assigns traffic.
def checked_exits(st):
    return {int(k) for k in st['nodes'] if not exit_off(st,k)}

recheck=threading.Event()
CHECK_SECONDS=30
START_RETRY=5
RETURN_SECONDS=120
DELAYS=tuple(range(60,1801,60))
# Одна минута всегда записывается без суффикса.
DELAY_SUFFIXES=frozenset(map(str,DELAYS[1:]))
def target_delay(t):
    return int(t.partition('@')[2] or '60') if target_nodes(t) else 60

def down_seconds(row):
    # От первого отрицательного ответа до последнего подтверждённого замера.
    return 0 if row['good'] else row['at']-row['since']

def threshold_reached(row,delay):
    return down_seconds(row)>=delay or row['recovering_from']>=delay

class ExitHealth:
    """Timers depend on elapsed monotonic time, never on number of clicks or polls."""
    def __init__(self,clock=time.monotonic):
        self.rows={}
        self.times={}
        self.generation=collections.Counter()
        self.clock=clock
        self.lock=threading.RLock()
    def record(self,n,row,external,*,tunnel_down=False):
        key=_identity(n,row)
        with self.lock:
            now=self.clock()
            old=self.rows.get(n)
            if old and old['key']!=key:old=None
            # Пропуск наблюдений не равен перезапуску сервера. Сохраняем
            # факт обрыва, но время без замеров не засчитываем в стабильность.
            continuous=old and now-old['at']<=95
            # No recovery delay until this instance has actually worked.
            # Historical timestamps are for display only.
            confirmed=bool(old and old['confirmed'])
            good=bool(external)
            if good and isinstance(external,str):self.times.setdefault(key,{})['lastOk']=int(time.time())
            since=old['since'] if continuous and good==old['good'] else now
            stable=now-since
            # Правила читают один и тот же интервал сбоя. Пока связь не
            # устоялась, помним длительность предыдущего обрыва для возврата
            # приоритета. Отдельные периоды недоступности не складываем.
            prior=old['recovering_from'] if old else 0
            if good and (not confirmed or stable>=RETURN_SECONDS):prior=0
            elif good and old:prior=max(prior,down_seconds(old),1 if not old['good'] else 0)
            elif old and not continuous:
                # Keep the previously confirmed outage across a gap without
                # counting any unobserved time towards a longer threshold.
                prior=max(prior,down_seconds(old))
            self.rows[n]=dict(key=key,at=now,good=good,confirmed=confirmed or good,since=since,recovering_from=prior,
                              tunnel_down=tunnel_down and not good,
                              ip=external or (old and old['ip']))
    def read(self,n,row,delay=60):
        with self.lock:res=self.rows.get(n)
        if not res or res['key']!=_identity(n,row):return 'pending',None
        now=self.clock()
        if now-res['at']>95:return 'stale',None
        if not res['confirmed'] and now-res['since']<CHECK_SECONDS:return 'pending',None
        allowed=res['confirmed'] and not threshold_reached(res,delay)
        if res['good']:return ('up' if allowed else 'recovering'),res['ip']
        return ('checking' if allowed else 'down'),res['ip']
    def downtime(self,n,row):
        with self.lock:
            r=self.rows.get(n)
            if r and not r['good'] and self.clock()-r['at']<=95 and r['key']==_identity(n,row):
                return int(down_seconds(r))
        return None
    # Display history only. Restoring it must never make an exit eligible.
    def history(self,n,row,*,handshake=None):
        key=_identity(n,row)
        with self.lock:
            seen=self.times.get(key,{})
            if handshake:seen['lastHandshake']=handshake
            if seen:self.times[key]=seen
            return dict(lastOk=seen.get('lastOk'),lastHandshake=seen.get('lastHandshake'))
    def load_history(self):
        try:
            raw=json.loads((ROOT/'exit-history.json').read_text())
            if not isinstance(raw,dict):return
            now=int(time.time())
            with self.lock:
                for key,row in raw.items():
                    if not isinstance(row,dict):continue
                    self.times[key]={field:t for field,t in row.items() if field in ('lastOk','lastHandshake')
                                     and type(t) is int and 0<t<=now}
        except (OSError,ValueError):pass
    def flush_history(self):
        try:
            valid={_identity(int(k),node) for k,node in settings()['nodes'].items()}
            with self.lock:
                self.times={k:v for k,v in self.times.items() if k in valid}
                data=json.dumps(self.times,sort_keys=True)
            put(ROOT/'exit-history.json',data)
        except (OSError,ValueError,KeyError):pass
    def forget(self,n):
        with self.lock:
            self.rows.pop(n,None)
            self.generation[n]+=1

health=ExitHealth()
dns_health=ExitHealth()
_applied={}
_broken_bridges=set()
def dns_order(st):
    # Older installations have no creation dates. Adopt numeric slot order
    # once, then append registrations, including reuse of lower slot numbers.
    available={int(k) for k in st.get('nodes',{}) if re.fullmatch(r'0|[1-9][0-9]{0,2}',str(k)) and int(k)<=220}
    saved=st.get('dnsOrder',[])
    order=[]
    for n in saved if isinstance(saved,list) else ():
        if type(n) is int and n in available:
            order.append(n)
            available.remove(n)
    return order+sorted(available)

# Network slots are bounded and reusable. A record number is independent
# of that slot. Legacy nodes retain their original number without a rewrite.
def server_numbers(st):
    numbers={int(k):row.get('serverNumber',int(k)) for k,row in st['nodes'].items()}
    domain_check(all(type(v) is int and 0<=v<2**53-1 for v in numbers.values())
                 and len(numbers)==len(set(numbers.values()))==len(st['nodes']),
                 'Проверьте номера серверов. В списке есть повторяющийся или неверный номер.')
    return numbers

def number_exit(st,n,row,*,restoring=False):
    # Call under the same writer lock as the insertion. During a profile
    # refresh, keep the record even if the endpoint or its keys changed.
    numbers=server_numbers(st)
    used=set(numbers.values())
    cursor=st.get('next',1)
    domain_check(type(cursor) is int and cursor>=1,'Неверный счётчик серверов.')
    candidate=max(cursor,max(used,default=0)+1)
    if n in numbers:number=numbers[n]
    elif restoring and row.get('serverNumber',n) not in used:number=row.get('serverNumber',n)
    else:number=candidate
    domain_check(type(number) is int and 0<=number<2**53-1 and
                 (numbers.get(n)==number or number not in used),'Не удалось выделить номер сервера.')
    if number!=n or 'serverNumber' in row:row['serverNumber']=number
    st['next']=max(candidate,number+1)

def register_exit(st,n,row):
    need(type(n) is int and 0<=n<=220,'Invalid exit ID')
    order=dns_order(st)
    if n not in order:order.append(n)
    number_exit(st,n,row)
    st['nodes'][str(n)]=row
    st['dnsOrder']=order

def dns_auto(d):
    # The original setting was optional. Configured lists remain manual.
    return 'dns' not in d or d['dns']=={'mode':'auto'}

def dns_policy(st):
    d=st.get('domainRouting',{})
    if not d.get('enabled'):return None
    if dns_auto(d):return dict(mode='auto',servers=dns_order(st),delay=60)
    policy=d['dns']
    return policy if policy['servers'] else None

def dns_nodes(st):
    policy=dns_policy(st)
    if not policy:return set()
    return {n for n in set(policy['servers']) | gateways(st) if not exit_off(st,n)}

def dns_probe(n):
    # The socket is pinned before any packet is sent. Never call the host
    # resolver and never retry over an unbound connection.
    import socket,struct
    if type(n) is not int or not 0<=n<=220:return False
    try:
        dev,source,flag=xray_binding(n)
        token=os.urandom(2)
        question=b'\x07example\x03org\x00\x00\x01\x00\x01'
        packet=token+struct.pack('!5H',0x0100,1,0,0,0)+question
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,dev.encode()+b'\0')
            s.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,flag)
            s.bind((source,0))
            s.connect(('1.1.1.1',53))
            s.send(packet)
            answer=s.recv(4096)
        if len(answer)<=len(packet) or answer[:2]!=token:return False
        flags,qd,an=struct.unpack_from('!3H',answer,2)
        return (flags&0xfa0f)==0x8000 and qd==1 and an>0 and answer[12:len(packet)].lower()==question
    except (OSError,ValueError,KeyError,AttributeError,RuntimeError):return False

def dns_key(primary,policy):
    return ('dns',primary)

def dns_candidates(st,primary,prefix,policy):
    # Сначала действующий сервер. Резерв сохраняет общий порядок DNS
    # (авто или ручной), но не может выйти за границы отмеченного выхода.
    order=(primary,*(n for n in policy['servers'] if n!=primary)) if policy else (primary,)
    if not skip_common(st,prefix):return order
    allowed=gateway_ids(destinations(st).get(prefix))
    if primary not in allowed:return ()
    return tuple(n for n in order if n in allowed)

def applied_dns(st,primary,prefix=None):
    if primary is None or st.get('_dnsClosed'):return None
    policy=dns_policy(st)
    key=('resolver',prefix) if prefix is not None else dns_key(primary,policy)
    n=_applied.get(key) if policy else primary
    if skip_common(st,prefix) and n not in dns_candidates(st,primary,prefix,policy):return None
    return None if exit_off(st,n) else n

def dns_node(st,primary,prefix=None):
    if st.get('_dnsClosed') or type(primary) is not int or not 0<=primary<=220:return None
    policy=dns_policy(st)
    order=dns_candidates(st,primary,prefix,policy)
    if not order:return None
    if not policy:
        return None if exit_off(st,primary) or primary in st.get('_healthy',{}).get('unusable',()) else primary
    if any(type(n) is not int or not 0<=n<=220 or str(n) not in st['nodes'] for n in order):return None
    live=snapshot(st)['_healthy']['dns']
    key=('resolver',prefix) if prefix is not None else dns_key(primary,policy)
    return select_available(live,key,order,policy['delay'],st)

def direct_scope(ids,st):
    # Действующий прямой резерв переживает включение прежнего узла.
    # Новые узлы и заменённые профили требуют подтверждения сбоя заново.
    return frozenset(_identity(n,st['nodes'][str(n)]) for n in ids)

def select_available(live,key,ids,delay,st,*,direct=False):
    # Один отсчёт на узел. Льготное время имеет только уже применённый
    # выход. Изменение таймера не возвращает трафик на молчащий сервер.
    applied=live.get('previous',_applied)
    previous=applied.get(key)
    samples=live['samples']
    def sample(n):
        r=samples.get(n)
        if r and r['confirmed'] and not exit_off(st,n):return r
    old=sample(previous) if previous in ids else None
    keep=old and (old['good'] or down_seconds(old)<delay)
    # Последний положительный ответ без свежего замера допустим только
    # для прежнего активного выхода. Новым назначениям он не предлагается.
    if previous in ids and previous in live.get('held',()) and not exit_off(st,previous):keep=True
    if direct and previous==DIRECT:
        keep=direct_scope(ids,st)<=applied.get(('direct',key),frozenset())
    for n in ids:
        if keep and n==previous:return previous
        r=sample(n)
        if r and r['good'] and (not keep or (old and not old['good']) or not r['recovering_from']):return n
    if direct and (keep or all(exit_off(st,n) or (n in samples and
            down_seconds(samples[n])>=delay) for n in ids)):return DIRECT
    return None

def observed(tracker,expected,st):
    # Снимок ссылок на неизменяемые результаты. Атрибуты правил и клиентов
    # не сбрасывают историю и не создают новых сетевых проверок.
    with tracker.lock:
        now=tracker.clock()
        samples={}
        held=set()
        for n in expected:
            r=tracker.rows.get(n)
            if not r or str(n) not in st['nodes'] or r['key']!=_identity(n,st['nodes'][str(n)]):continue
            if now-r['at']<=95:samples[n]=r
            elif r['good']:held.add(n)
        return dict(previous=dict(_applied),samples=samples,held=held)

def site_key(rule):
    return ('site',rule['list'],rule['client'])

def site_targets(st):
    if not domain_enabled(st):return {}
    d=separate_routes(st['domainRouting'])
    return {**{k:d[k] for k in ('default','confirmed','unknown')},
            **{site_key(r):r['target'] for r in domain_order(d)}}

def routing_health(st):
    live=snapshot(st)['_healthy']
    chosen={('base',p):n for p,n in live['assigned'].items()}
    chosen.update(live['sites'])
    if live['sites'].get('default')==DIRECT:
        chosen['direct','default']=direct_scope(target_nodes(st['domainRouting']['default']),st)
    policy=dns_policy(st)
    if policy:
        for p,n in live['assigned'].items():
            primary=n if n is not None or skip_common(st,p) else gateway_ids(destinations(st)[p])[0]
            chosen[('resolver',p)]=dns_node(st,primary,p)
    return chosen

def snapshot(st,*,previous=None,unusable=None):
    if '_healthy' in st and previous is None and unusable is None:return st
    if unusable is None:unusable=_broken_bridges
    live=observed(health,monitored(st),st)
    st=dict(st,_healthy=live)
    if previous is not None:live['previous']=previous
    live.update(assigned={},gateways={},sites={},unusable=set(unusable),prefixes=prefix_index(st))
    live['held'].difference_update(unusable)
    for n in unusable:live['samples'].pop(n,None)
    for prefix,key in destinations(st).items():
        if not configured(st,key):continue
        ids=gateway_ids(key)
        if len(ids)==1:n=ids[0] if ids[0] not in unusable and not exit_off(st,ids[0]) else None
        else:
            n=select_available(live,('base',prefix),ids,target_delay(key),st)
            if live['gateways'].setdefault(key,n)!=n:live['gateways'][key]=None
        live['assigned'][prefix]=n
    for slot,t in site_targets(st).items():
        if target_nodes(t):live['sites'][slot]=route_node(st,t,None,slot)
    if dns_policy(st):
        dns=live['dns']=observed(dns_health,dns_nodes(st),st)
        dns['previous']=live['previous']
        dns['held'].difference_update(unusable)
        for n in unusable:dns['samples'].pop(n,None)
    return st

def tunnel_unreachable(n):
    # Exit code 1 means no replies. A local error (e.g. no device) is not
    # evidence that the UDP path failed.
    probe=subprocess.run(['ping','-4','-n','-I',ifname(n),'-c','2','-W','2',other(n)],
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=6)
    if probe.returncode not in (0,1):raise DomainError('Проверьте службу туннеля.')
    return probe.returncode==1

_TUNNEL_DOWN=object()
def probe_exit(n,row,*,netns=None):
    try:return external_ip(n,None if row.get('imported') else row['ip'],netns=netns)
    except DomainError:
        # Probe the tunnel itself only after a failed Internet check. Never
        # start probes from UI polling, on a stopped service or a broken bridge.
        if (n and row.get('transport')=='reverse4' and not row.get('imported') and n not in _broken_bridges and
                cmd('systemctl','is-active',f'mp-tunnel@{n}.service',soft=True,timeout=3)=='active' and
                tunnel_unreachable(n)):
            return _TUNNEL_DOWN
        return None

class _LookupFailed(Exception):pass
_NOT_MEASURED=object()
_PROBE_ERRORS=(RuntimeError,OSError,subprocess.TimeoutExpired,ValueError,TypeError,IndexError,KeyError,AttributeError)

def _probe_namespace():
    # Only the health check has a short timeout. Failure to identify the
    # local container tells us nothing about the remote endpoint.
    try:return tuple(namespace(timeout=3)[1])
    except _PROBE_ERRORS as exc:raise _LookupFailed from exc

def _exit_batch():
    # One bounded container lookup per group. If Docker itself is unavailable,
    # skip this sample rather than spawning one more inspect per exit.
    lock=threading.Lock()
    attempted=False
    shared=None
    def probe(n,row):
        nonlocal attempted,shared
        if not n:return probe_exit(n,row)
        if not lock.acquire(timeout=3):raise _LookupFailed
        try:
            if not attempted:
                attempted=True
                shared=_probe_namespace()
            if shared is None:raise _LookupFailed
        finally:lock.release()
        return probe_exit(n,row,netns=shared)
    return probe

def watch_exits():
    _watch(health,checked_exits,probe=None)

def watch_dns():
    _watch(dns_health,dns_nodes,lambda n,row:dns_probe(n))

def _watch(tracker,select_nodes,probe):
    from concurrent.futures import ThreadPoolExecutor,as_completed,TimeoutError as BatchTimeout
    def check(n,row,run):
        try:
            if tracker is health and n and not (Path('/sys/class/net')/a(n)).exists():return None
            if (tracker is dns_health or row.get('imported')) and not (Path('/sys/class/net')/ifname(n)).exists():return None
            return run(n,row)
        except _LookupFailed:return _NOT_MEASURED
        except Exception:return None
    due={}
    batch={}
    limit=16
    with ThreadPoolExecutor(max_workers=limit) as pool:
        while True:
            try:
                st=settings()
                now=time.monotonic()
                nodes={n:st['nodes'][str(n)] for n in select_nodes(st) if str(n) in st['nodes']}
                for n in set(due)-set(nodes):
                    prior=due.pop(n)
                    with tracker.lock:
                        if tracker.generation[n]==prior[2]:tracker.forget(n)
                # Не ставим весь список в очередь за медленными узлами.
                # На каждом проходе возвращаем свободные места уже работающим
                # выходам и заново проверяем состав и поколения профилей.
                active={item[0] for item in batch.values()}
                todo=[]
                for n,row in nodes.items():
                    if n in active:continue
                    key=_identity(n,row)
                    with tracker.lock:
                        generation=tracker.generation[n]
                        previous=tracker.rows.get(n)
                    fresh=n not in due or due[n][0]!=key or due[n][2]!=generation
                    if not fresh and now<due[n][1]:continue
                    healthy=previous and previous['good'] and previous['key']==key
                    todo.append((not healthy,0 if fresh else due[n][1],n,key,generation,previous))
                free=limit-len(batch)
                run=probe
                for _,_,n,key,generation,previous in sorted(todo)[:free]:
                    if run is None:run=_exit_batch()
                    row=nodes[n]
                    scheduled=due[n]=(key,now+CHECK_SECONDS,generation)
                    batch[pool.submit(check,n,row,run)]=(n,row,previous,scheduled)
                for future in as_completed(tuple(batch),timeout=1):
                    n,row,previous,scheduled=batch.pop(future)
                    if due.get(n)!=scheduled:continue
                    result=future.result()
                    key,next_at,generation=scheduled
                    current=settings()['nodes'].get(str(n))
                    if current is None or current.get('disabled') or _identity(n,current)!=key:continue
                    with tracker.lock:
                        # За время проверки сервер могли выключить и включить
                        # снова или уже получить более свежий ответ вручную.
                        if generation!=tracker.generation[n] or tracker.rows.get(n) is not previous:continue
                        if result is _NOT_MEASURED:
                            due[n]=(key,min(next_at,time.monotonic()+START_RETRY),generation)
                            continue
                        if result is _TUNNEL_DOWN:
                            result=None
                            tracker.record(n,row,None,tunnel_down=True)
                        else:tracker.record(n,row,result)
                        current=tracker.rows[n]
                        if not result and tracker.read(n,row)[0]=='pending':
                            due[n]=(key,min(next_at,time.monotonic()+START_RETRY),generation)
                        if (not previous or previous['good']!=current['good'] or
                            down_seconds(previous)//60!=down_seconds(current)//60 or
                            previous['recovering_from']!=current['recovering_from']):
                            recheck.set()
                if len(todo)>free:continue
            except BatchTimeout:continue
            except Exception:pass
            time.sleep(2)



def external_ip(n,want=None,*,netns=None):
    # Check the very same veth -> guarded tunnel used by the clients.
    ns=(netns or namespace()[1]) if n else []
    source=stub(n) if n else ifname(0)
    if n:
        def verify_path(context):
            path=json.loads(cmd(*context,'ip','-j','-4','route','get','1.1.1.1','from',source,
                                timeout=3 if netns is not None else 35))[0]
            need(path.get('dev')==b(n),'Unexpected path')
        try:verify_path(ns)
        except _PROBE_ERRORS:
            # The container may have restarted since the shared lookup.
            # Repeat the guard on a fresh namespace before any Internet test.
            if netns is None:raise
            ns=_probe_namespace()
            verify_path(ns)
    for url in ('https://1.1.1.1/cdn-cgi/trace','https://api.ipify.org'):
        raw=cmd(*ns,'curl','-q','--noproxy','*','--interface',source,'--connect-timeout','2',
                '--user-agent','MyProxy-Health/1','--max-time','4','--max-filesize','4096','-4fsS',url,timeout=6,soft=True)
        if not raw:continue
        match=re.search(r'^ip=(\S+)',raw,re.M)
        try:got=public_v4(match[1] if match else raw.strip())
        except (DomainError,ValueError):continue
        if want is None or got==want:return got
    raise DomainError('Сервер не подтвердил выход в интернет.')


# Public data only. Keep the catalog trust root separate from panel updates.
CATALOG_KEY='d1f0464fca74a8969387e802aeb526fb3e93e614ada39e699a29bce4501813f1'
CATALOG_ERROR='Не удалось проверить данные каталога. Сохранённые списки остались без изменений.'
CATALOG_LIMIT=3*1024*1024
CATALOG_IDS=64

def catalog_bytes(kind,fields):
    return ('MyProxy catalog 1 '+kind+'\n'+json.dumps(fields,sort_keys=True,separators=(',',':'),
                                                     ensure_ascii=True,allow_nan=False)).encode()

@lru_cache(maxsize=256)
def _signed_catalog(key,body,signature):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(signature),body)
    except (InvalidSignature,ValueError):raise DomainError(CATALOG_ERROR) from None

def catalog_verify(kind,record):
    fields=dict(record)
    signature=fields.pop('signature',None)
    domain_check(type(signature) is str and re.fullmatch('[0-9a-f]{128}',signature),CATALOG_ERROR)
    _signed_catalog(CATALOG_KEY,catalog_bytes(kind,fields),signature)

def catalog_meta(meta):
    domain_check(type(meta) is dict and set(meta)=={'id','name','revision','updated','size','domains','ips','sha256','signature'}
        and type(meta['id']) is str and re.fullmatch('[a-z][a-z0-9-]{0,39}',meta['id'])
        and type(meta['name']) is str and 0<len(meta['name'])<=50 and meta['name'].strip()==meta['name']
        and meta['name'].isprintable() and type(meta['sha256']) is str and re.fullmatch('[a-f0-9]{64}',meta['sha256'])
        and all(type(meta[k]) is int and 0<=meta[k]<2**53 for k in ('revision','updated','domains','ips','size'))
        and meta['revision'] and meta['updated'] and 0<meta['size']<=CATALOG_LIMIT
        and 0<meta['domains']+meta['ips']<=CATALOG_ENTRIES,CATALOG_ERROR)
    catalog_verify('service',meta)
    return meta

def catalog_text(items):
    """Canonical TXT. All domains first, blank separator only for mixed files."""
    domains=[];ips=[]
    for v in items:(ips if is_ipv4_item(v) else domains).append(v)
    return ('\n\n'.join('\n'.join(rows) for rows in (domains,ips) if rows)+'\n').encode()

def catalog_manifest(raw):
    def unique(pairs):
        result=dict(pairs)
        domain_check(len(result)==len(pairs),CATALOG_ERROR)
        return result
    domain_check(type(raw) is bytes and 0<len(raw)<=128*1024,CATALOG_ERROR)
    try:doc=json.loads(raw.decode('utf-8'),object_pairs_hook=unique)
    except (ValueError,RecursionError):raise DomainError(CATALOG_ERROR) from None
    domain_check(type(doc) is dict and set(doc)=={'format','version','services','signature'}
        and type(doc['format']) is int and doc['format']==1
        and type(doc['version']) is int and 0<doc['version']<2**53
        and type(doc['services']) is list and 0<len(doc['services'])<=CATALOG_IDS,CATALOG_ERROR)
    ids=set()
    for item in doc['services']:
        meta=catalog_meta(item)
        domain_check(meta['revision']<=doc['version'] and meta['id'] not in ids,CATALOG_ERROR)
        ids.add(meta['id'])
    catalog_verify('index',doc)
    return doc

def catalog_parse(raw):
    domain_check(0<len(raw)<=CATALOG_LIMIT,CATALOG_ERROR)
    try:lines=raw.decode('utf-8').splitlines()
    except UnicodeError:raise DomainError(CATALOG_ERROR) from None
    domain_check(len(lines)<=CATALOG_ENTRIES+1 and all(len(s)<=253 for s in lines),CATALOG_ERROR)
    items=[_short_item(s,False) for s in lines if s]
    domain_check(0<len(items)<=CATALOG_ENTRIES and len(set(items))==len(items) and
                 raw==catalog_text(items),'Проверьте TXT. Сначала домены, затем через пустую строку IPv4 и подсети. Уберите повторы.')
    return items

def catalog_items(meta,values):
    # Authenticated descriptors are portable. Restoration needs neither the
    # network nor the catalog cache. Never widen a subnet during import.
    catalog_meta(meta)
    domain_check(len(values)==meta['domains']+meta['ips'] and len(set(values))==len(values)
        and all(is_ipv4_item(v)==(i>=meta['domains']) for i,v in enumerate(values)),CATALOG_ERROR)
    raw=catalog_text(values)
    domain_check(len(raw)==meta['size'] and hashlib.sha256(raw).hexdigest()==meta['sha256'],CATALOG_ERROR)

def catalog_group(group,manual,sources,auto):
    # One effective copy of each entry. A manual pin and multiple services
    # can own the same row. The routing engine always sees a regular list.
    positions={}
    def indices(values):
        return [positions.setdefault(v,len(positions)) for v in values]
    links=[dict(meta=meta,rows=indices(values)) for meta,values in sources]
    pins=indices(manual)
    return dict(group,domains=list(positions),catalog=dict(auto=auto,sources=links,manual=pins))

def catalog_parts(group):
    items=group['domains']
    binding=group['catalog']
    domain_check(type(binding) is dict and set(binding)=={'auto','sources','manual'} and
        type(binding['auto']) is bool and type(binding['sources']) is list
        and 0<len(binding['sources'])<=CATALOG_IDS,CATALOG_ERROR)
    def collect(rows):
        domain_check(type(rows) is list and len(rows)<=len(items)
            and all(type(n) is int and 0<=n<len(items) for n in rows)
            and len(set(rows))==len(rows),CATALOG_ERROR)
        return [items[n] for n in rows]
    sources=[]
    for source in binding['sources']:
        domain_check(type(source) is dict and set(source)=={'meta','rows'},CATALOG_ERROR)
        values=collect(source['rows'])
        catalog_items(source['meta'],values)
        sources.append((source['meta'],values))
    pins=collect(binding['manual'])
    domain_check(group==catalog_group(group,pins,sources,binding['auto']),CATALOG_ERROR)
    return pins,sources

def domain_settings(d):
    domain_check(isinstance(d,dict) and set(d)-{'ipPolicy','confirmed','dns','ech'}=={'enabled','default','unknown','lists','rules'} and
                 not ('ipPolicy' in d and 'confirmed' in d) and
                 type(d.get('ech',True)) is bool and
                 type(d['enabled']) is bool and domain_target(d['default'],allow_reserve='confirmed' in d) and
                 domain_target(d['unknown']) and isinstance(d['lists'],list) and
                 isinstance(d['rules'],list))
    if not dns_auto(d):
        dns=d['dns']
        domain_check(isinstance(dns,dict) and set(dns)=={'servers','delay'} and
                     type(dns['delay']) is int and dns['delay'] in DELAYS and
                     isinstance(dns['servers'],list) and len(dns['servers'])<=32 and
                     (dns['servers'] or dns['delay']==60) and
                     all(type(n) is int and 0<=n<=220 for n in dns['servers']) and
                     len(set(dns['servers']))==len(dns['servers']),
                     'Для DNS выберите разные резервные серверы и задержку от 1 до 30 минут.')
    if 'confirmed' in d:
        domain_check(domain_target(d['confirmed']))
    if 'ipPolicy' in d:
        mode=d['ipPolicy']
        domain_check(isinstance(mode,dict) and set(mode)=={'confirmed','uncertain'} and
                     all(domain_target(t) for t in mode.values()) and mode['uncertain']!='direct',
                     'Для неподтверждённых запросов выберите шлюз, страну или блокировку.')
    domain_check(len(d['lists'])<=64 and len(d['rules'])<=256,'Доступно до 64 списков и 256 правил.')
    lists={};names=set();used=set();manual=0
    catalog_ids=set();members=0
    for group in d['lists']:
        domain_check(isinstance(group,dict) and set(group)-{'catalog'}=={'id','name','subdomains','domains'} and
                     isinstance(group['name'],str) and isinstance(group['id'],str) and
                     re.fullmatch('[0-9a-z]{1,32}',group['id']) and group['id'] not in lists and
                     type(group['subdomains']) is bool)
        name=group['name'].strip()
        domain_check(0<len(name)<=50 and name.isprintable() and name.casefold() not in names,
                     'Названия списков должны отличаться и занимать от 1 до 50 символов.')
        names.add(name.casefold())
        values=group['domains']
        if isinstance(values,str):values=(m[0] for m in re.finditer(r'[^\s,;]+',values))
        else:domain_check(isinstance(values,list))
        # Normalise before counting. Different lists may intentionally overlap.
        items={}
        for raw in values:
            domain_check(isinstance(raw,str))
            validate=_short_item if len(raw)<=253 and raw.isascii() else domain_item
            # Only wildcards need different cache keys for subdomain mode.
            item=validate(raw,group['subdomains'] and '*' in raw)
            if item in items:continue
            if 'catalog' not in group:
                domain_check(manual+len(items)<DOMAIN_ENTRIES,MANUAL_LIMIT_ERROR)
            else:
                domain_check(manual+members+len(items)<LIST_ENTRIES,CATALOG_LIMIT_ERROR)
            items[item]=None
        domain_check(items,'В списке «'+name+'» нет доменов или IP.')
        lists[group['id']]=dict(group,name=name,domains=list(items))
        if 'catalog' in group:
            domain_check(group['domains']==list(items),CATALOG_ERROR)
            pins,sources=catalog_parts(group)
            manual+=len(pins)
            for meta,rows in sources:
                domain_check(meta['id'] not in catalog_ids,'Этот сервис уже привязан к списку.')
                catalog_ids.add(meta['id'])
                members+=len(rows)
            domain_check(len(catalog_ids)<=CATALOG_IDS,'Слишком много источников в готовых списках.')
            domain_check(members<=CATALOG_ENTRIES,CATALOG_LIMIT_ERROR)
            domain_check(manual<=DOMAIN_ENTRIES,MANUAL_LIMIT_ERROR)
        else:manual+=len(items)
    for rule in d['rules']:
        domain_check(isinstance(rule,dict) and set(rule)-{'enabled'}=={'list','client','target'} and
                     type(rule.get('enabled',True)) is bool and
                     all(isinstance(rule[k],str) for k in ('list','client','target')) and rule['list'] in lists and
                     (not rule['client'] or re.fullmatch('[a-f0-9]{24}',rule['client'])) and
                     (domain_target(rule['target']) or 'confirmed' in d and rule['target']=='paused'))
        key=(rule['list'],rule['client'])
        domain_check(key not in used,'Для этого клиента и списка уже есть правило. Измените его выход.')
        used.add(key)
    result=dict(d,lists=list(lists.values()))
    # Keep enough space for other settings in both backup formats, even
    # when many services contain long names, not the usual short IPv4 rows.
    if members:
        domain_check(len(json.dumps(result,ensure_ascii=False,separators=(',',':')).encode())<=6*1024*1024,
                     'Списки и правила занимают больше 6 МиБ. Уменьшите объём данных для резервной копии.')
    return result

def separate_routes(d):
    """Present the effective v1.4.0–2 settings without changing stored data."""
    if 'confirmed' in d:return d
    if 'ipPolicy' not in d:return dict(d,confirmed=d['unknown'])
    result=dict(d)
    old=result.pop('ipPolicy')
    result.update(default=old['uncertain'],unknown=old['uncertain'],confirmed=old['confirmed'])
    # The previous switch suspended all direct rules. Do not reactivate them
    # by opening, saving or restoring the new form.
    result['rules']=[dict(r,target='paused') if r['target']=='direct' else r for r in d['rules']]
    return result

def domain_direct(d):
    if 'ipPolicy' in d:return d['ipPolicy']['confirmed']=='direct'
    return (direct_reserve(d['default']) or 'direct' in (d['default'],d['unknown'],d.get('confirmed')) or
            any(r['target']=='direct' and r.get('enabled',True) for r in d['rules']))

def domain_passes(d):
    """One ordering for the live engine and the route calculator.

    Personal names, personal addresses, shared names, shared addresses.
    Both parts use the original rule (including its failover slot).
    """
    names_by_id={};ips_by_id={}
    for group in d['lists']:
        key=group['id']
        names=[];networks=[]
        for value in group['domains']:
            if is_ipv4_item(value):
                networks.append(value if '/' in value else value+'/32')
            else:names.append(value)
        if names:
            names_by_id[key]=('mp-list-'+key,{'domain_suffix' if group['subdomains'] else 'domain':names})
        if networks:
            tag=('mp-ip-' if names else 'mp-list-')+key
            ips_by_id[key]=(tag,dict(ip_cidr=networks))
    ordered=domain_order(d)
    for personal in (True,False):
        scope=[r for r in ordered if bool(r['client'])==personal]
        for parts in (names_by_id,ips_by_id):
            for rule in scope:
                part=parts.get(rule['list'])
                if part:yield rule,*part

def domain_lookup(d,client,*,skip_shared=False):
    """One ordered set of rules per check, even for a large multi-address DNS reply."""
    groups={g['id']:g for g in d['lists']}
    seen=set();ordered=[]
    for rule,tag,m in domain_passes(d):
        if skip_shared and not rule['client']:continue
        if rule['client'] and rule['client']!=client:continue
        if tag in seen:continue
        seen.add(tag)
        nets=tuple(map(ip.IPv4Network,m.get('ip_cidr',())))
        ordered.append((m,nets,(rule['target'],groups[rule['list']]['name'],site_key(rule))))
    def lookup(hostname,destination=''):
        # No external DNS lookup: the browser may be using a different resolver.
        name=hostname.strip()
        domain_check(isinstance(destination,str),'Укажите IPv4 назначения.')
        address=destination.strip()
        if is_ipv4_item(name):
            domain_check(not address,'Укажите только один IPv4 назначения.')
            address,name=name,''
        if name:name=domain_name(name)
        addr=ip.IPv4Address(public_v4(address)) if address else None
        for m,nets,result in ordered:
            if ((addr and any(addr in net for net in nets)) or
                (name and (name in m.get('domain',()) or
                           any(name==v or name.endswith('.'+v) for v in m.get('domain_suffix',()))))):
                return result
        if skip_shared:return 'client',None,None
        slot='default' if name else 'unknown'
        return separate_routes(d)[slot],None,slot
    return lookup

def domain_decision(d,client,hostname,destination='',*,with_slot=False,skip_shared=False):
    result=domain_lookup(d,client,skip_shared=skip_shared)(hostname,destination)
    return result if with_slot else result[:2]

def domain_order(d):
    # Never let an old direct exception or a shared CDN address bypass verification.
    rules=(r for r in d['rules'] if r.get('enabled',True) and r['target']!='paused' and ('ipPolicy' not in d or r['target']!='direct'))
    return sorted(rules,key=lambda r:not r['client'])

def route_node(st,target,client,slot=None):
    if target=='client':n=client
    elif target=='direct':n=DIRECT
    elif target_nodes(target):
        ids=target_nodes(target)
        if not all(str(i) in st['nodes'] for i in ids):return None
        live=snapshot(st)['_healthy']
        if slot is None:
            keys=[k for k,t in site_targets(st).items() if t==target]
            slot=keys[0] if len(keys)==1 else target
        n=select_available(live,slot,ids,target_delay(target),st,
                           direct=direct_reserve(target) and target==st['domainRouting']['default'])
    else:n=None
    if n is not None:
        need(type(n) is int and (0<=n<=220 or n==DIRECT and (target=='direct' or direct_reserve(target))),'Node ID')
    return None if exit_off(st,n) or n in st.get('_healthy',{}).get('unusable',()) else n

def dns_primary(st,name,primary,ref=None):
    # При полном отказе группы у DNS остаётся собственный резерв.
    # Без политики DNS недоступный шлюз использовать нельзя.
    if primary is None and dns_policy(st) and not skip_common(st,client_exit(name,st,ref)):
        key=classify(name,st,ref)
        if configured(st,key):return gateway_ids(key)[0]
    return primary

class SwitchPlan:
    """Неизменяемые ограничения sing-box и отдельно выбор внутри каждого списка."""
    def __init__(self,metered=False):
        self.metered=metered
        self.groups={}
        self.selected={}
        self.tags={}
        self.exits=set()
        self.guards=set()
        self.http=set()
        self.limited=False
        self.dns={}
    def owner(self,ref):
        # A private SOCKS hand-off can pick either of two exits after
        # sing-box has finished routing. Distinguish owners of the same
        # rule without changing the candidates, priority or chosen exit.
        return ref+'-' if self.metered and ref and re.fullmatch('[0-9a-f]{24}',ref) else ''
    def select(self,slot,options,value):
        allowed=sorted(set(options)-{'closed'})
        if not allowed:return 'closed'
        tag=self.tags.setdefault(slot,'path'+str(len(self.tags)))
        group={'type':'selector','tag':tag,'outbounds':['closed',*allowed],'interrupt_exist_connections':True}
        domain_check(self.groups.setdefault(tag,group)==group and value in group['outbounds']
                     and self.selected.setdefault(tag,value)==value)
        return tag
    def route(self,st,slot,target,owner,client,current,guard,unknown,ref=None):
        prefix=client_exit(owner,st,ref)
        primary=gateway_ids(classify(owner,st,ref))
        if target=='client':
            ids=primary
            slot=('base',prefix)
        elif target=='dns':
            policy=dns_policy(st)
            # Любой сервер группы может стать основным без перезапуска.
            # Посторонние серверы недоступны даже селектору такого выхода.
            ids=(*primary,*(policy['servers'] if policy and not skip_common(st,prefix) else ()))
            slot=('resolver',prefix)
        else:
            ids=target_nodes(target)
        options={'exit'+str(n) for n in ids}
        self.exits.update(ids)
        if target=='direct' or direct_reserve(target):
            if guard:
                # Сомнительное имя всегда передаём проверяющему процессу.
                # Закрытый шлюз обозначен None и не разрешает обход через панель.
                stem='ech-unknown-' if unknown else 'ech-'
                ident=self.owner(ref)
                stem+=ident+str(DIRECT)+'-'
                guards={stem+str(n) for n in (*primary,None)}
                self.guards.update(guards)
                options.update(guards)
                slot=('guard',slot,prefix)
                if ident:slot+=ident,
            else:
                options.add('exit'+str(DIRECT))
                self.exits.add(DIRECT)
        if current is None:choice='closed'
        elif isinstance(current,tuple):choice=stem+str(current[1])
        else:choice='exit'+str(current)
        tag=self.select(slot,options,choice)
        if target=='dns':self.dns[prefix]=tag
        return tag
    def compile(self,raw):
        model=json.loads(raw)
        # Исключаем только текущий выбор. Смена владельца, адреса,
        # допуска или состава списка требует обычной полной проверки.
        self.signature=R.hashof(raw.encode())
        for out in model['outbounds']:
            if out['type']=='selector':out['default']=self.selected[out['tag']]
        return json.dumps(model,separators=(',',':'))

def domain_config(st,peers,plan=None):
    if plan and plan.metered:
        try:return _domain_config(st,peers,plan)
        except DomainError:
            # Expanded labels must never reduce the existing limits.
            plan.__init__(False)
    return _domain_config(st,peers,plan)

def _domain_config(st,peers,plan):
    st=snapshot(st)
    d=separate_routes(domain_settings(st['domainRouting']))
    choices=assignments(st,peers)
    # Потеря всех выходов группы закрывает действие «маршрут клиента».
    # Сам клиент сохраняет отдельные правила сайтов. Пауза и явный запрет
    # исключают клиента целиком, как и до появления резервов.
    permitted={str(ip.IPv4Address(a)):n for a,n in choices.items() if n is not None or
               (peers[a][1] not in st.get('paused',()) and configured(st,classify(peers[a][0],st,peers[a][1])))}
    # Персональные правила и DNS сохраняют владельца. Остальные пути,
    # включая HTTP с числовым Host и трафик без имени, разделены по выходам.
    shared={};dedicated={}
    for addr,n in permitted.items():
        name,ref=peers[addr]
        group=dedicated if skip_common(st,client_exit(name,st,ref)) else shared
        group[addr]=n
    exits=set();rules=[];guards=set()
    guard=d['enabled'] and d.get('ech',True)
    reject=dict(action='reject',method='drop')
    expanded=0
    def routes(target,who='',slot=None,*,audience=permitted,**match):
        nonlocal expanded
        sources={}
        for addr,client in audience.items():
            if who and peers[addr][1]!=who:continue
            n=dns_node(st,dns_primary(st,peers[addr][0],client,peers[addr][1]),client_exit(peers[addr][0],st,peers[addr][1])) if target=='dns' else route_node(st,target,client,slot)
            if n==DIRECT and guard:
                # Unique hand-off per client's actual gateway. Never let
                # another owner's fallback or a direct dial replace it.
                n=('ech',route_node(st,'client',client))
            if plan and target!='block':
                n=plan.route(st,slot,target,peers[addr][0],client,n,guard,not match,peers[addr][1])
            sources.setdefault(n,[]).append(addr+'/32')
        if plan and plan.metered and guard and (target=='direct' or direct_reserve(target)):
            # Keep room for the panel's local rules as well as selector
            # metadata. Fall back to shared labels before expanding JSON.
            expanded+=(len(json.dumps(match,separators=(',',':')))+160)*len(sources)
            if expanded>1_500_000:raise DomainError('Слишком много меток учёта.')
        for n,addresses in sources.items():
            action=reject
            if isinstance(n,str):
                action=dict(action='route',outbound=n)
            elif isinstance(n,tuple):
                client=n[1]
                if client is None or (type(client) is int and 0<=client<=220 and str(client) in st['nodes']):
                    # If sniffing timed out before a name could be matched,
                    # a later TLS parse alone cannot authorize direct access.
                    prefix='ech' if match else 'ech-unknown'
                    tag=f'{prefix}-{DIRECT}-{client}'
                    guards.add(tag)
                    action=dict(action='route',outbound=tag)
            elif n is not None:
                exits.add(n)
                action=dict(action='route',outbound='exit'+str(n))
            rules.append(dict(match,source_ip_cidr=sorted(addresses),**action))
    # Do not require the user to switch DNS resolvers, or send ordinary DNS
    # out of the direct interface when the unknown-host action is direct.
    routes('dns',network=['tcp','udp'],port=53)
    rules.extend([dict(network='tcp',action='sniff',sniffer=['http','tls'],timeout='750ms'),
                  dict(network='udp',port=443,action='sniff',sniffer=['quic'],timeout='750ms')])
    # Store each entry just once, regardless of the number of recipients.
    sets={}
    for rule,tag,match in domain_passes(d):
        before=len(rules)
        routes(rule['target'],rule['client'],site_key(rule),
               audience=permitted if rule['client'] else shared,rule_set=tag)
        if len(rules)>before and tag not in sets:
            sets[tag]=dict(type='inline',tag=tag,rules=[match])
    outs=[]
    # First consume all visible names. The HTTP sniffer strips numeric hosts,
    # so absence of a name is never itself proof of an IP.
    if dedicated:routes('client',audience=dedicated)
    routes(d['default'],slot='default',audience=shared,domain_regex=['.+'])
    # Одинаковые списки после редактирования могут пока использовать
    # разные выходы. Учитываем решения обоих назначений по отдельности.
    sites=st['_healthy']['sites']
    if (d['confirmed']!=d['unknown'] or sites.get('confirmed')!=sites.get('unknown')
            or plan and len(target_nodes(d['confirmed']))>1):
        groups={}
        for addr,client in shared.items():
            pair=tuple(route_node(st,d[k],client,k) for k in ('confirmed','unknown'))
            if pair[0]==pair[1] and not plan:continue
            ident=plan.owner(peers[addr][1]) if plan else ''
            stem='http-ip-'+ident
            tag=stem+str(pair[0])+'-'+str(pair[1])
            if plan:
                # HTTP проверяет числовой Host. Допускаются только пары
                # из двух настроенных множеств, никогда прямой DNS.
                name=peers[addr][0]
                def values(t):
                    if t=='direct':return (DIRECT,)
                    ids=gateway_ids(classify(name,st,peers[addr][1])) if t=='client' else target_nodes(t)
                    return (*ids,None)
                confirmed,unknown=values(d['confirmed']),values(d['unknown'])
                choices={stem+str(i)+'-'+str(j) for i in confirmed for j in unknown if i!=j}
                common=set(confirmed).intersection(unknown)-{None}
                choices.update('exit'+str(n) for n in common)
                if pair[0]==pair[1]:tag='closed' if pair[0] is None else 'exit'+str(pair[0])
                # Одной паре списков из 32 серверов хватает места целиком.
                # Не создаём неограниченное число обработчиков на всех клиентов.
                if len(plan.http | choices)>1200:
                    if plan.metered:raise DomainError('Слишком много меток учёта.')
                    plan.limited=True
                    choices={tag}
                plan.http.update(v for v in choices if v.startswith('http-ip-'))
                plan.exits.update(common)
                slot=('http',client_exit(name,st,peers[addr][1]))
                if ident:slot+=ident,
                tag=plan.select(slot,choices,tag)
            groups.setdefault(tag,[]).append(addr+'/32')
        for tag,addresses in groups.items():
            rules.append(dict(network='tcp',protocol='http',source_ip_cidr=sorted(addresses),
                              action='route',outbound=tag))
        for tag in sorted(plan.http if plan else groups):
            outs.append(dict(type='socks',tag=tag,server='127.0.0.1',server_port=1,
                             version='5',username=tag,password='pending',network='tcp'))
    routes(d['unknown'],slot='unknown',audience=shared)
    rules.append(reject)
    if plan:
        if plan.metered and len(plan.guards)+len(plan.http)>1200:raise DomainError('Слишком много меток учёта.')
        guards.update(plan.guards)
        exits.update(plan.exits)
        outs.insert(0,dict(tag='closed',type='block'))
        outs.extend(plan.groups.values())
    for tag in sorted(guards):
        outs.append(dict(type='socks',tag=tag,server='127.0.0.1',server_port=1,
                         version='5',username=tag,password='pending',
                         udp_over_tcp=dict(enabled=True,version=1)))
    for n in sorted(exits):
        out=dict(type='direct',tag='exit'+str(n))
        # Node zero uses the separately guarded legacy Docker path.
        if n:out.update(bind_interface=b(n),inet4_bind_address=stub(n),routing_mark=int(mark(n)))
        outs.append(out)
    tun=dict(type='tun',tag='clients',interface_name=DOMAIN_DEVICE,address=['10.223.0.1/30'],
             mtu=1376,stack='gvisor',auto_route=False)
    conf=dict(log=dict(disabled=True),inbounds=[tun],outbounds=outs,route=dict(rules=rules))
    raw=json.dumps(conf,sort_keys=True,separators=(',',':'))
    if plan and plan.metered and expanded and len(raw)>1_500_000:
        raise DomainError('Слишком много меток учёта.')
    # Bound rule expansion independently from the already bounded list data.
    domain_check(len(raw)<=ROUTE_RULE_BYTES,'Слишком много сочетаний клиентов и правил. Объедините назначения.')
    if sets:
        conf['route']['rule_set']=list(sets.values())
        raw=json.dumps(conf,sort_keys=True,separators=(',',':'))
    return raw,permitted,bool(guards) or DIRECT in exits or bool(shared and d['confirmed']=='direct')

def domain_binary(download=False):
    import tarfile,tempfile
    specs=DOMAIN_HASH.get(os.uname().machine)
    domain_check(specs,'Для этого процессора нет проверенной сборки sing-box.')
    arch,archive_hash,exe_hash=specs
    exe=B/'sing-box'
    if exe.is_file() and not exe.is_symlink() and R.hashof(exe.read_bytes())==exe_hash:return exe
    domain_check(download,'Сохраните настройки доменов ещё раз для загрузки sing-box.')
    base='sing-box-'+DOMAIN_VERSION+'-linux-'+arch
    url='https://github.com/SagerNet/sing-box/releases/download/v'+DOMAIN_VERSION+'/'+base+'.tar.gz'
    try:
        with tempfile.TemporaryDirectory() as folder:
            archive=Path(folder)/'binary.tar.gz'
            cmd('/usr/bin/curl','-q','--noproxy','*','--proto','=https','--proto-redir','=https',
                '-fsSL','--max-time','180','--connect-timeout','12','--max-filesize','50000000',
                '-o',archive,url,timeout=190)
            need(R.hashof(archive.read_bytes())==archive_hash,'Archive checksum')
            with tarfile.open(archive,'r:gz') as f:
                member=f.getmember(base+'/sing-box')
                need(member.isfile() and member.size<150000000,'Executable')
                body=f.extractfile(member).read()
            need(R.hashof(body)==exe_hash,'Executable checksum')
            put(exe,body,0o755)
        return exe
    except (OSError,RuntimeError,KeyError,subprocess.TimeoutExpired,tarfile.TarError):
        raise DomainError('Не удалось скачать или проверить sing-box с GitHub. Проверьте доступ с сервера. Настройки не изменены.') from None

PRIVATE_NETS='0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,198.18.0.0/15,224.0.0.0/4,240.0.0.0/4'
NON_PUBLIC_V4=tuple(map(ip.IPv4Network,PRIVATE_NETS.split(',')+[
    '192.0.2.0/24','198.51.100.0/24','203.0.113.0/24','192.88.99.0/24']))
# Отдельный путь к HTTPS этого входа. Номер не входит в диапазон выходов.
PANEL=222
PANEL_SITE=Path('/etc/nginx/conf.d/myproxy-ip.conf')

def panel_address():
    # Адрес берётся только из установки этого VPS, не из правил или копии.
    try:
        file=ROOT/'gateway'
        if file.is_symlink() or PANEL_SITE.is_symlink():return None
        address=public_v4(file.read_text().strip())
        with PANEL_SITE.open() as f:
            if f.readline(96)!='# myproxy-ip '+address+'\n':return None
            if 'listen 443 ssl default_server;' not in f.read():return None
        routes=json.loads(cmd('ip','-j','-4','route','get',address,timeout=3))
        if routes and routes[0].get('type')=='local':return address
    except (OSError,ValueError,TypeError,AttributeError,IndexError,KeyError,RuntimeError,subprocess.TimeoutExpired,DomainError):
        pass
    return None

def panel_guard(address):
    # Пакеты с этого интерфейса не могут проходить через VPS в другую сеть.
    inlet=a(PANEL)
    return f"""add table inet mp_panel
delete table inet mp_panel
table inet mp_panel {{
 chain local_https {{
  type filter hook input priority -27; policy accept;
  iifname "{inlet}" ip saddr {stub(PANEL)} ip daddr {public_v4(address)} fib daddr type local tcp dport 443 ct state {{ new, established }} counter return
  iifname "{inlet}" counter drop
 }}
 chain no_forward {{
  type filter hook forward priority -27; policy accept;
  iifname "{inlet}" counter drop
  oifname "{inlet}" counter drop
 }}
}}
"""

def panel_link(pid,ns,address):
    if not address:return None
    try:
        # Не трогаем чужие интерфейсы. Сначала защита, затем создание пары.
        existing=cmd('ip','-j','link','show','dev',a(PANEL),soft=True)
        if existing:
            need(json.loads(existing)[0].get('ifalias')=='myproxy-bridge-'+str(PANEL),'Panel link conflict')
        elif cmd(*ns,'ip','link','show','dev',b(PANEL),soft=True) is not None:
            return None
        if not existing:
            # Не добавляем даже локальный маршрут, если подсеть или таблица заняты.
            subnet=ip.IPv4Network(gate(PANEL)+'/30',strict=False)
            for prefix in ([],ns):
                for row in json.loads(cmd(*prefix,'ip','-j','-4','route','show','table','main')):
                    dest=row.get('dst','default')
                    if dest!='default' and subnet.overlaps(ip.IPv4Network(dest,strict=False)):return None
            if cmd(*ns,'ip','-4','route','show','table',50000+PANEL,soft=True):return None
            for pref in range(9000+4*PANEL,9000+4*PANEL+4):
                if cmd(*ns,'ip','-4','rule','show','pref',pref):return None
        nft(panel_guard(address))
        attach(PANEL,pid,ns,panel=address)
        return address
    except (OSError,ValueError,IndexError,TypeError,AttributeError,RuntimeError,subprocess.TimeoutExpired):
        # Ошибка дополнительного пути не должна остановить обычные выходы.
        print('MyProxy: не удалось подготовить доступ к панели через Amnezia',flush=True)
        return None

def panel_routes(model,address,xray=False,plan=None):
    """Доставляем локально только уже разрешённые правилами подключения."""
    if not address:return False
    address=public_v4(address)
    dest=dict(network='tcp',port=443,ip_cidr=[address+'/32'])
    rules=[]
    added=False
    for rule in model['route']['rules']:
        # Сохраняем порядок, идентификатор владельца и все запреты. В одном
        # правиле sing-box домен и IP объединяются через ИЛИ, поэтому здесь И.
        if (rule.get('action')=='route' and 'port' not in rule and 'protocol' not in rule
                and not rule['outbound'].endswith('-None')):
            match={k:v for k,v in rule.items() if k not in ('action','outbound')}
            tag='panel'
            if plan:
                selected=plan.selected.get(rule['outbound'],rule['outbound'])
                closed=selected=='closed' or selected.endswith('-None')
                tag=plan.select(('panel',rule['outbound']),['panel'],'closed' if closed else 'panel')
            rules.append(dict(type='logical',mode='and',rules=[dest,match],action='route',
                              outbound=tag,override_address=address,override_port=443))
            added=True
        rules.append(rule)
    if not added:return False
    # Входной адрес назначен внешнему интерфейсу. В Xray закрепляем IP,
    # а локальную доставку через lo проверяем в nft, без SO_BINDTODEVICE.
    out=dict(type='direct',tag='panel',routing_mark=int(mark(PANEL)),
             inet4_bind_address=address if xray else stub(PANEL))
    if not xray:out['bind_interface']=b(PANEL)
    extra=[out]
    if plan:
        known={o['tag'] for o in model['outbounds']}
        extra.extend(v for k,v in plan.groups.items() if k not in known)
    candidate=dict(model,route=dict(model['route'],rules=rules),outbounds=[*model['outbounds'],*extra])
    budget=dict(candidate,route={k:v for k,v in candidate['route'].items() if k!='rule_set'})
    if len(json.dumps(budget,separators=(',',':')))>ROUTE_RULE_BYTES:
        print('MyProxy: для доступа к панели через VPN не хватает места в правилах',flush=True)
        return False
    model.update(candidate)
    return True


def domain_classifier(permitted):
    if not permitted:return classifier({})
    addresses=', '.join(str(ip.IPv4Address(addr)) for addr in sorted(permitted))
    return f"""add table inet mp_select
delete table inet mp_select
table inet mp_select {{
 chain choose {{
  type filter hook prerouting priority -151; policy accept;
  iifname != "{AWGIF}" return
  meta nfproto != ipv4 drop
  ip daddr {{ {PRIVATE_NETS} }} drop
  fib daddr type local drop
  ip saddr {{ {addresses} }} counter meta mark set {DOMAIN_MARK} return
  counter drop
 }}
 chain verify {{
  type filter hook forward priority -31; policy accept;
  iifname "{AWGIF}" oifname != "{DOMAIN_DEVICE}" counter drop
  iifname "{AWGIF}" meta mark != {DOMAIN_MARK} counter drop
  iifname "{DOMAIN_DEVICE}" oifname != "{AWGIF}" counter drop
 }}
 chain keep_source {{
  type nat hook postrouting priority 89; policy accept;
  oifname "{DOMAIN_DEVICE}" meta nfproto ipv4 snat ip to ip saddr
 }}
 chain local_only {{
  type filter hook output priority -31; policy accept;
  oifname "{b(DIRECT)}" meta mark != {mark(DIRECT)} counter drop
  meta mark {mark(DIRECT)} oifname != "{b(DIRECT)}" drop
 }}
}}
"""

def direct_guard(wan,addr):
    need(re.fullmatch('[A-Za-z0-9_.-]{1,15}',wan) and ip.IPv4Address(addr).is_global,'Invalid public route')
    inlet=a(DIRECT)
    return f"""add table inet mp_direct
delete table inet mp_direct
table inet mp_direct {{
 chain protect {{
  type filter hook input priority -25; policy accept;
  iifname "{inlet}" counter drop
 }}
 chain verify {{
  type filter hook forward priority -23; policy accept;
  iifname "{inlet}" oifname != "{wan}" counter drop
  iifname "{inlet}" meta nfproto != ipv4 drop
  iifname "{inlet}" ip saddr != {stub(DIRECT)} counter drop
  iifname "{inlet}" ip daddr {{ {PRIVATE_NETS} }} counter drop
  iifname "{inlet}" meta l4proto {{ tcp, udp }} th dport 53 counter drop
  oifname "{inlet}" iifname != "{wan}" drop
  oifname "{inlet}" ct state != {{ established, related }} drop
 }}
 chain translate {{
  type nat hook postrouting priority 89; policy accept;
  iifname "{inlet}" oifname "{wan}" snat ip to {addr}
 }}
}}
"""

# A direct route is only a candidate. Inspect the initial handshake before
# opening ANY upstream socket. Never look up a name or decode application data.
class _Wire:
    def __init__(self,data):
        self.data=data
        self.at=0
    def left(self):return len(self.data)-self.at
    def take(self,n):
        if n<0 or n>self.left():raise ValueError()
        self.at+=n
        return self.data[self.at-n:self.at]
    def num(self,n):return int.from_bytes(self.take(n),'big')
    def vector(self,n):return self.take(self.num(n))
    def var(self):
        if not self.left():raise ValueError()
        n=1<<(self.data[self.at]>>6)
        return self.num(n)&((1<<(8*n-2))-1)

def clear_hello(message):
    # RFC 8446 ClientHello. Only a complete, unambiguous, positive SNI
    # permits a direct connection. RFC 9849 GREASE uses the same code point.
    try:
        h=_Wire(message)
        if h.num(1)!=1 or h.num(3)!=h.left() or h.num(2)!=0x0303:return False
        h.take(32)
        if len(h.vector(1))>32:return False
        suites=h.vector(2)
        if not suites or len(suites)%2 or h.vector(1)!=b'\0':return False
        ext=_Wire(h.vector(2))
        if h.left():return False
        seen=set()
        while ext.left():
            kind=ext.num(2)
            if kind in seen or kind in (0xfe0d,0xffce):return False
            seen.add(kind)
            body=ext.vector(2)
            if kind==0:
                s=_Wire(body)
                if s.num(2)!=s.left() or s.num(1)!=0:return False
                name=s.vector(2).decode('ascii')
                if s.left() or name.lower()!=domain_name(name):return False
        return 0 in seen
    except (ValueError,DomainError,UnicodeError):return False

async def inspect_stream(reader):
    # Bytes already consumed must be replayed intact on the chosen route,
    # including partial records on timeout. No TLS termination or logging.
    import asyncio
    prefix=bytearray()
    async def take(n):
        buf=await reader.readexactly(n)
        prefix.extend(buf)
        return buf
    async def inspect():
        first=await take(1)
        if first!=b'\x16':
            if not b'A'<=first<=b'Z':return False
            line=await reader.readuntil(b'\r\n')
            prefix.extend(line)
            return bool(re.fullmatch(rb'[A-Z]{3,16} [\x21-\x7e]+ HTTP/1\.[01]\r\n',prefix))
        hello=bytearray()
        for i in range(16):
            if i and await take(1)!=b'\x16':return False
            if await take(2) not in (b'\x03\x01',b'\x03\x03'):return False
            size=int.from_bytes(await take(2),'big')
            if not 1<=size<=16384 or len(hello)+size>65536:return False
            hello.extend(await take(size))
            if len(hello)>=4:
                end=4+int.from_bytes(hello[1:4],'big')
                if end>65536:return False
                if len(hello)>=end:return clear_hello(bytes(hello))
        return False
    try:ok=await asyncio.wait_for(inspect(),1.2)
    except (asyncio.TimeoutError,asyncio.LimitOverrunError):ok=False
    except asyncio.IncompleteReadError as error:
        prefix.extend(error.partial)
        ok=False
    return ok,bytes(prefix)

# RFC 9001 / RFC 9369. Initial packet protection uses public inputs.
# Inspect only client Initial packets, never 0-RTT or application data.
_QUIC_INITIAL={
    1:(0xc0,'38762cf7f55934b34d179ae6a4c80cadccbb7f0a',b'quic '),
    0x6b3343cf:(0xd0,'0dede3def700a6db819381be6e269dcbf9bd2ed9',b'quicv2 ')}
def quic_candidate(packet):
    # The fixed bit can be greased on a connection using a known version.
    return packet[0]&0xc0==0xc0 or bool(packet[0]&0x80 and int.from_bytes(packet[1:5],'big') in _QUIC_INITIAL)

def clear_quic(packet,original=None):
    try:
        if len(packet)>65507 or (original is None and len(packet)<1200):return False
        q=_Wire(packet)
        flags=q.num(1)
        version=q.num(4)
        first,salt,label=_QUIC_INITIAL[version]
        if flags&0xf0!=first:return False
        dcid=q.vector(1)
        if len(dcid)>20 or len(q.vector(1))>20:return False
        if original is not None:
            # A server can replace the CID on the wire. ACKs still use
            # Initial keys derived from the *original* client destination.
            if int.from_bytes(original[1:5],'big')!=version:return False
            dcid=original[6:6+original[5]]
        if len(dcid)<8:return False
        q.take(q.var())
        size=q.var()
        if size>q.left() or size<20:return False
        end=q.at+size
        if size!=q.left():
            if original is None:return False
            # A client may coalesce an Initial ACK with its Handshake.
            tail=_Wire(packet[end:])
            while tail.left():
                flag=tail.num(1)
                if flag&0xc0==0x40:break
                if flag&0xf0!=(0xe0 if version==1 else 0xf0) or tail.num(4)!=version:return False
                if len(tail.vector(1))>20 or len(tail.vector(1))>20:return False
                tail.take(tail.var())
        import hmac
        from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
        def expand(secret,name,size):
            info=size.to_bytes(2,'big')+bytes([len(name)+6])+b'tls13 '+name+b'\0\x01'
            return hmac.digest(secret,info,'sha256')[:size]
        secret=expand(hmac.digest(bytes.fromhex(salt),dcid,'sha256'),b'client in',32)
        hp=expand(secret,label+b'hp',16)
        mask=Cipher(algorithms.AES(hp),modes.ECB()).encryptor().update(packet[q.at+4:q.at+20])
        flags^=mask[0]&15
        if flags&12:return False
        count=1+(flags&3)
        number=bytes(x^y for x,y in zip(q.take(count),mask[1:]))
        header=bytes([flags])+packet[1:q.at-count]+number
        nonce=int.from_bytes(expand(secret,label+b'iv',12),'big')^int.from_bytes(number,'big')
        try:
            clear=AESGCM(expand(secret,label+b'key',16)).decrypt(nonce.to_bytes(12,'big'),packet[q.at:end],header)
        except InvalidTag:return False
        frames=_Wire(clear)
        msg=bytearray()
        ack=False
        while frames.left():
            kind=frames.var()
            if kind in (0,1):continue
            if original is not None:
                # In continuation mode only accept authenticated ACKs. In
                # particular, never mistake a second ClientHello for an ACK.
                if kind not in (2,3):return False
                frames.var()
                frames.var()
                ranges=frames.var()
                if ranges>frames.left()//2:return False
                for _ in range(1+2*ranges+(3 if kind==3 else 0)):frames.var()
                ack=True
                continue
            if kind!=6 or frames.var()!=len(msg):return False
            msg.extend(frames.take(frames.var()))
        return ack if original is not None else clear_hello(bytes(msg))
    except (ImportError,ValueError,KeyError,OverflowError):return False


# Local hand-off for verified HTTP and guarded direct connections. Runs as nobody.
# No keys, user settings, external listener, DNS lookups or request logs.
_HTTP_LIMIT=16384
def verified_http(header,host,port):
    """Return a single bodyless origin request, or None for the unnamed policy."""
    if len(header)>_HTTP_LIMIT or not header.endswith(b'\r\n\r\n'):return None
    lines=header[:-4].split(b'\r\n')
    if not re.fullmatch(rb'(GET|HEAD) /(?!/)[\x21-\x7e]* HTTP/1\.1',lines[0]):return None
    if b'\\' in lines[0] or b'#' in lines[0]:return None
    if type(port) is not int or not 1<=port<=65535:return None
    try:
        address=public_v4(host).encode('ascii')
    except DomainError:
        return None
    allowed={address+b':'+str(port).encode('ascii')}
    if port==80:allowed.add(address)
    seen=set()
    send=[lines[0]]
    for line in lines[1:]:
        key,sep,value=line.partition(b':')
        key=key.lower()
        if (not sep or not re.fullmatch(rb'[a-z0-9-]+',key) or key in seen or
            not re.fullmatch(rb'[\x20-\x7e]*',value)):return None
        seen.add(key)
        value=value.strip(b' ')
        if key==b'host' and value not in allowed:return None
        if key==b'content-length' and value!=b'0':return None
        if (key in (b'transfer-encoding',b'te',b'upgrade',b'trailer',b'expect',b'forwarded',
                    b'x-forwarded-host',b'x-original-host',b'http2-settings') or key.startswith(b'proxy-')):return None
        if key==b'connection':
            if value.lower() not in (b'close',b'keep-alive'):return None
            continue
        send.append(line)
    if b'host' not in seen:return None
    # A second request, upgrade or body on this connection can never inherit
    # the confirmed exit. Only the checked bytes are written upstream.
    return b'\r\n'.join(send)+b'\r\nConnection: close\r\n\r\n'

def http_worker():
    import asyncio,hmac,socket,resource
    # The isolated interpreter runs with -S. Only load the packaged
    # cryptography bindings from this root-owned Debian/Ubuntu path.
    sys.path.append('/usr/lib/python3/dist-packages')
    settings=json.load(sys.stdin)
    passwords=settings['routes']
    # One non-blocking pipe to the parent. Only integers ever leave the
    # worker. There is no database, network request or await in the meter.
    stats={(name,node):[i,0,0] for i,(name,node) in enumerate(settings.get('meters',()))}
    def report():
        for pair in stats.values():
            i,up,down=pair
            if not (up or down):continue
            try:os.write(1,f'{i} {up} {down}\n'.encode('ascii'))
            except BlockingIOError:break
            except OSError:
                stats.clear()
                return
            pair[1]=pair[2]=0
    parent=os.getppid()
    active=0
    # Each connection uses two file descriptors plus room for the listener,
    # event loop and bursts of local accepts.
    soft,_=resource.getrlimit(resource.RLIMIT_NOFILE)
    capacity=1024 if soft==resource.RLIM_INFINITY else max(1,min(1024,(soft-128)//2))
    def bound_socket(node,kind=socket.SOCK_STREAM):
        sock=socket.socket(socket.AF_INET,kind)
        try:
            sock.setblocking(False)
            if settings.get('bindings') is not None:
                dev,source,flag=settings['bindings'][str(node)]
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,dev.encode()+b'\0')
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,flag)
                sock.bind((source,0))
            elif node!=0:
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b(node).encode()+b'\0')
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,int(mark(node)))
                sock.bind((stub(node),0))
            return sock
        except BaseException:
            sock.close()
            raise
    async def connect(node,addr,port):
        sock=bound_socket(node)
        try:
            await asyncio.get_running_loop().sock_connect(sock,(addr,port))
            return await asyncio.open_connection(sock=sock)
        except BaseException:
            sock.close()
            raise
    async def accept(reader,writer):
        # SOCKS5 is only the private hand-off of the original destination.
        # Require per-route credentials and a literal public v4 destination.
        read=reader.readexactly
        ver,count=await read(2)
        if ver!=5 or 2 not in await read(count):return
        writer.write(b'\x05\x02')
        ver,size=await read(2)
        if ver!=1:return
        name=(await read(size)).decode('ascii')
        token=await read((await read(1))[0])
        if name not in passwords:return
        expected,yes,no=passwords[name]
        if not hmac.compare_digest(token,expected.encode('ascii')):return
        if no==DIRECT and settings.get('directUnknown') is not True:return
        writer.write(b'\x01\x00')
        guard=name if name.startswith('ech-') else ''
        request=await read(4)
        if guard and request==b'\x05\x01\x00\x03':
            if await read((await read(1))[0])!=b'sp.udp-over-tcp.arpa':return
            await read(2)
            writer.write(b'\x05\x00\x00\x01'+b'\0'*6)
            return None,0,yes,no,name
        if request!=b'\x05\x01\x00\x01':return
        addr=public_v4(str(ip.IPv4Address(await read(4))))
        port=int.from_bytes(await read(2),'big')
        if port in (0,53):return
        writer.write(b'\x05\x00\x00\x01'+b'\0'*6)
        return addr,port,yes,no,name
    async def datagrams(reader,writer,direct,gateway,unknown,name):
        # Local authenticated sing-box UDP-over-TCP v1 framing. A flow
        # cannot change its destination or upgrade a protected path to direct.
        loop=asyncio.get_running_loop()
        async def receive():
            head=await reader.readexactly(9)
            if head[0]!=0:raise ValueError()
            addr=public_v4(str(ip.IPv4Address(head[1:5])))
            port=int.from_bytes(head[5:7],'big')
            if port in (0,53):raise ValueError()
            packet=await reader.readexactly(int.from_bytes(head[7:9],'big'))
            if not packet or len(packet)>65507:raise ValueError()
            return head[:7],(addr,port),packet
        dest,peer,packet=await asyncio.wait_for(receive(),5)
        # No first packet is sent on the WAN until classification succeeds.
        web=peer[1]==443 or quic_candidate(packet)
        allowed=not web or (not unknown and clear_quic(packet))
        node=direct if allowed else gateway
        if node is None:return
        counter=stats.get((name,node))
        sock=bound_socket(node,socket.SOCK_DGRAM)
        async def uplink():
            while True:
                target,_,data=await asyncio.wait_for(receive(),90)
                if target!=dest:return
                if node==direct and quic_candidate(data):
                    # Do not reuse a direct UDP mapping for a new, hidden
                    # connection. A new Initial must pass its own check.
                    entry=_QUIC_INITIAL.get(int.from_bytes(data[1:5],'big'))
                    if not entry or not data[0]&0x40:return
                    if data[0]&0xf0==entry[0] and not clear_quic(data):
                        if not web or not clear_quic(data,packet):return
                await loop.sock_sendall(sock,data)
                if counter:counter[1]+=len(data)
        async def downlink():
            while True:
                data=await asyncio.wait_for(loop.sock_recv(sock,65535),90)
                writer.write(dest+len(data).to_bytes(2,'big')+data)
                await asyncio.wait_for(writer.drain(),10)
                if counter:counter[2]+=len(data)
        tasks=[]
        try:
            await loop.sock_connect(sock,peer)
            await loop.sock_sendall(sock,packet)
            if counter:counter[1]+=len(packet)
            tasks=[asyncio.create_task(uplink()),asyncio.create_task(downlink())]
            await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:task.cancel()
            if tasks:await asyncio.gather(*tasks,return_exceptions=True)
            sock.close()

    async def copy(reader,writer,counter,direction):
        while True:
            data=await asyncio.wait_for(reader.read(65536),60)
            if not data:break
            writer.write(data)
            await asyncio.wait_for(writer.drain(),30)
            if counter:counter[direction]+=len(data)
        if writer.can_write_eof():writer.write_eof()
    async def handle(reader,writer):
        nonlocal active
        if active>=capacity:
            writer.close()
            return
        active+=1
        remote=None
        tasks=[]
        try:
            args=await asyncio.wait_for(accept(reader,writer),4)
            if not args:return
            addr,port,yes,no,name=args
            if name.startswith('ech-'):
                unknown=name.startswith('ech-unknown-')
                if not addr:
                    await datagrams(reader,writer,yes,no,unknown,name)
                    return
                clear,header=await inspect_stream(reader)
                node=yes if clear and not (unknown and header[:1]==b'\x16') else no
                if node is None:return
                upstream,remote=await asyncio.wait_for(connect(node,addr,port),10)
                remote.write(header)
                await asyncio.wait_for(remote.drain(),10)
                counter=stats.get((name,node))
                if counter:counter[1]+=len(header)
                tasks.append(asyncio.create_task(copy(reader,remote,counter,1)))
                await copy(upstream,writer,counter,2)
                return
            try:
                header=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),3)
            except (asyncio.LimitOverrunError,asyncio.TimeoutError):
                # An incomplete check must not initiate a direct connection.
                if no==DIRECT:return
                header=b''
            checked=verified_http(header,addr,port)
            node=yes if checked is not None else no
            if node is None:return
            upstream,remote=await asyncio.wait_for(connect(node,addr,port),10)
            remote.write(checked if checked is not None else header)
            await asyncio.wait_for(remote.drain(),10)
            counter=stats.get((name,node))
            if counter:counter[1]+=len(checked if checked is not None else header)
            if checked is None:
                tasks.append(asyncio.create_task(copy(reader,remote,counter,1)))
            await copy(upstream,writer,counter,2)
        except (OSError,ValueError,EOFError,DomainError,asyncio.TimeoutError,ConnectionError):
            pass
        finally:
            for task in tasks:task.cancel()
            if tasks:await asyncio.gather(*tasks,return_exceptions=True)
            if remote:remote.close()
            writer.close()
            active-=1
    async def serve():
        if os.getuid()==0:raise RuntimeError('Unexpected user')
        # Test required socket options before acknowledging startup. A failed
        # bind must never be retried using the system default route.
        # Xray can start while an exit interface is still being created.
        # Bind each outgoing socket strictly, even after an interface disappears.
        if settings.get('bindings') is None:
            for node in {n for _,yes,no in passwords.values() for n in (yes,no) if n is not None}:
                if node not in (0,DIRECT):
                    # Выключенный резерв может не иметь моста при запуске.
                    # При передаче соединения bound_socket обязателен всегда.
                    try:socket.if_nametoindex(b(node))
                    except OSError:continue
                bound_socket(node).close()
        server=await asyncio.start_server(handle,'127.0.0.1',0,limit=_HTTP_LIMIT)
        print(server.sockets[0].getsockname()[1],flush=True)
        if stats:
            try:os.set_blocking(1,False)
            except OSError:stats.clear()
        async with server:
            while os.getppid()==parent and parent!=1:
                await asyncio.sleep(1)
                if stats:report()
    asyncio.run(serve())

_GUARD_METER=re.compile(r'(?:http-ip|ech|ech-unknown)-([0-9a-f]{24})-(?:None|[0-9]+)-(?:None|[0-9]+)')

def read_guard_usage(stream,targets,store):
    # Never trust an index or byte count from an unprivileged child.
    with stream:
        while line:=stream.readline(80):
            if not re.fullmatch(rb'[0-9]{1,5} [0-9]{1,18} [0-9]{1,18}\n',line):continue
            i,up,down=map(int,line.split())
            if i<len(targets):store.add(*targets[i],up,down)

def http_start(ns,raw,*,direct_unknown=False,bindings=None,meter_keys=None):
    global _http_proc,_xray_http
    import select,secrets
    config=json.loads(raw)
    tunnels=[o for o in config['outbounds'] if o['type']=='socks']
    if not tunnels:return raw
    routes={}
    meters=[];targets=[]
    for outbound in tunnels:
        tag=outbound['tag']
        nodes=[None if v=='None' else int(v) for v in tag.split('-')[-2:]]
        need(all(n is None or 0<=n<=DIRECT for n in nodes) and
             (nodes[1]!=DIRECT or direct_unknown is True),'HTTP policy')
        outbound['password']=secrets.token_hex(32)
        routes[tag]=[outbound['password'],*nodes]
        tracked=_GUARD_METER.fullmatch(tag)
        if tracked and meter_keys:
            for node in set(nodes)-{None}:
                meters.append((tag,node))
                targets.append((tracked[1],meter_keys.get('exit'+str(node),'other')))
    # CAP_NET_RAW allows SO_MARK on Linux 5.17+. No admin capabilities,
    # configuration files or credentials on the command line.
    proc=subprocess.Popen([*ns,'setpriv','--reuid=nobody','--regid=nogroup','--clear-groups',
        '--bounding-set=-all,+net_raw','--inh-caps=+net_raw','--ambient-caps=+net_raw',
        '--no-new-privs',sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'http-ip'],
        cwd='/',stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    if bindings is None:_http_proc=proc
    else:_xray_http=proc
    try:
        with proc.stdin as stream:
            stream.write(json.dumps(dict(routes=routes,directUnknown=direct_unknown,bindings=bindings,meters=meters)).encode())
        if not select.select([proc.stdout],[],[],5)[0]:raise TimeoutError()
        port=int(proc.stdout.readline(10))
        if not 1024<=port<=65535:raise ValueError()
    except (ValueError,OSError):
        proc.stdout.close()
        raise DomainError('Не запустилась проверка IP. Проверьте поддержку SO_MARK для CAP_NET_RAW в ядре Linux.') from None
    if targets and history is not None:
        try:
            threading.Thread(target=read_guard_usage,args=(proc.stdout,targets,history),daemon=True,name='guard-statistics').start()
        except RuntimeError:
            history.partial=True
            proc.stdout.close()
    else:proc.stdout.close()
    for outbound in tunnels:outbound['server_port']=port
    return json.dumps(config,separators=(',',':'))

_http_proc=None
_domain_proc=None
_domain_key=None
_domain_plan=None
_domain_meter=None
def domain_wan():return ROOT/'domain-wan'
def domain_running():
    return (_domain_proc is not None and _domain_proc.poll() is None and
            (_http_proc is None or _http_proc.poll() is None))

def domain_ready(ns):
    return domain_running() and cmd(*ns,'ip','link','show','dev',DOMAIN_DEVICE,soft=True) is not None

def stop_domains():
    global _domain_proc,_domain_key,_http_proc,_domain_plan,_domain_meter
    if _domain_meter:
        _domain_meter.finish()
        _domain_meter=None
    _domain_plan=None
    for proc in (_domain_proc,_http_proc):
        if proc is None or proc.poll() is not None:continue
        proc.terminate()
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=2)
    _domain_key=None
    _domain_proc=None
    _http_proc=None

def remove_direct(ns):
    if not domain_wan().exists():return
    wan=domain_wan().read_text().strip()
    need(re.fullmatch('[A-Za-z0-9_.-]{1,15}',wan),'Unknown WAN')
    ns_rules(DIRECT,ns,True)
    dev=cmd('ip','-j','link','show','dev',a(DIRECT),soft=True)
    if dev and json.loads(dev)[0].get('ifalias')=='myproxy-bridge-'+str(DIRECT):
        cmd('ip','link','del',a(DIRECT))
    forwarding(DIRECT,True,wan)
    cmd('nft','delete','table','inet','mp_direct',soft=True)
    domain_wan().unlink()

def domain_policy(ns,remove=False):
    policy(9951,'fwmark '+DOMAIN_MARK+' unreachable',ns,remove)
    policy(9950,'fwmark '+DOMAIN_MARK+' lookup 50500',ns,remove)
    if not remove:
        cmd(*ns,'sysctl','-qw','net.ipv4.conf.'+DOMAIN_DEVICE+'.rp_filter=2')
        cmd(*ns,'ip','-4','route','replace','default','dev',DOMAIN_DEVICE,'table','50500')

def domain_start(exe,ns,raw):
    import tempfile
    global _domain_proc
    # Конфигурация и ключ локального управления передаются только через stdin.
    with tempfile.TemporaryFile() as f:
        f.write(raw.encode());f.seek(0)
        _domain_proc=subprocess.Popen([*ns,'setpriv','--reuid=nobody','--regid=nogroup','--clear-groups',
            '--bounding-set=-all,+net_admin,+net_raw','--inh-caps=+net_admin,+net_raw',
            '--ambient-caps=+net_admin,+net_raw','--no-new-privs',str(exe),'run','-c','stdin'],
            cwd='/',stdin=f,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(60):
        time.sleep(.05)
        if not domain_running():break
        if domain_ready(ns):
            time.sleep(.12)
            if domain_running():return
            break
    stop_domains()
    raise DomainError('Не запустился sing-box. Проверьте доступ к TUN и утилиту setpriv на сервере.')

# sing-box 1.14.9, daemon/started_service.proto. Изолированный процесс
# входит только в нужное сетевое пространство. Ключ не попадает в argv.
_SWITCH_RPC=r"""
import http.client,json,socket,sys
if len(sys.argv)==1:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        print(sock.getsockname()[1])
else:
    port,secret,changes=json.load(sys.stdin)
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=1)
    for group,tag in changes:
        a=group.encode('ascii')
        b=tag.encode('ascii')
        if max(len(a),len(b))>127:raise ValueError()
        data=bytes([10,len(a)])+a+bytes([18,len(b)])+b
        conn.request('POST','/daemon.StartedService/SelectOutbound',b'\0'+len(data).to_bytes(4,'big')+data,
                     {'Content-Type':'application/grpc-web+proto','Authorization':'Bearer '+secret})
        with conn.getresponse() as res:
            if res.status!=200 or res.read(256)!=bytes(5)+b'\x80\0\0\0\x10grpc-status: 0\r\n':raise ValueError()
    conn.close()
"""

def switch_rpc(ns,payload=None):
    args=[*ns,'setpriv','--reuid=nobody','--regid=nogroup','--clear-groups','--no-new-privs',
          sys.executable,'-I','-B','-S','-c',_SWITCH_RPC]
    if payload is None:return int(cmd(*args,masked=True,timeout=3))
    cmd(*args,'select',data=json.dumps(payload),masked=True,timeout=4)

def switch_live(ns,old,plan):
    if not old or old.signature!=plan.signature:return False
    changes=[(k,v) for k,v in plan.selected.items() if old.selected.get(k)!=v]
    if changes:
        # При ошибке отдельного вызова конфигурация может быть применена
        # частично. Вызывающий код закроет вход и загрузит проверенный снимок.
        changes.sort(key=lambda item:item[1]!='closed')
        try:switch_rpc(ns,(old.port,old.secret,changes))
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):return False
    old.selected=plan.selected
    return True

def apply_domains(st,pid,ns,peers,panel=None):
    global _domain_key,_domain_plan
    raw,permitted,direct=domain_config(st,peers)
    if panel:
        model=json.loads(raw)
        if panel_routes(model,panel):raw=json.dumps(model,sort_keys=True,separators=(',',':'))
    data=domain_classifier(permitted)
    nft(data,ns,check=True)
    key=(pid,R.hashof(raw.encode()),tuple(sorted((addr,peers[addr][1]) for addr in permitted)))
    ready=domain_ready(ns)
    repaired=_broken_bridges-st['_healthy']['unusable']
    restart=key!=_domain_key or not ready or (_domain_plan is None and bool(repaired))
    def prepare_paths(use_direct):
        if use_direct:
            wan,addr=R.route('-4','1.1.1.1')
            guard=direct_guard(wan,addr)
            if domain_wan().exists() and domain_wan().read_text()!=wan:remove_direct(ns)
            put(domain_wan(),wan)
            nft(guard)
            attach(DIRECT,pid,ns,wan)
        else:remove_direct(ns)
    def activate():
        domain_policy(ns)
        need(domain_ready(ns),'Domain router')
        nft(data,ns)
    plan=None
    if restart:
        plan=SwitchPlan(history is not None)
        try:
            stable,_,direct=domain_config(st,peers,plan)
            if panel:
                model=json.loads(stable)
                if panel_routes(model,panel,plan=plan):stable=json.dumps(model,sort_keys=True,separators=(',',':'))
            compiled=plan.compile(stable)
        except DomainError:
            plan=None
        if (ready and _domain_key and key[::2]==_domain_key[::2] and plan and
                _domain_plan and _domain_plan.signature==plan.signature):
            # Состав клиентов и разрешения прежние. Меняем выбор последним,
            # когда все сетевые операции, способные помешать откату, прошли.
            prepare_paths(_domain_plan.direct)
            activate()
            _domain_key=None
            try:
                if switch_live(ns,_domain_plan,plan):
                    _domain_key=key
                    return
            finally:
                # Частичное управление исключает повторное использование
                # старого снимка даже при ошибке следующей команды nft.
                if _domain_key is None:stop_domains()
    if restart:
        nft(classifier({}),ns)
        stop_domains()
        exe=domain_binary()
        if plan:
            try:
                import secrets
                plan.port=switch_rpc(ns)
                plan.secret=secrets.token_hex(32)
                model=json.loads(compiled)
                model['services']=[dict(type='api',listen='127.0.0.1',listen_port=plan.port,secret=plan.secret,dashboard=False)]
                compiled=json.dumps(model,separators=(',',':'))
            except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired):plan=None
        else:plan=None
        if plan and cmd(exe,'check','-c','stdin',data=compiled,masked=True,timeout=12,soft=True) is None:
            plan=None
        if not plan and cmd(exe,'check','-c','stdin',data=raw,masked=True,timeout=12,soft=True) is None:
            raise DomainError('sing-box отклонил правила. Проверьте списки доменов и параметры выхода.')
    elif _domain_plan:
        direct=_domain_plan.direct
    prepare_paths(direct)
    if restart:
        # A failed route never enables direct access. Only an explicitly
        # selected unnamed route can authorize it for the HTTP worker.
        direct_unknown=separate_routes(st['domainRouting'])['unknown']=='direct'
        try:
            try:
                domain_start(exe,ns,http_start(ns,compiled if plan else raw,direct_unknown=direct_unknown,
                                                meter_keys=traffic_keys(st) if history is not None else None))
                if plan:plan.direct=direct
                _domain_plan=plan
            except DomainError:
                if not plan:raise
                stop_domains()
                domain_start(exe,ns,http_start(ns,raw,direct_unknown=direct_unknown))
            if _domain_plan is None or _domain_plan.limited:
                print('MyProxy: часть маршрутов Amnezia при переключении потребует перезапуска sing-box',flush=True)
        except Exception:
            stop_domains()
            raise
    activate()
    _domain_key=key


# Each sing-box already has a private authenticated loopback API. The Xray
# listener is on the host, the site router in the Amnezia network namespace.
# sing-box 1.14.9, daemon/started_service.proto. Its authenticated local
# SubscribeConnections stream includes short-lived TCP and UDP connections.
# Keep only counters, owner, actual egress, connection ID and start time.
def _wire_fields(body):
    offset=0
    def number():
        nonlocal offset
        value=0
        for shift in range(0,70,7):
            if offset>=len(body):raise ValueError()
            b=body[offset];offset+=1
            value|=(b&127)<<shift
            if not b&128:return value
        raise ValueError()
    while offset<len(body):
        key=number()
        tag,wire=key>>3,key&7
        if not tag:raise ValueError()
        if wire==0:yield tag,number()
        elif wire in (1,2,5):
            size=number() if wire==2 else (8 if wire==1 else 4)
            end=offset+size
            if end>len(body):raise ValueError()
            if wire==2:yield tag,body[offset:end]
            offset=end
        else:raise ValueError()

class XrayMeter:
    def __init__(self,owners,keys=None,domain=None):
        import secrets,socket
        self.owners=owners
        self.keys=keys or {}
        self.domain=domain
        if domain:
            self.pid,plan=domain
            self.port,self.secret=plan.port,plan.secret
        else:
            self.secret=secrets.token_hex(32)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                self.port=sock.getsockname()[1]
        self.seen={}
        self.closed=collections.deque()
        self.ready=False
        self.stop=threading.Event()
        self.gate=threading.Lock()
        self.connection=None
    def configure(self,raw):
        model=json.loads(raw)
        model['services']=[dict(type='api',listen='127.0.0.1',listen_port=self.port,
                                secret=self.secret,dashboard=False)]
        return json.dumps(model,separators=(',',':'))
    def count(self,row,up,down,started):
        if not self.domain:usage.xray(row[0],up,down,started)
        if history is not None and row[4]:
            history.add(row[0],row[4],up,down)
    def events(self,body,initial=False):
        current=set() if initial else None
        reset=False
        for tag,value in _wire_fields(body):
            if tag==2:reset=value==1
            if tag!=1:continue
            event=dict(_wire_fields(value))
            cid=event.get(2)
            if not isinstance(cid,bytes) or not 1<=len(cid)<=64:continue
            if initial:current.add(cid)
            kind=event.get(1,0)
            old=self.seen.get(cid)
            if kind==1:
                if not old or old[3]:continue
                up,down=event.get(4,0),event.get(5,0)
                if up or down:
                    self.count(old,up,down,0)
                    old[1]+=up;old[2]+=down
                continue
            if kind not in (0,2) or 3 not in event:continue
            c={k:v for k,v in _wire_fields(event[3]) if k in (2,6,10,12,13,16,17,19)}
            if self.domain:
                if c.get(2)!=b'clients':continue
                ref=self.owners.get(c.get(6,b'').split(b':',1)[0].decode('ascii'))
            else:
                if c.get(2)!=b'xray':continue
                ref=self.owners.get(c.get(10,b'').decode('ascii'))
            if not ref or (old and old[0]!=ref):continue
            # Start, close and reconnect snapshots use lifetime totals. Count
            # only the difference from already received updates for this ID.
            a,b=c.get(16,0),c.get(17,0)
            if not old:
                # Field 19 is the terminal outbound, even when a live
                # selector has switched since this connection was created.
                tag=c.get(19,b'').decode('ascii')
                key=None if tag in ('panel','closed') or _GUARD_METER.fullmatch(tag) else self.keys.get(tag,'other')
                old=self.seen[cid]=[ref,0,0,False,key]
            a=max(a,old[1]);b=max(b,old[2])
            self.count(old,a-old[1],b-old[2],c.get(12,0)//1000)
            old[1:3]=a,b
            if not old[3] and (kind==2 or c.get(13)):
                old[3]=True
                self.closed.append(cid)
                # The server replays its last 1000 closed flows on reconnect.
                if len(self.closed)>2048:self.seen.pop(self.closed.popleft(),None)
        if initial and reset:
            # Forget open IDs whose close events were missed during a disconnect.
            self.seen={k:v for k,v in self.seen.items() if k in current}
            self.closed=collections.deque(k for k in self.closed if k in current)
    def stream(self,final=False):
        import http.client
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=.5 if final else 60)
        if not final:self.connection=conn
        try:
            conn.request('POST','/daemon.StartedService/SubscribeConnections',bytes(5),{
                'Content-Type':'application/grpc-web+proto','Authorization':'Bearer '+self.secret})
            with conn.getresponse() as res:
                if res.status!=200:raise ValueError()
                initial=True
                while final or not self.stop.is_set():
                    header=res.read(5)
                    if len(header)!=5 or header[0]!=0:raise ValueError()
                    size=int.from_bytes(header[1:],'big')
                    if size>16*1024*1024:raise ValueError()
                    data=res.read(size)
                    if len(data)!=size:raise ValueError()
                    with self.gate:
                        if not final and self.stop.is_set():return
                        self.events(data,initial)
                        initial=False
                        self.ready=True
                    if final:return
                    # Do not keep transient connection metadata between frames.
                    del data
        finally:conn.close()
    def follow(self):
        if self.domain:
            # setns affects the calling thread only. This is a dedicated
            # observer, never a request, routing or worker-pool thread.
            try:
                with open('/proc/'+str(self.pid)+'/ns/net','rb') as ns:
                    if hasattr(os,'setns'):os.setns(ns.fileno(),0x40000000)
                    else:
                        import ctypes
                        if ctypes.CDLL(None).setns(ns.fileno(),0x40000000)!=0:return
            except Exception:return
        while not self.stop.is_set():
            try:self.stream()
            except Exception:self.ready=False
            self.stop.wait(.4)
    def finish(self):
        import socket
        self.stop.set()
        try:self.connection.sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError,OSError):pass
        if self.domain:return  # Never use the host loopback for the Docker API.
        try:
            # A final snapshot accounts for bytes since the last 1s update.
            self.stream(final=True)
        except Exception:pass
        usage.flush()

def observe_amnezia(st,peers,pid,choices):
    global _domain_meter
    if history is None:return
    try:
        keys=traffic_keys(st)
        if choices is not None:
            history.ordinary({peers[addr][1]:keys['exit'+str(n)] for addr,n in choices.items() if n is not None})
            return
        if _domain_plan is None:
            history.ordinary({ref:'other' for _,ref in peers.values()})
            history.partial=True
            return
        history.ordinary({})
        owners={addr:pair[1] for addr,pair in peers.items()}
        if _domain_meter:
            # stop_domains clears the meter on an actual restart. Keeping
            # its flow IDs here prevents replaying 1000 closed connections.
            with _domain_meter.gate:
                _domain_meter.owners=owners
                _domain_meter.keys=keys
            return
        _domain_meter=XrayMeter(owners,keys,(pid,_domain_plan))
        threading.Thread(target=_domain_meter.follow,daemon=True,name='site-statistics').start()
    except Exception:
        history.partial=True


_xray_plan=None
_xray_meter=None
_xray_owners=set()
_xray_proc=None
_xray_http=None
_xray_key=None
_xray_idle=False
XRAY_PORT=18789

def xray_binding(n):
    if n==DIRECT:
        dev,addr=R.route('-4','1.1.1.1')
        public_v4(addr)
    elif n:dev,addr=ifname(n),src(n)
    else:dev,addr=ifname(0),json.loads(LEG.read_text())['local']
    need(re.fullmatch('[A-Za-z0-9_.-]{1,15}',dev) and ip.IPv4Address(addr),'Interface')
    return dev,addr,int(mark(n)) if n else int(R.MARK,0)

def xray_guard(bindings):
    head=['add table inet mp_xray','delete table inet mp_xray','table inet mp_xray {',
          ' chain verify { type filter hook output priority -33; policy accept;']
    nets=', '.join(map(str,NON_PUBLIC_V4))
    for dev,addr,flag in bindings.values():
        check='  meta mark '+str(flag)+' '
        if flag==int(mark(PANEL)):
            address=public_v4(addr)
            head.append(check+f'oifname "lo" ip saddr {address} ip daddr {address} fib daddr type local tcp dport 443 counter return')
            head.append(check+'counter drop')
            continue
        if flag==int(mark(DIRECT)):head.append(check+'meta l4proto { tcp, udp } th dport 53 counter drop')
        head.extend([check+'meta nfproto != ipv4 drop',check+'ip daddr { '+nets+' } drop',
                     check+'fib daddr type local drop',check+'ip saddr != '+addr+' drop',
                     check+'oifname != "'+dev+'" counter drop'])
    return '\n'.join(head+[' }','}',''])

def xray_access(st,rows,peers):
    # A link authenticates a transport. Only its existing Amnezia peer
    # determines policy. Never look up a client by label, prefix or address.
    clients={ref:name for name,ref in peers.values()}
    result={}
    for ref,link in rows.items():
        owner=link.get('client')
        if not owner or owner not in clients or link['paused'] or owner in st.get('paused',()):continue
        name=clients[owner]
        if configured(st,classify(name,st,owner)):result[ref]=(name,owner)
    return result

def xray_config(st,rows,clients=None,panel=None,plan=None):
    if not rows:return None,{}
    allowed=xray_access(st,rows,read_peers() if clients is None else clients)
    if not allowed:return None,{}
    # Each VLESS credential keeps a distinct authentication tag. Compile
    # once per owner and expand to the owner's enabled links at the end.
    owners={}
    for ref,(name,owner) in sorted(allowed.items()):owners.setdefault(owner,[]).append(ref)
    peers={'10.255.255.'+str(i):allowed[links[0]] for i,links in enumerate(owners.values(),1)}
    def tags(addresses):
        return sorted(tag for addr in addresses for tag in owners[peers[addr][1]])
    enabled=domain_enabled(st)
    # A transport-only Xray listener needs the ordinary gateway even when
    # the optional site router (and its automatic DNS policy) is disabled.
    config=st if enabled else dict(st,domainRouting=dict(
        enabled=True,default='client',unknown='client',lists=[],rules=[],dns=dict(servers=[],delay=60)))
    config=snapshot(config)
    raw,permitted,_=domain_config(config,peers,plan)
    users=[dict(name=k,uuid=rows[k]['uuid']) for k in sorted(allowed)]
    model=json.loads(raw)
    model['inbounds']=[dict(type='vless',tag='xray',listen='127.0.0.1',listen_port=XRAY_PORT,users=users,
                            transport=dict(type='ws',path='/xray/v1/connect'))]
    bindings={}
    dns=[];resolve=[]
    destinations={addr:dns_node(config,dns_primary(config,peers[addr][0],primary,peers[addr][1]),client_exit(peers[addr][0],config,peers[addr][1])) for addr,primary in permitted.items()}
    if plan:
        destinations={a:plan.dns[client_exit(peers[a][0],config,peers[a][1])] for a in permitted}
    denied=tags(a for a,node in destinations.items() if node is None)
    if denied:
        # A VLESS destination may already be a domain before sniffing.
        # Refuse it before any resolution or generic site rule can run.
        resolve.append(dict(auth_user=denied,domain_regex=['.+'],action='reject',method='drop'))
    for n in sorted(set(destinations.values())-{None}):
        who=tags(a for a,node in destinations.items() if node==n)
        tag='resolver'+str(n)
        dns.append(dict(type='udp',tag=tag,server='1.1.1.1',detour=n if plan else 'exit'+str(n)))
        resolve.append(dict(auth_user=who,action='resolve',strategy='ipv4_only',server=tag,disable_cache=True))
    if plan or dns_policy(config) or not dns:
        # Never let sing-box pick another owner's resolver, the default
        # interface or the OS resolver when all exits are down.
        dns.insert(0,dict(type='hosts',tag='dns-closed',path=['/dev/null']))
    model['dns']=dict(servers=dns,strategy='ipv4_only',disable_cache=True)
    model['route']['default_domain_resolver']=dns[0]['tag']
    for out in model['outbounds']:
        if out['type'] in ('selector','block'):continue
        if out['type']=='socks':
            for val in out['tag'].split('-')[-2:]:
                if val!='None':bindings[int(val)]=xray_binding(int(val))
            continue
        n=int(out['tag'][4:])
        dev,source,flag=bindings[n]=xray_binding(n)
        out.update(bind_interface=dev,inet4_bind_address=source,routing_mark=flag)
    rules=[dict(ip_version=6,action='reject',method='drop'),*resolve,
           dict(ip_cidr=[str(x) for x in NON_PUBLIC_V4],action='reject',method='drop')]
    for r in model['route']['rules']:
        if 'source_ip_cidr' in r:
            r['auth_user']=tags(a.split('/')[0] for a in r.pop('source_ip_cidr'))
        if not enabled and r['action']=='sniff':continue
        rules.append(r)
    model['route']['rules']=rules
    if panel_routes(model,panel,xray=True,plan=plan):
        bindings[PANEL]=('lo',panel,int(mark(PANEL)))
    return json.dumps(model,sort_keys=True,separators=(',',':')),bindings

def xray_ready(st):
    if not st.get('xray'):return _xray_proc is None
    if _xray_idle:return True
    return (_xray_proc is not None and _xray_proc.poll() is None and
            (_xray_http is None or _xray_http.poll() is None))

def stop_xray():
    global _xray_proc,_xray_key,_xray_http,_xray_idle,_xray_meter,_xray_owners,_xray_plan
    _xray_plan=None
    if _xray_meter:
        _xray_meter.finish()
        _xray_meter=None
    _xray_owners=set()
    for proc in (_xray_proc,_xray_http):
        if proc is None or proc.poll() is not None:continue
        proc.terminate()
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=2)
    _xray_proc=_xray_http=_xray_key=None
    _xray_idle=False

class XrayUnavailable(DomainError):
    pass

class XrayPortBusy(XrayUnavailable):
    pass

def check_xray_port():
    if _xray_proc is not None and _xray_proc.poll() is None:return
    import socket
    try:
        with socket.socket() as port:
            port.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            port.bind(('127.0.0.1',XRAY_PORT))
    except OSError:
        raise XrayPortBusy('Локальный порт 18789 занят. Проверьте, какая программа его использует.') from None

def sync_xray(st,peers=None):
    global _xray_proc,_xray_key,_xray_idle,_xray_meter,_xray_owners,_xray_plan
    if not st.get('xray') and _xray_proc is None:
        _xray_idle=False
        return
    import transfer
    try:
        links=transfer.open_xray(st)
        panel=panel_address()
        st=snapshot(st)
        if links and peers is None:peers=read_peers()
        raw,bindings=xray_config(st,links,peers,panel)
        if raw is None:
            stop_xray()
            _xray_idle=bool(st.get('xray'))
            cmd('nft','delete','table','inet','mp_xray',soft=True)
            return
        owners={u['name']:links[u['name']]['client'] for u in json.loads(raw)['inbounds'][0]['users']}
        key=R.hashof((raw+json.dumps(owners,sort_keys=True)).encode())
        ready=_xray_proc is not None and xray_ready(st) and cmd('nft','list','table','inet','mp_xray',soft=True)
        if key==_xray_key and ready:return
        plan=SwitchPlan(history is not None)
        try:
            stable,allowed=xray_config(st,links,peers,panel,plan)
            compiled=plan.compile(stable)
            plan.signature=(plan.signature,owners,allowed)
            if ready and switch_live([],_xray_plan,plan):
                _xray_key=key
                return
            raw,bindings=compiled,allowed
        except DomainError:plan=None
        exe=domain_binary()
        domain_check(cmd(exe,'check','-c','stdin',data=raw,masked=True,timeout=12,soft=True) is not None,
                     'Не удалось проверить правила Xray.')
        stop_xray()
        check_xray_port()
        nft(xray_guard(bindings))
        raw=http_start([],raw,direct_unknown=domain_enabled(st) and
                       separate_routes(st['domainRouting'])['unknown']=='direct',bindings=bindings,
                       meter_keys=traffic_keys(st) if history is not None else None)
        try:
            meter=XrayMeter(owners,traffic_keys(st))
            tracked=meter.configure(raw)
        except OSError:meter=None
        # Monitoring is optional. If the private listener fails to start,
        # retry the exact same protected routes without the API service.
        if meter and _start_xray(exe,tracked,st):
            _xray_meter=meter
            if plan:
                plan.port,plan.secret=meter.port,meter.secret
                _xray_plan=plan
            try:threading.Thread(target=meter.follow,daemon=True,name='xray-statistics').start()
            except RuntimeError:_xray_meter=None
        elif not _start_xray(exe,raw,st):
            raise DomainError('Не удалось запустить приём Xray.')
        if _xray_plan is None or _xray_plan.limited:
            print('MyProxy: часть маршрутов Xray при переключении потребует перезапуска sing-box',flush=True)
        _xray_key=key
        _xray_owners=set(owners.values())
    except Exception:
        stop_xray()
        raise

def _start_xray(exe,raw,st):
    global _xray_proc
    import socket,tempfile
    with tempfile.TemporaryFile() as file:
        file.write(raw.encode());file.seek(0)
        _xray_proc=subprocess.Popen(['setpriv','--reuid=nobody','--regid=nogroup','--clear-groups',
                '--bounding-set=-all,+net_raw','--inh-caps=+net_raw','--ambient-caps=+net_raw',
                '--no-new-privs',str(exe),'run','-c','stdin'],cwd='/',stdin=file,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(80):
        time.sleep(.05)
        if not xray_ready(st):break
        try:
            with socket.create_connection(('127.0.0.1',XRAY_PORT),.2):pass
        except OSError:continue
        time.sleep(.05)
        if xray_ready(st):return True
    if _xray_proc.poll() is None:
        _xray_proc.kill()
        _xray_proc.wait(timeout=2)
    _xray_proc=None
    return False


# Imported exits run as children of the route service. They never get a route
# in the host's main default table. Only an authenticated local profile can
# start a tunnel. A subscription cannot supply a command, listener or rule.
_imports={}
_trials=set()
def imported_guard(n,address,mtu):
    dev=ifname(n);inlet=a(n)
    dest=str(ip.IPv4Address(address))
    size=min(1336,max(536,int(mtu)-40))
    forbidden=', '.join(map(str,NON_PUBLIC_V4))
    return f"""add table inet mp_tunnel_{n}
delete table inet mp_tunnel_{n}
table inet mp_tunnel_{n} {{
 chain input_guard {{
  type filter hook input priority -24; policy accept;
  iifname "{inlet}" drop
  iifname "{dev}" ct state != {{ established, related }} drop
 }}
 chain output_guard {{
  type filter hook output priority -24; policy accept;
  ip saddr {src(n)} oifname != "{dev}" drop
  oifname "{dev}" ip daddr {{ {forbidden} }} drop
 }}
 chain guard {{
  type filter hook forward priority -22; policy accept;
  iifname "{inlet}" oifname != "{dev}" counter drop
  iifname "{inlet}" meta nfproto != ipv4 drop
  iifname "{inlet}" ip saddr != {stub(n)} drop
  iifname "{inlet}" ip daddr {{ {forbidden} }} drop
  oifname "{inlet}" iifname != "{dev}" drop
  oifname "{inlet}" ct state != {{ established, related }} drop
  iifname "{dev}" oifname != "{inlet}" drop
  oifname "{dev}" iifname != "{inlet}" drop
  oifname "{dev}" tcp flags & (syn | rst) == syn tcp option maxseg size > {size} tcp option maxseg size set {size}
  iifname "{dev}" tcp flags & (syn | rst) == syn tcp option maxseg size > {size} tcp option maxseg size set {size}
 }}
 chain translate {{
  type nat hook postrouting priority 89; policy accept;
  oifname "{dev}" ip saddr {{ {src(n)}, {stub(n)} }} snat ip to {dest}
 }}
}}
"""
def imported_xray(n,record,remote,wan):
    profile=dict(record['config'],server=remote,tag='upstream',bind_interface=wan)
    tun=dict(type='tun',tag='clients',interface_name=ifname(n),address=[src(n)+'/30'],
             mtu=1376,stack='gvisor',auto_route=False)
    return json.dumps(dict(log=dict(disabled=True),inbounds=[tun],outbounds=[profile],
                      route=dict(final='upstream',rules=[dict(ip_version=6,action='reject',method='drop')])))
def imported_awg(record,remote):
    cfg=record['config']
    endpoint=('['+remote+']' if ':' in remote else remote)+':'+str(record['port'])
    def block(key,data):
        return '['+key+']\n'+''.join(k+' = '+str(v)+'\n' for k,v in data.items())
    return block('Interface',cfg['interface'])+'\n'+block('Peer',dict(cfg['peer'],Endpoint=endpoint))

def stop_import(n):
    item=_imports.pop(n,None)
    if not item:return
    proc=item[1]
    if proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=3)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)

def import_ready(n,node):
    item=_imports.get(n)
    return bool(item and item[0]==_identity(n,node) and item[1].poll() is None
                and (Path('/sys/class/net')/ifname(n)).exists())

def start_import(n,node):
    import transfer,exit_profile
    need(type(n) is int and 1<=n<=220 and not path(n).exists(),'Exit slot')
    if import_ready(n,node):return
    record,_=transfer.open_outbound(node)
    cfg=record['config']
    remote=exit_profile.resolve_outbound(str(ip.ip_address(node['ip'])))
    family='-6' if ':' in remote else '-4'
    wan,local=R.route(family,remote)
    need(wan!='lo' and remote!=local and wan==R.route(family,'2606:4700:4700::1111' if family=='-6' else '1.1.1.1')[0],
         'Unsafe upstream')
    dev=ifname(n)
    awg=record['kind']=='awg'
    if awg:
        args=[B/'amneziawg-go','-f',dev]
        raw=imported_awg(record,remote)
    else:
        exe=domain_binary()
        args=[exe,'run','-c','stdin']
        raw=imported_xray(n,record,remote,wan)
        cmd(exe,'check','-c','stdin',data=raw,masked=True,timeout=10)
    stop_import(n)
    need(not (Path('/sys/class/net')/dev).exists(),'Occupied tunnel')
    # Firewall and unreachable policy must exist before the device is up.
    nft(imported_guard(n,cfg['address'] if awg else src(n),cfg.get('mtu',1376)))
    host_policy(n)
    proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    _imports[n]=(_identity(n,node),proc)
    try:
        if not awg:proc.stdin.write(raw.encode())
        proc.stdin.close()
        for _ in range(60):
            need(proc.poll() is None,'Tunnel stopped')
            if (Path('/sys/class/net')/dev).exists() and (not awg or
                    cmd(B/'musl',B/'awg','show',dev,'public-key',soft=True) is not None):break
            time.sleep(.05)
        else:raise RuntimeError('Tunnel unavailable')
        if awg:
            cmd(B/'musl',B/'awg','setconf',dev,'/dev/stdin',data=raw,masked=True,timeout=6)
            cmd('ip','-4','addr','replace',src(n)+'/32','dev',dev)
            cmd('ip','link','set','dev',dev,'mtu',cfg['mtu'],'up')
        cmd('sysctl','-qw','net.ipv4.conf.'+dev+'.rp_filter=2')
        cmd('ip','-4','route','replace','default','dev',dev,'src',src(n),'table',49000+n)
        need(proc.poll() is None,'Tunnel stopped')
    except BaseException:
        stop_import(n)
        raise

_retry_import={}
def retire_imports(st):
    for n in list(_imports):
        if n not in _trials and (exit_off(st,n) or not st['nodes'].get(str(n),{}).get('imported')):stop_import(n)
    for n in list(_retry_import):
        if exit_off(st,n) or str(n) not in st['nodes']:_retry_import.pop(n,None)
def sync_imports(st,*,retire=True):
    if retire:retire_imports(st)
    for k,node in st['nodes'].items():
        if not node.get('imported') or exit_off(st,k):continue
        n=int(k)
        if import_ready(n,node):
            _retry_import.pop(n,None)
            continue
        key=_identity(n,node)
        prior,due=_retry_import.get(n,(None,0))
        if prior==key and time.monotonic()<due:continue
        try:
            start_import(n,node)
            _retry_import.pop(n,None)
            recheck.set()
        except Exception:
            stop_import(n)
            health.record(n,node,None)
            _retry_import[n]=(key,time.monotonic()+CHECK_SECONDS)


def apply(st,force=False):
    global _applied,_broken_bridges
    check_targets(st)
    sync_imports(st,retire=False)
    pid,ns,paths,port=namespace()
    if '0' not in st['nodes']: nft(host_block(paths,port))
    guard_legacy(st,paths,port)
    peers=read_peers()
    panel=panel_link(pid,ns,panel_address()) if peers else None
    unavailable=set()
    for n in checked_exits(st)-{0}:
        try:
            if force or n in _broken_bridges or cmd(*ns,'ip','link','show','dev',b(n),soft=True) is None:
                attach(n,pid,ns)
        except Exception:
            # Локальная ошибка моста не отменяет запреты и чужие назначения.
            # В этой транзакции этот путь недоступен даже в пределах таймера.
            unavailable.add(n)
            health.record(n,st['nodes'][str(n)],None)
    if unavailable or st.get('_healthy',{}).get('unusable') or _broken_bridges:
        st=snapshot(st,previous=st.get('_healthy',{}).get('previous'),unusable=unavailable)
    else:st=snapshot(st)
    choices=None
    if not domain_enabled(st):
        choices=assignments(st,peers)
        data=classifier(choices,panel)
        nft(data,ns,check=True)
    if domain_enabled(st):
        apply_domains(st,pid,ns,peers,panel)
    else:
        if _domain_proc is not None or domain_wan().exists():
            nft(classifier({}),ns)
            stop_domains()
            remove_direct(ns)
            domain_policy(ns,True)
        nft(data,ns)
    # К этому моменту Amnezia действительно применена. Ошибка второго
    # входа не должна забывать её выбор и преждевременно закрывать резерв.
    _applied=routing_health(st)
    _broken_bridges=unavailable
    observe_amnezia(st,peers,pid,choices)
    try:sync_xray(st,peers)
    except XrayUnavailable:raise
    except Exception as exc:
        raise XrayUnavailable(str(exc) if isinstance(exc,DomainError) else 'Не удалось применить правила Xray.') from None
    finally:retire_imports(st)
    return peers
def rollback(st,previous,force=False):
    apply(snapshot(st,previous=previous),force=force)

def status(n):
    raw=cmd(B/'musl',B/'awg','show',ifname(n),'latest-handshakes',soft=True,timeout=2)
    if not raw: return None
    last=int(raw.split()[1])
    return int(time.time())-last if last else None

# Одноразовая проверка. Рабочие процессы не получают новых слушателей.
def probe_socket(binding,addr,port,kind):
    import socket
    dev,source,flag=binding
    sock=socket.socket(socket.AF_INET,kind)
    try:
        sock.settimeout(3)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,dev.encode()+b'\0')
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,flag)
        sock.bind((source,0))
        sock.connect((addr,port))
        actual=sock.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,32).rstrip(b'\0').decode()
        domain_check(actual==dev and sock.getsockname()[0]==source and
                     sock.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)==flag)
        return sock
    except BaseException:
        sock.close()
        raise

def probe_dns(host,binding):
    # Тот же сервер DNS, что у Xray. Без системного резолвера и прямого резерва.
    import socket,struct
    token=os.urandom(2)
    name=b''.join(bytes([len(v)])+v.encode('ascii') for v in host.split('.'))+b'\0'
    question=name+b'\0\1\0\1'
    packet=token+struct.pack('!5H',0x0100,1,0,0,0)+question
    with probe_socket(binding,'1.1.1.1',53,socket.SOCK_DGRAM) as sock:
        sock.send(packet)
        data=sock.recv(4096)
    flags,qd,count=struct.unpack_from('!3H',data,2)
    domain_check(data[:2]==token and (flags&0xfa0f)==0x8000 and qd==1 and
                 data[12:len(packet)].lower()==question and 0<count<=128)
    offset=len(packet)
    addresses=[]
    for i in range(count):
        # Пропускаем имя записи, не разыменовывая указатели DNS.
        while True:
            n=data[offset]
            offset+=1
            if n>=192:
                offset+=1
                break
            if not n:break
            domain_check(n<=63)
            offset+=n
        kind,cls,ttl,size=struct.unpack_from('!HHIH',data,offset)
        offset+=10
        domain_check(offset+size<=len(data))
        if kind==1 and cls==1:
            domain_check(size==4)
            addresses.append(public_v4(str(ip.IPv4Address(data[offset:offset+size]))))
        offset+=size
    domain_check(bool(addresses))
    return addresses

def probe_selection(exe,rules,identity,address,port,first,rule_sets=None):
    """Один запрос к копии загруженных правил. Все выходы ведут на локальные приёмники."""
    import contextlib,select,socket,tempfile
    def scope(rule):
        new=dict(rule)
        if 'rules' in rule:new['rules']=[scope(v) for v in rule['rules']]
        for field in ('source_ip_cidr','auth_user'):
            if field not in rule:continue
            allowed=identity in new.pop(field)
            new['source_ip_cidr']=['127.0.0.1/32' if allowed else '127.0.0.2/32']
        return new
    loop='127.0.0.1'
    with contextlib.ExitStack() as stack:
        def listener():
            s=stack.enter_context(socket.socket())
            s.bind((loop,0))
            s.listen(1)
            return s
        outputs={}
        def mark(rule,tag):
            if tag not in outputs:outputs[tag]=listener()
            rule.update(action='route',outbound='local',override_address=loop,override_port=outputs[tag].getsockname()[1])
        rewritten=[]
        for item in rules:
            rule=scope(item)
            action=rule.get('action')
            if action=='resolve':continue  # IPv4 уже получен через DNS клиента.
            if action=='reject':
                rule.pop('method',None)
                mark(rule,'block')
            elif action=='route':mark(rule,rule['outbound'])
            else:domain_check(action=='sniff')
            rewritten.append(rule)
        domain_check(rules[-1].get('action')=='reject')
        with listener() as tmp:entry=tmp.getsockname()
        model=dict(log=dict(disabled=True),inbounds=[dict(type='direct',tag='probe',listen=loop,
                   listen_port=entry[1],network='tcp',override_address=address,override_port=port)],
                   outbounds=[dict(type='direct',tag='local',bind_interface='lo' if sys.platform=='linux' else 'lo0')],
                   route=dict(rules=rewritten))
        if rule_sets:model['route']['rule_set']=rule_sets
        with tempfile.TemporaryFile() as fp:
            fp.write(json.dumps(model,separators=(',',':')).encode());fp.seek(0)
            argv=[str(exe),'run','-c','stdin']
            if sys.platform=='linux':argv=['setpriv','--pdeathsig=KILL',*argv]
            p=subprocess.Popen(argv,stdin=fp,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd='/')
        try:
            deadline=time.monotonic()+4
            while p.poll() is None and time.monotonic()<deadline:
                try:client=socket.create_connection(entry,.25)
                except OSError:time.sleep(.04);continue
                with client:
                    client.sendall(first)
                    ready=select.select(list(outputs.values()),[],[],max(0,deadline-time.monotonic()))[0]
                    if len(ready)!=1:break
                    with ready[0].accept()[0] as result:
                        result.settimeout(.8)
                        if result.recv(len(first),socket.MSG_WAITALL)!=first or p.poll() is not None:break
                    return next(tag for tag,sock in outputs.items() if sock is ready[0])
        finally:
            if p.poll() is None:p.kill()
            p.wait(timeout=2)
    raise DomainError('Не удалось подтвердить выбор выхода.')

def probe_target(tag,address,port,first):
    # Те же проверки необозначенного IP и ECH, что в обработчике соединений.
    import asyncio
    if tag=='block':return None
    if re.fullmatch('exit[0-9]+',tag):return int(tag[4:])
    domain_check(re.fullmatch(r'(http-ip|ech|ech-unknown)-(None|[0-9]+)-(None|[0-9]+)',tag))
    mode,yes,no=tag.rsplit('-',2)
    if mode=='http-ip':
        allowed=verified_http(first,address,port) is not None
    else:
        async def inspect():
            reader=asyncio.StreamReader()
            reader.feed_data(first)
            reader.feed_eof()
            clear,head=await inspect_stream(reader)
            return clear and not (mode=='ech-unknown' and head[:1]==b'\x16')
        allowed=asyncio.run(inspect())
    choice=yes if allowed else no
    return None if choice=='None' else int(choice)

def probe_self_redirect(host,port,head):
    """Compare Location with the exact probe URL. Never follow or return the URL."""
    headers=head.replace(b'\r\n',b'\n').partition(b'\n\n')
    if not headers[1]:return False
    locations=[v.partition(b':')[2].strip() for v in headers[0].split(b'\n')[1:]
               if v.lower().startswith(b'location:')]
    if len(locations)!=1 or not locations[0]:return False
    value=locations[0].partition(b'#')[0].lower()
    if value in (b'',b'/'):return True
    scheme=b'https:' if port==443 else b'http:'
    origin=b'//'+host.lower().encode('ascii')
    return any(value==proto+origin+suffix+path for proto in (b'',scheme)
               for suffix in (b'',b':'+str(port).encode()) for path in (b'',b'/'))

def probe_exchange(q):
    """Проверяем тот же ClientHello, который затем передадим сайту."""
    import socket,ssl
    host=q['host']
    address=public_v4(q['address'])
    port=q['port']
    request=('HEAD / HTTP/1.1\r\nHost: '+host+'\r\nUser-Agent: MyProxy-Route/1\r\nConnection: close\r\n\r\n').encode('ascii')
    first=request
    if port==443:
        incoming,outgoing=ssl.MemoryBIO(),ssl.MemoryBIO()
        tls=ssl.create_default_context().wrap_bio(incoming,outgoing,server_hostname=host)
        try:tls.do_handshake()
        except ssl.SSLWantReadError:pass
        first=outgoing.read()
    tag=probe_selection(q['exe'],q['rules'],q['identity'],address,port,first,q.get('rule_sets'))
    selected=probe_target(tag,address,port,first)
    if selected is None:return dict(outcome='blocked',actual='block')
    domain_check(0<=selected<=DIRECT)
    actual='direct' if selected==DIRECT else 'node:'+str(selected)
    # При расхождении не отправляем даже заголовки через неразрешённый выход.
    if actual!=q['expected']:return dict(outcome='different',actual=actual)
    binding=q['bindings'].get(str(selected))
    if not binding:return dict(outcome='unconfirmed',selected=actual,issue='binding')
    try:
        with probe_socket(binding,address,port,socket.SOCK_STREAM) as sock:
            sock.sendall(first)
            if port==443:
                def transfer(operation):
                    while True:
                        try:
                            result=operation()
                            if outgoing.pending:sock.sendall(outgoing.read())
                            return result
                        except ssl.SSLWantReadError:
                            if outgoing.pending:sock.sendall(outgoing.read())
                            chunk=sock.recv(16384)
                            if not chunk:raise EOFError()
                            incoming.write(chunk)
                transfer(tls.do_handshake)
                transfer(lambda:tls.write(request))
            line=b''
            while b'\n' not in line and len(line)<1024:
                chunk=transfer(lambda:tls.read(1024)) if port==443 else sock.recv(1024)
                if not chunk:break
                line+=chunk
            response=re.match(rb'HTTP/1\.[01] ([2-5][0-9]{2})(?: [^\r\n]*)?\r?\n',line)
            if response:
                status=int(response[1])
                result=dict(outcome='response',actual=actual,status=status)
                if status in (301,302,303,307,308):
                    # A partial header or a slow peer should not hide a valid status.
                    try:
                        while len(line)<8192 and b'\r\n\r\n' not in line and b'\n\n' not in line:
                            size=min(1024,8192-len(line))
                            chunk=transfer(lambda:tls.read(size)) if port==443 else sock.recv(size)
                            if not chunk:break
                            line+=chunk
                    except (OSError,EOFError):pass
                    if probe_self_redirect(host,port,line):result['selfRedirect']=True
                return result
            issue='http'
    except ssl.SSLError:issue='tls'
    except TimeoutError:issue='timeout'
    except (OSError,EOFError):issue='connection'
    return dict(outcome='unconfirmed',selected=actual,issue=issue)

def probe_worker():
    if os.getuid()==0:raise RuntimeError('Unexpected user')
    q=json.load(sys.stdin)
    try:
        if q['stage']=='dns':return dict(addresses=probe_dns(q['host'],q['binding']))
        return probe_exchange(q)
    except Exception:
        return dict(outcome='unconfirmed',issue='dns' if q['stage']=='dns' else 'engine')

def probe_run(ns,stage,**request):
    # Отдельный непривилегированный процесс с жёстким пределом времени.
    try:
        payload=json.dumps(dict(stage=stage,**request),separators=(',',':'))
        raw=cmd(*ns,'setpriv','--reuid=nobody','--regid=nogroup','--clear-groups',
            '--bounding-set=-all,+net_raw','--inh-caps=+net_raw','--ambient-caps=+net_raw',
            '--no-new-privs',sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'route-probe',
            data=payload,masked=True,timeout=5 if stage=='dns' else 13)
        return json.loads(raw)
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired):
        return dict(outcome='unconfirmed',issue='dns' if stage=='dns' else 'engine')

if __name__=='__main__':
    if _probe_worker:print(json.dumps(probe_worker()))
    elif _http_worker:http_worker()
    elif sys.argv[1]=='fresh':
        p=ROOT/'fresh.nft'
        if p.exists(): nft(p.read_text())
    else: startup(int(sys.argv[2]),sys.argv[1])
