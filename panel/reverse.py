"""One short-lived, IP-bound invitation. Only public metadata is visible via state()."""
import base64,hashlib,hmac,ipaddress as ip,json,re,secrets,socket,time,shlex
from pathlib import Path
import network as N
import exit_profile as E
from network import R,cmd,put

class PairError(Exception):pass
def check(v,msg):
    if not v:raise PairError(msg)
def fingerprint(pub):
    return 'SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(R.key(pub))).digest()).decode().rstrip('=')
def shared():
    return ''.join(base64.b64encode(secrets.token_bytes(32)).decode()+'\n' for _ in range(2))
def keypair():
    sk=cmd(N.B/'musl',N.B/'awg','genkey')+'\n'
    pk=cmd(N.B/'musl',N.B/'awg','pubkey',data=sk,masked=True)
    return sk,pk
def route4(addr):
    wan,src=R.route('-4',addr)
    check(src==gateway(),'Для выхода к этому VPS используется другой IP входа.')
    return wan,src
def valid_server_name(value):
    return isinstance(value,str) and bool(re.fullmatch(r'[A-Za-zА-Яа-яЁё0-9 _.()-]{1,32}',value))
def parallel(node,mode):
    # The SSH address is not the identity of a managed tunnel. Imports
    # and unknown transports keep their previous address restrictions.
    return not node.get('imported') and (node.get('transport','ssh6'),mode) in (
        ('ssh6','reverse4'),('reverse4','ssh6'))
def address_scope(st,mode):
    return {'nodes':{k:v for k,v in st['nodes'].items() if not parallel(v,mode)}}
def gateway():return str(ip.IPv4Address((N.ROOT/'gateway').read_text().strip()))
def release():
    meta=json.loads((N.BASE/'repository.json').read_text())
    check(re.fullmatch('[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',meta['repo']) and
          re.fullmatch(r'v\d+\.\d+\.\d+',meta['ref']) and re.fullmatch('[0-9a-f]{64}',meta['sha256']),'Проверьте настройки релиза.')
    return 'https://raw.githubusercontent.com/'+meta['repo']+'/'+meta['ref']+'/setup.sh'
def command(*args):
    return 'bash <(wget -nv -O- '+release()+') --exit '+shlex.join([gateway(),*map(str,args)])
def ipv6_command(peer):
    # Manual console only. Pin both the release tag and the script hash from this panel build.
    meta=json.loads((N.BASE/'repository.json').read_text())
    digest=meta.get('ipv6Sha256')
    if not digest:return None
    addr=ip.IPv6Address(peer)
    check(meta['repo']=='itnos/myproxy' and re.fullmatch('[0-9a-f]{64}',digest)
          and not addr.scope_id and addr.is_global and addr in ip.ip_network('2000::/3'),'Проверьте версию утилиты IPv6.')
    url=release().removesuffix('setup.sh')+'tools/check_ipv6.py'
    return ('(set -eu; umask 077; dir=$(mktemp -d); trap \'rm -f -- "$dir/ipv6.py"; rmdir -- "$dir"\' EXIT; '
            'cd "$dir"; wget -4 --https-only -T 15 -t 2 -nv -O ipv6.py '+shlex.quote(url)+'; '
            'echo "'+digest+'  ipv6.py" | sha256sum -c -; python3 -IB ipv6.py '+str(addr)+' --interactive)')
# Access is serialized by the controller. The responder runs independently
# and holds no panel lock while the exit waits for UDP replies.
_trial=None
def log_ports(message):
    print('Обратный IPv4 · '+message,flush=True)

def stop_trial():
    global _trial
    if _trial is not None:
        _trial[1].close()
        _trial=None
def store(q):
    stop_trial()
    f=N.ROOT/'pending.json'
    if q is None:f.unlink(missing_ok=True)
    else:put(f,json.dumps(q))
def pending():
    f=N.ROOT/'pending.json'
    if not f.exists():return None
    data=json.loads(f.read_text())
    if data['until']<=time.time():store(None);return None
    return data
def view():
    d=pending()
    return {k:d[k] for k in ('name','code','ip','until','id','change','node','owner','repair','previous') if k in d} if d else None
def revoke(q):
    d=pending()
    if d:
        check(q.get('id')==d['id'],'Приглашение изменилось. Обновите список.')
        store(None)
    return {'ok':True}
def paired(n,row):
    i=row.get('portPair',n)
    return E.pair_ok(i) and row.get('externalPort')==E.port(i)
def occupied_pairs(st):
    return {row.get('portPair',int(k)) for k,row in st['nodes'].items() if not row.get('imported')}
def check_slot(st,n,*,pair=None):
    index=n if pair is None else pair
    check(E.pair_ok(index) and index not in occupied_pairs(st),'Пара портов уже используется.')
    check(1<=n<=220 and len(st['nodes'])<32,'Достигнут лимит выходов.')
    check(not N.path(n).exists() and not (Path('/sys/class/net')/N.ifname(n)).exists(),'Номер интерфейса занят.')
    for d in json.loads(cmd('ip','-j','-4','route')):
        if d.get('dst','default')!='default':
            net=ip.ip_network(d['dst'],strict=False)
            check(not any(net.overlaps(ip.ip_network(a+'/30',strict=False)) for a in (N.src(n),N.gate(n))),'Внутренняя сеть занята.')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        try:sock.bind(('0.0.0.0',53200+index))
        except OSError:raise PairError('Входной порт занят.')
def candidates(st,*,trial=False):
    routes=[ip.ip_network(d['dst'],strict=False) for d in json.loads(cmd('ip','-j','-4','route')) if d.get('dst','default')!='default']
    result=[]
    reserved=occupied_pairs(st)
    for n in range(1,221):
        if n in reserved or str(n) in st['nodes'] or N.path(n).exists() or any((Path('/sys/class/net')/iface).exists() for iface in (N.ifname(n),N.a(n))):continue
        if any(ip.ip_network(src+'/30',strict=False).overlaps(d) for src in (N.src(n),N.gate(n)) for d in routes):continue
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            try:s.bind(('0.0.0.0',53200+n))
            except OSError:continue
        result.append(n)
    check(result and (trial or len(st['nodes'])<32),'Нет свободного порта или подсети.')
    return result
def invite(q,st,c):
    check(not pending(),'Есть открытое приглашение. Завершите подключение или отмените его.')
    target=c.code(q.get('code'))
    name=q.get('name','').strip()
    check(valid_server_name(name) and not any(v['name'].lower()==name.lower() for v in st['nodes'].values()),'Введите уникальное имя.')
    addr=c.netparse(q.get('host'),address_scope(st,'reverse4'))
    check(ip.ip_address(addr).version==4,'Введите публичный IPv4 выходного VPS.')
    route4(addr)
    p=c.prefix(q.get('prefix')) if q.get('prefix') else None
    check(not p or p not in N.prefix_index(st),'Префикс уже используется.')
    candidates(st)
    secret=secrets.token_urlsafe(24)
    d=dict(name=name,ip=addr,code=target,prefix=p,until=int(time.time())+600,id=secrets.token_hex(10),ports=True,
           digest=hashlib.sha256(secret.encode()).hexdigest())
    line=command('join',addr,d['id'])
    store(d)
    return dict(command=line,token=secret,pending=view())

def change_ticket(q,st,c):
    """Only an authenticated administrator can choose the slot and transport."""
    check(not pending(),'Сначала завершите подключение по коду или отзовите код.')
    n=q.get('id')
    check(type(n) is int and 1<=n<=220 and str(n) in st['nodes'],'Выберите выходной сервер.')
    row=st['nodes'][str(n)]
    mode=q.get('mode')
    if mode=='repair4':
        check(set(q)=={'op','rev','id','mode','owner'},'Проверьте запрос восстановления.')
        if c.repair_check(st,n,q['owner']):return dict(working=True)
        secret=secrets.token_urlsafe(24)
        peer=route4(row['ip'])[1]
        d=dict(name=row['name'],code=row['code'],ip=row['ip'],until=int(time.time())+600,id=secrets.token_hex(10),
               digest=hashlib.sha256(secret.encode()).hexdigest(),node=n,change='reverse4',owner=row['ownerKey'],
               peer=peer,rev=st['rev'],repair=True,previous=row['externalPort'])
        line=command('repair',row['ip'],n,d['owner'],d['id'])
        store(d)
        return dict(command=line,token=secret,pending=view())
    check(set(q)=={'op','rev','id','mode'} and parallel(row,mode) and row.get('ownerKey') and
          paired(n,row) and not N.exit_off(st,n),'Выберите включённый туннель MyProxy и другой способ подключения.')
    addr=c.netparse(row['ip'],address_scope(st,mode))
    peer=route4(addr)[1] if mode=='reverse4' else c.ingress6()
    check(peer,'На входном сервере недоступен IPv6.')
    secret=secrets.token_urlsafe(24)
    d=dict(name=row['name'],code=row['code'],ip=addr,until=int(time.time())+600,id=secrets.token_hex(10),
           digest=hashlib.sha256(secret.encode()).hexdigest(),node=n,change=mode,owner=row['ownerKey'],
           peer=peer,rev=st['rev'])
    line=command('switch',addr,n,mode,peer,d['owner'],d['id'])
    store(d)
    return dict(command=line,token=secret,pending=view())
def verify(q,d):
    why='Приглашение недействительно, использовано или не подходит этому IP.'
    key=q.get('token')
    check(set(q)=={'op','id','pub','token','used','from'} and q['op']=='enroll' and
          d and d['until']>time.time() and q['id']==d['id'] and q['from']==d['ip'] and
          isinstance(key,str) and re.fullmatch('[a-zA-Z0-9_-]{32}',key) and
          hmac.compare_digest(hashlib.sha256(key.encode()).hexdigest(),d['digest']),why)
    pk=q['pub']
    check(isinstance(pk,str) and re.fullmatch('[A-Za-z0-9+/]{43}=',pk),why)
    decoded=base64.b64decode(pk,validate=True)
    check(len(decoded)==32 and any(decoded) and base64.b64encode(decoded).decode()==pk,why)
    return pk
def configure(n,cfg,sk,pub,keys):
    N.configure(n)
    folder=N.path(n)
    folder.mkdir(mode=0o700)
    put(folder/'private',sk)
    put(folder/'link.conf',R.render(cfg,pub,keys))
    put(folder/'settings.json',json.dumps(cfg))
def start(n):
    cmd('systemctl','enable','--now',f'mp-tunnel@{n}.service',timeout=55)
def clear(n):
    folder=N.path(n)
    for name in ('private','link.conf','settings.json'):(folder/name).unlink(missing_ok=True)
    if folder.exists():folder.rmdir()
def ingress(n,addr,transport,peer6=None):
    wan,src=route4(addr) if transport=='reverse4' else R.route('-4','1.1.1.1')
    c=dict(wan=wan,role='ru',armed=False,v4=src,peer4=addr,port=53200+n,peerport=54000+n,
           exit4=addr,local=N.src(n),other=N.other(n),transport=transport)
    if transport=='ssh6':
        dev,v6=R.route('-6',peer6)
        c.update(wan6=dev,v6=v6,peer6=peer6)
    return c
def claim(q,st,c):
    global _trial
    stage=q.get('stage')
    if stage in ('check','apply','status'):return c.change_transport(q,st)
    req=q.copy()
    if stage in ('ports','join','repair','cancel_ports'):req.pop('stage')
    if stage=='cancel_ports':
        message={'no_reply':E.NO_PAIR,'occupied':E.NO_SLOT,'timeout':E.PORT_TIMEOUT,
                 'cancel':'Проверка UDP остановлена до регистрации.'}
        reason=req.pop('reason',None)
        check(isinstance(reason,str) and reason in message,'Проверьте код завершения проверки.')
    if stage in ('join','repair'):
        n=req.pop('slot',None)
        proof=req.pop('proof',None)
    d=pending()
    their_key=verify(req,d)
    repair=d.get('repair') is True
    if repair:
        check(stage in ('ports','repair','cancel_ports') and st['rev']==d['rev'] and
              d['peer']==gateway(),'Создайте новый код восстановления.')
    else:check(not d.get('change') and stage!='repair','Этот код предназначен для другого действия.')
    used=q.get('used')
    check(type(used) is list and len(used)<=220 and all(type(i) is int and 1<=i<=220 for i in used) and len(set(used))==len(used),'Неверный список сетей.')
    identity=(d['id'],their_key,d['ip'],tuple(used))
    if stage=='cancel_ports':
        if _trial is not None and _trial[0]==identity:
            log_ports(message[reason])
            stop_trial()
        return dict(ok=True)
    if repair:
        row=st['nodes'].get(str(d['node']))
        check(row and row['ip']==d['ip'] and row['ownerKey']==d['owner'] and row['externalPort']==d['previous']
              and fingerprint(their_key)==row.get('fingerprint'),'Проверьте принадлежность канала.')
        addr=d['ip']
        if stage=='ports' and c.repair_check(st,d['node'],d['owner']):
            store(None)
            return dict(working=True)
    else:
        addr=c.netparse(d['ip'],address_scope(st,'reverse4'))
        check(not any(v['name'].lower()==d['name'].lower() for v in st['nodes'].values()),'Имя уже занято.')
    if stage=='ports':
        stop_trial()
        slots=[i for i in (c.repair_slots(st) if repair else candidates(st)) if i not in used]
        if not slots:return dict(slots=[])
        local=route4(addr)[1]
        try:offer=E.PortOffer(local,addr,slots,min(310,d['until']-time.time()),log_ports)
        except RuntimeError:return dict(slots=[])
        _trial=(identity,offer)
        return dict(offer.params(),previous=d['previous']) if repair else offer.params()
    if stage=='repair':
        check(_trial is not None and _trial[0]==identity and _trial[1].confirmed(n,proof) and n not in used,
              'Проверка UDP не подтверждена.')
        store(None)
        return c.apply_pair(st,d['node'],d['owner'],n,their_key)
    if stage=='join':
        check(_trial is not None and _trial[0]==identity and _trial[1].confirmed(n,proof),
              'Проверка UDP не подтверждена. Повторите команду.')
        stop_trial()
        check(n not in used and n in candidates(st),'Проверенная пара уже занята. Повторите команду.')
        log_ports(E.pair_message(n))
    else:
        # Only an outstanding invitation issued before the upgrade can use
        # the old installer, and only until its original ten-minute expiry.
        check(not d.get('ports') and _trial is None,'Обновите команду установки.')
        n=next((i for i in candidates(st) if i not in used),None)
        check(n is not None,E.NO_SLOT)
    check_slot(st,n)
    cfg=ingress(n,addr,'reverse4')
    private,pub=keypair()
    keys=shared()
    store(None) # serialized under the control lock, no replay on a failing install
    try:
        configure(n,cfg,private,their_key,keys)
        start(n)
        N.register_exit(st,n,dict(name=d['name'],code=d['code'],ip=addr,v6=None,builtIn=False,
            transport='reverse4',suggest=d['prefix'],fingerprint=fingerprint(their_key),ownerKey=fingerprint(pub),externalPort=cfg['peerport']))
        st['rev']+=1
        N.save(st)
    except Exception:
        N.detach(n,None)
        clear(n)
        raise
    return dict(node=n,pub=pub,shared=keys,ip=addr,gateway=cfg['v4'],fingerprint=fingerprint(their_key))
