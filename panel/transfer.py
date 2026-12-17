"""Versioned, authenticated snapshots. No tar extraction or configuration from the old OS."""
import base64,copy,hashlib,ipaddress as ip,json,os,re,secrets,time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import network as N
from network import cmd,R
import reverse as P
from reverse import check

MAGIC=b'MyProxy-transfer-1\n'
FILES=('awg0.conf','clientsTable','wireguard_server_private_key.key','wireguard_server_public_key.key','wireguard_psk.key')
def destination(name):
    # The archive uses stable names, even when the new installation chose different names.
    return N.FOLDER+'/'+(N.CONFNAME if name==FILES[0] else name)
def derive(p,s):
    check(isinstance(p,str) and 15<=len(p)<=256 and p.strip(),'Для архива нужен отдельный пароль от 15 до 256 символов.')
    return hashlib.scrypt(p.encode(),salt=s,n=65536,r=8,p=1,maxmem=128*1024*1024,dklen=32)
def seal(data,password):
    salt=os.urandom(16);nonce=os.urandom(12)
    body=json.dumps(data,ensure_ascii=False,separators=(',',':')).encode()
    check(len(body)<8*1024*1024,'Архив слишком велик для панели.')
    return base64.b64encode(MAGIC+salt+nonce+AESGCM(derive(password,salt)).encrypt(nonce,body,MAGIC)).decode()
def unseal(blob,password):
    try:
        data=base64.b64decode(blob,validate=True)
        if not data.startswith(MAGIC):raise ValueError()
        data=data[len(MAGIC):]
        return json.loads(AESGCM(derive(password,data[:16])).decrypt(data[16:28],data[28:],MAGIC))
    except Exception:raise P.PairError('Пароль архива неверный или файл повреждён.')
def live_files():
    result={}
    for name in FILES:
        raw=cmd('docker','exec',N.CT,'cat',destination(name),binary=True,masked=True,soft=True)
        if name=='clientsTable' and not raw:raw=b'[]'
        check(raw is not None,'Не найден файл Amnezia '+name)
        result[name]=raw.decode()
    return result
def fields(conf):
    return dict(re.findall(r'(?m)^([A-Za-z0-9]+)\s*=\s*([^\n\r]+?)\s*$',conf))
def serial(st):
    peers={}
    for key,node in st['nodes'].items():
        folder=N.path(int(key)) if int(key) else N.LEG.parent
        cfg=json.loads((folder/'settings.json').read_text())
        v=fields((folder/'link.conf').read_text())
        peers[key]=dict(sk=v['PrivateKey'],pub=v['PublicKey'],keys=[v['PresharedKey'],v['HeaderProtectionKey']],
                       oldport=cfg['peerport'],local=cfg['local'])
    return {'version':1,'time':int(time.time()),'gateway':P.gateway(),'published':N.OUTSIDE,'routes':st,'peers':peers,'amnezia':live_files()}
def conf_info(files):
    check(isinstance(files,dict) and set(files)==set(FILES),'Неполные файлы Amnezia.')
    for f in FILES:check(isinstance(files[f],str) and '\x00' not in files[f],'Неверный формат.')
    entries=json.loads(files['clientsTable'])
    check(isinstance(entries,list) and all(isinstance(x,dict) and 'clientId' in x and isinstance(x.get('userData'),dict) for x in entries),'Проверьте таблицу клиентов.')
    for f in FILES[2:]:R.key(files[f].strip())
    conf=files['awg0.conf']
    general={'Address','ListenPort','PrivateKey','Jc','Jmin','Jmax','S1','S2','S3','S4','H1','H2','H3','H4','I1','I2','I3','I4','I5','HeaderProtectionKey','RekeyAfterTime','RekeyTimeout','RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts','RandomTrailers','DisableCookies','ContentPaddingAddition'}
    mode='';seen=set();addresses=set();clients=set()
    for raw in conf.splitlines():
        s=raw.strip()
        if not s or s.startswith('#'):continue
        if s=='[Interface]' and not mode:mode='main';continue
        if s=='[Peer]' and mode:mode='peer';seen=set();continue
        k,sep,value=s.partition('=');k=k.strip();value=value.strip()
        allowed=general if mode=='main' else {'PublicKey','PresharedKey','AllowedIPs','PersistentKeepalive'}
        check(mode and sep and k in allowed and k not in seen and re.fullmatch('[A-Za-z0-9.:/+=,_ -]{1,256}',value),'Профиль Amnezia не поддерживается. Проверьте параметры.')
        seen.add(k)
        if k.endswith('Key'):R.key(value)
        if k=='PublicKey':clients.add(value)
        if k=='AllowedIPs':
            a=ip.IPv4Interface(value)
            check(a.network.prefixlen==32 and a.ip not in addresses,'Ожидается один уникальный /32 на клиента.')
            addresses.add(a.ip)
    f=fields(conf)
    check(f.get('PrivateKey')==files['wireguard_server_private_key.key'].strip(),'Не совпадает ключ Amnezia.')
    subnet=ip.IPv4Interface(f['Address'])
    check(all(a in subnet.network for a in addresses) and len(addresses)==len(clients),'Проверьте адреса клиентов.')
    check(1<=int(f['ListenPort'])<=65535,'Неверный UDP-порт.')
    return str(subnet),int(f['ListenPort']),len(clients)
def write_files(files):
    conf_info(files)
    # Load only the fixed, validated AWG settings. Never execute an uploaded script.
    config='\n'.join(line for line in files['awg0.conf'].splitlines() if not re.match(r'^\s*Address\s*=',line))+'\n'
    cmd('docker','exec','-i',N.CT,'sh','-ec','umask 077; f=$(mktemp); trap \'rm -f "$f"\' EXIT; cat >"$f"; awg syncconf "$1" "$f"','restore',N.AWGIF,data=config,masked=True)
    for name in FILES:
        cmd('docker','exec','-i',N.CT,'sh','-ec','umask 077; f=$(mktemp "$2/.new.XXXXXXXX"); trap \'rm -f "$f"\' EXIT; cat >"$f"; mv -f "$f" "$1"','restore',destination(name),N.FOLDER,data=files[name],masked=True)
def public_key(sk):
    return cmd(N.B/'musl',N.B/'awg','pubkey',data=R.key(sk)+'\n',masked=True)
def global_ip(value,v):
    a=ip.ip_address(value)
    check(a.version==v and a.is_global and not a.is_multicast and '%' not in str(a),'Некорректный IP в архиве.')
    return str(a)
def plan(data,st,c):
    check(not st['nodes'] and not st['active'] and not st['rules'] and not st['default'] and not P.pending() and not N.LEG.exists(),'Перенос доступен на новом входе без подключённых выходов и приглашений.')
    check(data['version']==1,'Неизвестная версия архива.')
    current=live_files()
    subnet,port,count=conf_info(current)
    previous,oldport,oldcount=conf_info(data['amnezia'])
    check(count<=1,'На новом входе уже есть клиенты. Перенос остановлен.')
    check(subnet==previous,'Подсеть Amnezia отличается. Настройте на новом входе '+previous+'.')
    check(public_key(data['amnezia'][FILES[2]].strip())==data['amnezia'][FILES[3]].strip(),'Ключи Amnezia не совпадают.')
    old=data['routes']
    check(len(old['nodes'])<=32 and len(old['rules'])<=128,'Превышен лимит панели.')
    fresh=dict(rev=st['rev'],nodes={},active={},default=old['default'],rules={},next=1)
    ids={};links=[];used=set();places=P.candidates(st)
    for key,row in sorted(old['nodes'].items(),key=lambda item:item[0]=='0'):
        oldn=int(key)
        check(str(oldn)==key and 0<=oldn<=220,'Неверный номер выхода.')
        n=oldn if oldn else next((v for v in places if str(v) not in old['nodes']),None)
        check(n in places and n not in ids.values(),'Нет свободного места для исходной подсети.')
        ids[oldn]=n
        peer=data['peers'][key]
        addr=global_ip(row['ip'],4)
        check(c.netparse(addr,st)==addr and addr not in used,'Адрес уже используется.')
        used.add(addr)
        name=row['name']
        check(re.fullmatch(r'[A-Za-zА-Яа-яЁё0-9 _.-]{1,32}',name),'Недопустимое имя сервера.')
        mode=row.get('transport','ssh6')
        check(mode in ('reverse4','ssh6'),'Неизвестный транспорт.')
        v6=global_ip(row['v6'],6) if mode=='ssh6' else None
        if v6:
            try:R.route('-6',v6)
            except Exception:mode='reverse4';v6=None
        cfg=P.ingress(n,addr,mode,v6)
        check(peer['oldport'] in (51822,54000+n),'Проверьте порт выхода.')
        cfg['peerport']=peer['oldport']
        sk=R.key(peer['sk']);pk=R.key(peer['pub'])
        check(len(peer['keys'])==2,'Не хватает парных ключей.')
        shared=''.join(R.key(k)+'\n' for k in peer['keys'])
        owner=P.fingerprint(public_key(sk))
        node=dict(code=c.code(row['code']),name=name,ip=addr,v6=v6,transport=mode,builtIn=False,
                  ownerKey=owner,externalPort=cfg['peerport'],relocated=True)
        if row.get('suggest'):node['suggest']=c.prefix(row['suggest'])
        if row.get('fingerprint'):node['fingerprint']=P.fingerprint(pk)
        fresh['nodes'][str(n)]=node
        fresh['next']=max(fresh['next'],n+1)
        links.append((n,cfg,sk,pk,shared))
    for key,val in old['active'].items():
        check(type(val) is int and val in ids and fresh['nodes'][str(ids[val])]['code']==key,'Не найден активный узел.')
        fresh['active'][c.code(key)]=ids[val]
    check(fresh['default'] is None or fresh['default'] in fresh['active'],'Не найден основной выход.')
    for key,val in old['rules'].items():
        check(val in fresh['active'],'Не найдено направление префикса.')
        fresh['rules'][c.prefix(key)]=val
    files=copy.deepcopy(data['amnezia'])
    files['awg0.conf']=re.sub(r'(?m)^\s*ListenPort\s*=\s*[0-9]+',f'ListenPort = {port}',files['awg0.conf'])
    summary=dict(origin=global_ip(data['gateway'],4),target=P.gateway(),port=N.OUTSIDE or port,oldport=data.get('published') or oldport,
                 clients=oldcount,replace=count,servers=[v['name'] for v in fresh['nodes'].values()],default=fresh['default'])
    return summary,links,current,files,fresh
def transfer(q,st,c):
    pwd=q['phrase']
    if q['op']=='export':
        x=serial(st)
        address,port,count=conf_info(x['amnezia'])
        return dict(archive=seal(x,pwd),clients=count,port=N.OUTSIDE or port)
    data=unseal(q['archive'],pwd)
    summary,links,previous,files,fresh=plan(data,st,c)
    if q['op']=='preview':return summary
    check(q['op']=='restore' and q.get('confirm')==P.gateway(),'Введите IPv4 нового входа.')
    pid,ns,paths,inside=N.namespace()
    check(inside==conf_info(files)[1],'Проверьте порт в Amnezia.')
    N.nft(N.host_block(paths,inside))
    N.nft(N.classifier({}),ns)
    made=[];changed=False
    try:
        for pair in links:
            made.append(pair[0])
            P.configure(*pair)
            P.start(pair[0])
        changed=True
        write_files(files)
        check(live_files()==files,'Не все файлы восстановились.')
        c.update(fresh)
    except Exception:
        if changed:write_files(previous)
        for n in reversed(made):
            try:N.detach(n,ns);P.clear(n)
            except Exception:pass
        N.apply(st)
        raise P.PairError('Не удалось завершить перенос. Проверьте службы и состояние нового входа.')
    return summary
