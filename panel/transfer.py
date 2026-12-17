"""Versioned, authenticated snapshots. No tar extraction or configuration from the old OS."""
import base64,copy,hashlib,hmac,ipaddress as ip,json,os,re,secrets,time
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
def link_keys(st):
    peers={}
    for key,node in st['nodes'].items():
        folder=N.path(int(key)) if int(key) else N.LEG.parent
        cfg=json.loads((folder/'settings.json').read_text())
        v=fields((folder/'link.conf').read_text())
        peers[key]=dict(sk=v['PrivateKey'],pub=v['PublicKey'],keys=[v['PresharedKey'],v['HeaderProtectionKey']],
                       oldport=cfg['peerport'],local=cfg['local'])
    return peers
def serial(st):
    return {'version':1,'time':int(time.time()),'gateway':P.gateway(),'published':N.OUTSIDE,'routes':st,'peers':link_keys(st),'amnezia':live_files()}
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
def profile_parts(files):
    """Pair each [Peer] block with its metadata by public key, never by table position."""
    _,_,count=conf_info(files)
    table={}
    for row in json.loads(files[FILES[1]]):
        key=row['clientId']
        check(isinstance(key,str) and key not in table,'В таблице Amnezia повторяется идентификатор клиента.')
        table[key]=row
    conf=files[FILES[0]]
    starts=[m.start() for m in re.finditer(r'(?m)^[ \t]*\[Peer\][ \t]*\r?$',conf)]+[len(conf)]
    check(len(starts)==count+1,'Проверьте разделы клиентов Amnezia.')
    items={}
    for start,end in zip(starts,starts[1:]):
        block=conf[start:end]
        part=fields('\n'.join(line.strip() for line in block.splitlines()))
        check('PublicKey' in part and 'AllowedIPs' in part,'Неполный профиль Amnezia.')
        key=part['PublicKey']
        addr=str(ip.IPv4Interface(part['AllowedIPs']).ip)
        ref=hashlib.sha256(key.encode()).hexdigest()[:24]
        raw=base64.b64decode(key,validate=True)
        check(ref not in items and any(raw) and base64.b64encode(raw).decode()==key,'Некорректный ключ клиента.')
        row=table.get(key)
        name=row['userData'].get('clientName') if row else None
        name=name.strip()[:128] if isinstance(name,str) else ''
        items[ref]=dict(name=name,address=addr,row=row,block=block,key=key)
    return conf[:starts[0]],items
def profile_choices(items,existing=None):
    current=existing or {}
    addresses={v['address'] for v in current.values()}
    choices=[]
    for ref,v in items.items():
        action='add'
        if not v['name']:action='unnamed'
        elif ref in current:action='same' if current[ref]['address']==v['address'] else 'key'
        elif v['address'] in addresses:action='occupied'
        choices.append(dict(id=ref,name=v['name'] or 'Без имени',address=v['address'],action=action))
    return choices
def selected_profiles(ids,items,current=None):
    allowed={v['id'] for v in profile_choices(items,current) if v['action']=='add'}
    check(type(ids) is list and (ids or not items) and len(ids)<=len(allowed) and
          all(type(k) is str and k in allowed for k in ids) and len(ids)==len(set(ids)),
          'Выберите доступные профили из списка. Занятые адреса и ключи не заменяются.')
    return [items[k] for k in ids]
def subset(files,ids):
    head,items=profile_parts(files)
    selected=selected_profiles(ids,items)
    result=files.copy()
    if len(selected)!=len(items) or len(json.loads(files[FILES[1]]))!=len(items):
        result[FILES[0]]=head+''.join(v['block'].rstrip()+'\n' for v in selected)
        result[FILES[1]]=json.dumps([v['row'] for v in selected],ensure_ascii=False)
    check(conf_info(result)[2]==len(selected),'Проверьте число клиентов в копии.')
    return result
def profile_token(q,current):
    payload=json.dumps([q['op'].startswith('clients_'),q['rev'],hashlib.sha256(q['archive'].encode()).hexdigest(),
                        P.gateway(),N.OUTSIDE,current],sort_keys=True).encode()
    return hmac.new(PREVIEW_KEY,payload,'sha256').hexdigest()
def verify_profile_token(q,current):
    check(isinstance(q.get('token'),str) and hmac.compare_digest(q['token'].encode(),profile_token(q,current).encode()),
          'Файл или список клиентов изменился. Проверьте копию заново.')
def runtime_profiles():
    result={}
    for line in cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'allowed-ips',masked=True).splitlines():
        fields=line.split()
        check(len(fields)==2 and fields[1].endswith('/32'),'Проверьте адреса действующих клиентов.')
        result[fields[0]]=fields[1][:-3]
    return result
def write_client_file(name,old,new):
    check(name in FILES[:2],'Неверный файл клиентов.')
    # Do not overwrite a concurrent change from the Amnezia application.
    script="""umask 077
f=$(mktemp "$2/.new.XXXXXXXX")
trap 'rm -f "$f"' EXIT
cat >"$f"
if test "$4" = clientsTable && ! test -s "$1"; then
    actual=$(printf '[]' | sha256sum | cut -d' ' -f1)
else
    actual=$(sha256sum "$1" | cut -d' ' -f1)
fi
test "$actual" = "$3"
mv -f "$f" "$1" """
    cmd('docker','exec','-i',N.CT,'sh','-ec',script,'clients',destination(name),N.FOLDER,
        hashlib.sha256(old.encode()).hexdigest(),name,data=new,masked=True)
def append_profiles(st,current,existing,selected):
    expected={v['key']:v['address'] for v in existing.values()}
    check(expected==runtime_profiles() and live_files()==current,'Список клиентов Amnezia изменился. Проверьте файл заново.')
    blocks=''.join(v['block'].rstrip()+'\n' for v in selected)
    amended=current.copy()
    amended[FILES[0]]=current[FILES[0]].rstrip()+'\n'+blocks
    rows=json.loads(current[FILES[1]])
    check(not {v['key'] for v in selected}.intersection(row['clientId'] for row in rows),
          'В таблице Amnezia уже есть запись с таким ключом.')
    amended[FILES[1]]=json.dumps(rows+[v['row'] for v in selected],ensure_ascii=False)
    check(conf_info(amended)[2]==len(existing)+len(selected),'Проверьте выбранные профили.')
    N.apply(st)  # Clear stale assignments before any newly admitted peer can send.
    written=[];added=False
    try:
        for name in FILES[:2]:
            write_client_file(name,current[name],amended[name])
            written.append(name)
        check(runtime_profiles()==expected,'Изменился список клиентов.')
        added=True
        cmd('docker','exec','-i',N.CT,'sh','-ec','umask 077; f=$(mktemp); trap \'rm -f "$f"\' EXIT; cat >"$f"; awg addconf "$1" "$f"',
            'clients',N.AWGIF,data=blocks,masked=True)
        updated=dict(expected)
        updated.update({v['key']:v['address'] for v in selected})
        check(runtime_profiles()==updated and live_files()==amended,'Проверка новых профилей не прошла.')
        N.apply(st)
        N.save(dict(st,rev=st['rev']+1))
    except Exception:
        failed=False
        if added:
            for v in selected:
                try:
                    if runtime_profiles().get(v['key'])==v['address']:
                        cmd('docker','exec',N.CT,'awg','set',N.AWGIF,'peer',v['key'],'remove',masked=True)
                except Exception:failed=True
        for name in reversed(written):
            try:write_client_file(name,amended[name],current[name])
            except Exception:failed=True
        try:
            N.apply(st)
            if runtime_profiles()!=expected or live_files()!=current:failed=True
        except Exception:failed=True
        if failed:raise P.PairError('Не удалось подтвердить возврат списка клиентов. Проверьте его в Amnezia.') from None
        raise P.PairError('Не удалось добавить клиентов. Прежний список сохранён. Проверьте Amnezia.') from None
    return dict(added=len(selected))
def restore_clients(q,data,st):
    check(data['version']==1,'Неизвестная версия архива.')
    current=live_files()
    old=data['amnezia']
    oldhead,items=profile_parts(old)
    head,existing=profile_parts(current)
    live=cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'public-key',masked=True)
    check(public_key(old[FILES[2]].strip())==old[FILES[3]].strip()==live==current[FILES[3]].strip(),
          'Ключ сервера Amnezia другой. На новом входе сначала выберите «Перенести вместе с клиентами».')
    def parameters(s):
        values=fields(s)
        values.pop('ListenPort',None)
        return values
    check(parameters(head)==parameters(oldhead),'На сервере отличаются параметры AmneziaWG или подсеть. Проверьте настройки.')
    if q['op']=='clients_preview':
        return dict(profiles=profile_choices(items,existing),token=profile_token(q,current),
                    target=P.gateway(),port=N.OUTSIDE or conf_info(current)[1])
    verify_profile_token(q,current)
    check(q.get('confirm') is True and q.get('clients'),'Подтвердите возврат выбранных клиентов.')
    return append_profiles(st,current,existing,selected_profiles(q['clients'],items,existing))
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
    fresh,links=route_plan(data,st,c,local=False)
    files=copy.deepcopy(data['amnezia'])
    files['awg0.conf']=re.sub(r'(?m)^\s*ListenPort\s*=\s*[0-9]+',f'ListenPort = {port}',files['awg0.conf'])
    summary=dict(origin=global_ip(data['gateway'],4),target=P.gateway(),port=N.OUTSIDE or port,oldport=data.get('published') or oldport,
                 clients=oldcount,replace=count,servers=[v['name'] for v in fresh['nodes'].values()],default=fresh['default'])
    return summary,links,current,files,fresh
def route_plan(data,st,c,*,local):
    old=data['routes']
    check(isinstance(old,dict) and all(isinstance(old.get(k),dict) for k in ('nodes','active','rules')) and
          isinstance(data.get('peers'),dict) and set(data['peers'])==set(old['nodes']),'Неполная копия маршрутов.')
    check(len(old['nodes'])<=32 and len(old['rules'])<=128,'Превышен лимит панели.')
    fresh=dict(rev=st['rev'],nodes={},active={},default=old['default'],rules={},next=1)
    ids={};links=[];names=set();addresses=set();places=None if local else P.candidates(st)
    for key,row in sorted(old['nodes'].items(),key=lambda item:item[0]=='0'):
        oldn=int(key)
        check(str(oldn)==key and 0<=oldn<=220,'Неверный номер выхода.')
        check(not local or oldn,'В этой копии есть старый туннель awg-link. Используйте перенос на новый вход.')
        n=oldn if oldn else next((v for v in places if str(v) not in old['nodes']),None)
        if not local:check(n in places and n not in ids.values(),'Нет свободного места для исходной подсети.')
        ids[oldn]=n
        peer=data['peers'][key]
        addr=global_ip(row['ip'],4)
        name=row['name']
        check(re.fullmatch(r'[A-Za-zА-Яа-яЁё0-9 _.-]{1,32}',name),'Недопустимое имя сервера.')
        check(name.strip() and name.lower() not in names,'Проверьте имена серверов.')
        names.add(name.lower())
        mode=row.get('transport','ssh6')
        check(mode in ('reverse4','ssh6'),'Неизвестный транспорт.')
        v6=global_ip(row['v6'],6) if mode=='ssh6' else None
        check(addr not in addresses and (not v6 or v6 not in addresses),'В копии повторяется адрес сервера.')
        addresses.update((addr,v6))
        if not local:
            check(c.netparse(addr,fresh)==addr,'Адрес уже используется.')
        if v6 and not local:
            try:R.route('-6',v6)
            except Exception:mode='reverse4';v6=None
        check(type(peer['oldport']) is int and peer['oldport'] in (51822,54000+n),'Проверьте порт выхода.')
        # Local preview must also work when an unselected exit has no route.
        cfg={} if local else P.ingress(n,addr,mode,v6)
        cfg['peerport']=peer['oldport']
        sk=R.key(peer['sk']);pk=R.key(peer['pub'])
        check(isinstance(peer['keys'],list) and len(peer['keys'])==2,'Не хватает парных ключей.')
        shared=''.join(R.key(k)+'\n' for k in peer['keys'])
        check(all(any(base64.b64decode(k)) for k in [sk,pk,*peer['keys']]),'Пустой ключ туннеля.')
        owner=P.fingerprint(public_key(sk))
        if local:
            check(peer['local']==N.src(n) and row.get('externalPort',cfg['peerport'])==cfg['peerport'] and
                  row.get('ownerKey',owner)==owner and row.get('fingerprint',P.fingerprint(pk))==P.fingerprint(pk),
                  'Параметры туннеля не совпадают с копией.')
        node=dict(code=c.code(row['code']),name=name,ip=addr,v6=v6,transport=mode,builtIn=False,
                  ownerKey=owner,externalPort=cfg['peerport'])
        if not local or row.get('relocated') is True:node['relocated']=True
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
    return fresh,links

# Route settings never call write_files, syncconf or full migration.
PREVIEW_KEY=secrets.token_bytes(32)
LINK_FILES=('settings.json','link.conf','private')
def journal():
    return N.ROOT/'.settings-rollback.json'
def block_clients(st,affected):
    _,ns,paths,port=N.namespace()
    N.nft(N.host_block(paths,port))
    choices={}
    if set(st['nodes'])-set(affected):
        choices={a:n for a,n in N.assignments(st,N.read_peers()).items() if str(n) not in affected}
    N.nft(N.classifier(choices),ns)
    return ns
def recover(st):
    """routes.json is the commit point. Retry interrupted rollback under the controller lock."""
    record=json.loads(journal().read_text())
    if st['rev']==record['rev']:
        ns=block_clients(st,record['undo'])
        for key,files in record['undo'].items():
            n=int(key)
            check(str(n)==key and 1<=n<=220,'Проверьте журнал восстановления.')
            N.detach(n,ns)
            P.clear(n)
            if files is not None:
                N.path(n).mkdir(mode=0o700)
                for name in LINK_FILES:N.put(N.path(n)/name,files[name])
                P.start(n)
        N.apply(st,force=True)
    journal().unlink()
def replace_settings(st,fresh,links,keep,reset=False):
    # Store originals of affected local tunnels temporarily, never Amnezia files
    # or the uploaded backup. Existing matching tunnels continue to run.
    undo={}
    for key in sorted((set(st['nodes'])|set(fresh['nodes']))-keep):
        n=int(key)
        check(str(n)==key and 1<=n<=220,'Неверный номер туннеля.')
        folder=N.path(n)
        if key in st['nodes']:
            check(not folder.is_symlink() and {p.name for p in folder.iterdir()}==set(LINK_FILES)
                  and all(not (folder/f).is_symlink() for f in LINK_FILES),'Проверьте локальные файлы туннеля '+key+'.')
            undo[key]={f:(folder/f).read_text() for f in LINK_FILES}
        else:
            check(not folder.exists() and not folder.is_symlink(),'Номер туннеля уже занят.')
            undo[key]=None
    ns=block_clients(st,undo) if undo or reset else None
    N.put(journal(),json.dumps(dict(rev=st['rev'],undo=undo)))
    try:
        for key in undo:
            if key in st['nodes']:
                N.detach(int(key),ns)
                P.clear(int(key))
        for pair in links:
            n=pair[0]
            if str(n) not in keep:
                P.check_slot({'nodes':{}},n)
                P.configure(*pair)
                P.start(n)
        N.apply(fresh)
        if reset:P.store(None)
        fresh['rev']=st['rev']+1
        N.save(fresh)
    except Exception:
        try:recover(N.settings())
        except Exception:
            raise P.PairError('Не удалось вернуть прежние настройки. Служба повторит попытку. Проверьте туннели и доступность Amnezia.') from None
        raise P.PairError('Изменения отменены. Возвращены прежние маршруты. Проверьте доступность туннелей.') from None
    journal().unlink()
    return dict(ok=True)
def server_label(node):
    return node['name']+' ('+node['ip']+')'
def compare_nodes(st,source,peers):
    current=link_keys(st)
    result={}
    for key,node in source['nodes'].items():
        primary=source['active'].get(node['code'])==int(key)
        previous=st['active'].get(node['code'])
        other=st['nodes'].get(str(previous))
        matches=[k for k,v in st['nodes'].items() if k==key or v['name'].lower()==node['name'].lower()
                 or v['ip']==node['ip'] or (node['v6'] and v.get('v6')==node['v6'])]
        identical=key in current and current[key]==peers[key] and all(st['nodes'][key].get(f)==node[f]
                        for f in ('code','name','ip','v6','transport'))
        if identical:
            action='activate' if primary and previous!=int(key) else 'same'
            matches=[]
        else:action='replace' if matches else 'add'
        result[key]=dict(key=key,name=node['name'],ip=node['ip'],code=node['code'],primary=primary,
                         action=action,conflicts=matches,
                         differentKeys=key in current and current[key]!=peers[key],
                         switches=server_label(other) if primary and other and previous!=int(key) else None)
    return result
def merge_selection(selection,st,source,options,links,c):
    check(isinstance(selection,dict) and set(selection)=={'servers','rules','default'} and
          type(selection['default']) is bool,'Выберите настройки из копии.')
    def chosen(field,available):
        keys=selection[field]
        check(type(keys) is list and len(keys)<=len(available) and all(type(k) is str and k in available for k in keys)
              and len(set(keys))==len(keys),'Проверьте выбранные элементы.')
        return keys
    servers=chosen('servers',options)
    rules=chosen('rules',source['rules'])
    check(servers or rules or selection['default'],'Выберите хотя бы один пункт.')
    fresh=copy.deepcopy(st)
    removed=set()
    for key in servers:
        opt=options[key]
        check(opt['action']!='same','Этот сервер уже настроен.')
        removed.update(opt['conflicts'])
    for key in removed:del fresh['nodes'][key]
    keep=set(fresh['nodes'])
    changed=[]
    for key in servers:
        node=source['nodes'][key]
        opt=options[key]
        if opt['action']!='activate':
            fresh['nodes'][key]=node
            fresh['next']=max(fresh['next'],int(key)+1)
        if opt['primary']:fresh['active'][node['code']]=int(key)
        changed.append(dict(name=server_label(node),action=opt['action'],primary=opt['primary'],
                            replaced=[server_label(st['nodes'][k]) for k in opt['conflicts']]))
    for code,n in fresh['active'].items():
        check(fresh['nodes'].get(str(n),{}).get('code')==code and
              (str(n) not in removed or source['active'].get(code)==n),
              'Замена отключит основной сервер направления '+code+'. Сначала выберите ему замену или снимите галочку.')
    def destination_label(state,code):
        if code is None:return 'Блокировка'
        if code not in state['active']:
            name=source['nodes'][str(source['active'][code])]['name']
            raise P.PairError('Для '+code+' нужен основной сервер. Отметьте «'+name+'» или снимите выбор этого направления.')
        return state['nodes'][str(state['active'][code])]['name']+' · '+code
    routes=[]
    for key in rules:
        code=source['rules'][key]
        check(st['rules'].get(key)!=code,'Этот префикс уже настроен.')
        previous=destination_label(st,st['rules'][key]) if key in st['rules'] else 'Нет правила'
        routes.append([key+'-',previous,destination_label(fresh,code)])
        fresh['rules'][key]=code
    if selection['default']:
        check(st['default']!=source['default'],'Выход без префикса уже совпадает.')
        routes.append(['Без префикса',destination_label(st,st['default']),destination_label(fresh,source['default'])])
        fresh['default']=source['default']
    check(len(fresh['nodes'])<=32 and len(fresh['rules'])<=128,'Превышен лимит серверов или префиксов.')
    # The country is shared by its existing prefixes. Disclose effective changes
    # even when the user only selected a server, never rewrite those rules.
    affected=[]
    for code,n in st['active'].items():
        if n==fresh['active'][code] and str(n) not in removed:continue
        names=[k+'-' for k,v in st['rules'].items() if v==code and k not in rules]
        if st['default']==code and not selection['default']:names.append('без префикса')
        affected.append(dict(code=code,before=server_label(st['nodes'][str(n)]),
                        after=server_label(fresh['nodes'][str(fresh['active'][code])]),rules=names))
    pending=P.pending()
    if pending:
        check(not any(v['ip']==pending['ip'] or v['name'].lower()==pending['name'].lower() for v in fresh['nodes'].values())
              and pending.get('prefix') not in fresh['rules'],'Есть совпадение с открытым приглашением. Завершите его или отзовите.')
    prepared=[]
    for n,cfg,sk,pk,shared in links:
        key=str(n)
        if key not in servers or key in keep:continue
        node=fresh['nodes'][key]
        try:
            if key not in st['nodes']:P.check_slot({'nodes':{}},n)
            c.netparse(node['ip'],{'nodes':{}})
            if node['v6']:c.netparse(node['v6'],{'nodes':{}})
            params=P.ingress(n,node['ip'],node['transport'],node['v6'])
        except (RuntimeError,c.Reject,P.PairError):
            raise P.PairError('Проверьте адреса, маршруты и доступность порта для '+node['name']+'. Можно снять выбор этого сервера.') from None
        params['peerport']=cfg['peerport']
        prepared.append((n,params,sk,pk,shared))
    review=dict(servers=changed,routes=routes,affected=affected)
    return fresh,prepared,keep,review
def settings(q,st,c):
    check('0' not in st['nodes'],'Для исходного туннеля awg-link доступен только перенос на новый вход.')
    op=q['op']
    if op=='settings_reset':
        check(q.get('confirm')=='ОЧИСТИТЬ','Для подтверждения введите ОЧИСТИТЬ.')
        check(q.get('pendingId')==(P.view() or {}).get('id'),'Приглашение изменилось. Проверьте список ещё раз.')
        empty=dict(nodes={},active={},rules={},default=None,next=1,rev=st['rev'])
        return replace_settings(st,empty,[],set(),reset=True)
    data=unseal(q['archive'],q['phrase'])
    try:
        check(data['version']==1 and type(data['time']) is int and 0<data['time']<253402300800,'Неизвестный формат копии.')
        message='Копия от другого входа или другой установки Amnezia. Для переезда используйте перенос на новый сервер.'
        check(global_ip(data['gateway'],4)==P.gateway(),message)
        live=cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'public-key',masked=True)
        check(R.key(data['amnezia'][FILES[3]].strip())==live,message)
        fresh,links=route_plan(data,st,c,local=True)
    except (KeyError,AttributeError,TypeError,ValueError,IndexError):
        raise P.PairError('В архиве неполные или некорректные настройки MyProxy.') from None
    except RuntimeError:
        raise P.PairError('Проверьте ключи, Amnezia и доступность сетевых маршрутов на входе.') from None
    options=compare_nodes(st,fresh,data['peers'])
    if op=='settings_preview':
        # Count saved server-side peers without returning names, addresses or keys.
        count=sum(line.strip()=='[Peer]' for line in data['amnezia'][FILES[0]].splitlines())
        return dict(origin=P.gateway(),time=data['time'],clients=count,servers=list(options.values()),
                    rules=fresh['rules'],default=fresh['default'])
    selected=q.get('selection')
    merged,prepared,keep,review=merge_selection(selected,st,fresh,options,links,c)
    # Sign what was actually reviewed. A different selection, file or revision
    # requires a fresh confirmation. Neither secrets nor the file are cached.
    stamp=json.dumps([st['rev'],hashlib.sha256(q['archive'].encode()).hexdigest(),selected,review],sort_keys=True)
    token=hmac.new(PREVIEW_KEY,stamp.encode(),'sha256').hexdigest()
    if op=='settings_plan':return dict(review,token=token)
    check(op=='settings_restore' and q.get('confirm') is True,'Подтвердите восстановление выбранных настроек.')
    check(isinstance(q.get('token'),str) and hmac.compare_digest(token.encode(),q['token'].encode()),
          'Копия или выбор изменились. Проверьте выбранные настройки заново.')
    return replace_settings(st,merged,prepared,keep)
def transfer(q,st,c):
    if q['op'] in ('settings_preview','settings_plan','settings_restore','settings_reset'):return settings(q,st,c)
    pwd=q['phrase']
    if q['op']=='export':
        x=serial(st)
        address,port,count=conf_info(x['amnezia'])
        return dict(archive=seal(x,pwd),clients=count,port=N.OUTSIDE or port)
    data=unseal(q['archive'],pwd)
    if q['op'] in ('clients_preview','clients_restore'):return restore_clients(q,data,st)
    summary,links,previous,files,fresh=plan(data,st,c)
    if q['op']=='preview':
        return dict(summary,profiles=profile_choices(profile_parts(files)[1]),token=profile_token(q,previous))
    check(q['op']=='restore' and q.get('confirm')==P.gateway(),'Введите IPv4 нового входа.')
    verify_profile_token(q,previous)
    files=subset(files,q.get('clients'))
    summary['clients']=len(q['clients'])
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
        check(live_files()==previous,'Список клиентов изменился. Проверьте копию заново.')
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
