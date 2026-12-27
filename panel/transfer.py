"""Versioned snapshots. Only the password-protected format authenticates its contents."""
import base64,copy,hashlib,hmac,ipaddress as ip,json,os,re,secrets,struct,subprocess,time,zlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
import network as N
from network import cmd,R
import reverse as P
import ingress as I
import exit_profile as E
from reverse import check

MAGIC=b'MyProxy-transfer-1\n'
JSON_FORMAT='MyProxy-JSON-1'
THEME_NAMES={'system':'Авто','light':'Светлая','dark':'Тёмная'}
ECH_LABEL='Защита HTTPS при скрытом домене (ECH)'
MAX_SNAPSHOT=8*1024*1024
FILES=('awg0.conf','clientsTable','wireguard_server_private_key.key','wireguard_server_public_key.key','wireguard_psk.key')
def destination(name):
    # The archive uses stable names, even when the new installation chose different names.
    return N.FOLDER+'/'+(N.CONFNAME if name==FILES[0] else name)
def derive(p,s):
    check(isinstance(p,str) and 15<=len(p)<=256 and p.strip(),'Для архива нужен отдельный пароль от 15 до 256 символов.')
    return hashlib.scrypt(p.encode(),salt=s,n=65536,r=8,p=1,maxmem=128*1024*1024,dklen=32)
def seal(data,password):
    salt=os.urandom(16);nonce=os.urandom(12)
    body=plain_copy(data).encode()
    return base64.b64encode(MAGIC+salt+nonce+AESGCM(derive(password,salt)).encrypt(nonce,body,MAGIC)).decode()
def unseal(blob,password):
    try:
        data=base64.b64decode(blob,validate=True)
        if not data.startswith(MAGIC):raise ValueError()
        data=data[len(MAGIC):]
        body=AESGCM(derive(password,data[:16])).decrypt(data[16:28],data[28:],MAGIC)
        return unpack(body,legacy=True)
    except Exception:raise P.PairError('Пароль архива неверный или файл повреждён.')

def archive_format(q):
    fmt=q.get('format','encrypted')
    check(fmt in ('encrypted','json'),'Выберите формат копии.')
    if fmt=='json':
        check('phrase' not in q,'У открытой копии нет пароля архива.')
    else:check(isinstance(q.get('phrase'),str),'Укажите пароль архива.')
    return fmt

def snapshot_hash(value):
    # Detect accidental edits. A checksum cannot authenticate an unencrypted file.
    raw=json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()
    return hashlib.sha256(raw).hexdigest()

def dns_label(st):
    d=st.get('domainRouting',{})
    if N.dns_auto(d):
        return 'Автоматически · если шлюз клиента не отвечает 1 мин, выбирается первый доступный сервер в порядке добавления'
    dns=d['dns']
    if not dns['servers']:return 'Только шлюз клиента'
    sequence=['Шлюз клиента',*(st['nodes'][str(n)]['name'] for n in dns['servers'])]
    return ' → '.join(sequence)+' · резерв через '+str(dns['delay']//60)+' мин'

def ech_label(d):
    if not d.get('ech',True):return 'Выключена'
    return 'Включена' if d['enabled'] else 'Включится вместе с маршрутизацией'

def gateway_label(st,key):
    if key is None:return 'Блокировка'
    if not N.configured(st,key):return 'нет выхода, блокировка'
    ids=N.gateway_ids(key)
    order=' → '.join(st['nodes'][str(n)]['name'] for n in ids)
    return order+(f' · резерв через {N.target_delay(key)//60} мин' if len(ids)>1 else '')

def valid_theme(value):
    return isinstance(value,str) and value in THEME_NAMES

def overview(data):
    st=N.server_routes(data['routes'])
    result={'Серверы':[{'Имя':node['name'],'Страна':node['code'] or 'Не указана',
                         'Состояние':'Выключен' if N.exit_off(st,k) else 'Включён'}
                        for k,node in st['nodes'].items()],
            'Выход по умолчанию':gateway_label(st,st['default']),
            'Префиксы':{p+'-':gateway_label(st,st['rules'][k]) for p,k in N.prefix_index(st).items()},
            'Резерв DNS':dns_label(st),
            'Доступ SSH':{st['nodes'][k]['name']:'ssh → '+k+' → secret' for k in data.get('ssh',{})}}
    if 'exitProfiles' in st or 'clientExits' in st:
        profiles=N.exit_profiles(st)
        result['Выходы']={v['name']:gateway_label(st,st['rules'][k]) for k,v in profiles.items()}
        users={N._ref(v['clientId']):v['userData'].get('clientName') for v in json.loads(data['amnezia'][FILES[1]])
               if isinstance(v['clientId'],str)}
        result['Ручные назначения']=[{'Клиент':users.get(ref) or ref,'Выход':profiles[k]['name'] if k else 'По умолчанию'}
                                      for ref,k in st.get('clientExits',{}).items()]
    if st.get('skipCommonRules'):
        profiles=N.exit_profiles(st)
        result['Выходы без общих правил']=[profiles[k]['name'] if k else 'По умолчанию' for k in st['skipCommonRules']]
    if data.get('keenetic'):
        names={N._ref(v['clientId']):v['userData'].get('clientName') for v in json.loads(data['amnezia'][FILES[1]])}
        result['Доступ Keenetic']=[]
        for ref,item in data['keenetic'].items():
            row={'Клиент':names.get(ref) or ref,'Роутер':item['url'],'Токен':'keenetic → '+ref+' → token'}
            if 'sync' in item:
                sync=item['sync']
                row['Автосинхронизация списков']=sync['auto']
                row['Эксклюзивный маршрут']=sync.get('exclusive',True)
                row['Интерфейс VPN']=sync['interface']
                row['Списки MyProxy']=[I.ks_label(k) for k in sync['parts']]
            result['Доступ Keenetic'].append(row)
    if 'theme' in data:result['Тема панели']=THEME_NAMES[data['theme']]
    if 'telegram' in data:
        tg=data['telegram']
        def servers(field,automatic):
            return automatic if tg[field] is None else [st['nodes'][str(n)]['name'] for n in tg[field]]
        result['Уведомления в Telegram']={'Включены':tg['enabled'],'ID чата':tg['chat'],
            'Наблюдение':servers('watch','Все включённые'),'Отправка':servers('via','Автоматически'),
            'Сбой, мин':tg['down'],'Восстановление, мин':tg['up'],'Токен':'telegram → token'}
    if st.get('servicePaths'):
        owners=path_owners(data)
        result['Подключения через серверы']=[]
        for k,via in resolved_paths(st).items():
            if k.startswith('xray:'):label='Xray · '+data['xray'][k[5:]]['name']
            else:
                label=('SSH · ' if k.startswith('ssh:') else 'Импорт · ')
                label+=', '.join(st['nodes'][n]['name'] for n in sorted(owners[k],key=int))
            order=([st['nodes'][str(n)]['name'] for n in via] if isinstance(via,list)
                   else path_label(st,via,ssh=k.startswith('ssh:')))
            result['Подключения через серверы'].append({'Назначение':label,'Через':order})
    if data.get('outbounds'):
        result['Импортированные выходы']={st['nodes'][k]['name']:'outbounds → '+k for k in data['outbounds']}
    if 'domainRouting' not in st and not data.get('xray'):return result
    clients={N._ref(v['clientId']):v['userData'].get('clientName') for v in json.loads(data['amnezia'][FILES[1]])
             if isinstance(v['clientId'],str)}
    clients.update({k:v['name']+' · без привязки' for k,v in data.get('xray',{}).items() if 'client' not in v})
    if data.get('xray'):result['Подписки Xray']=[{'Подписка':v['name'],'Клиент':clients.get(v.get('client'),'Не привязан')} for v in data['xray'].values()]
    if 'domainRouting' not in st:return result
    d=N.separate_routes(st['domainRouting'])
    names={g['id']:g['name'] for g in d['lists']}
    linked=[{'Список':g['name'],'Сервисы':[s['meta']['name'] for s in g['catalog']['sources']],
             'Автообновление':g['catalog']['auto'],'Вручную':len(g['catalog']['manual'])}
            for g in d['lists'] if 'catalog' in g]
    if linked:result['Готовые списки']=linked
    def exit_name(t):
        if t.startswith(('node:','chain:')):
            route=' → '.join(st['nodes'][str(n)]['name'] for n in N.target_nodes(t))
            if N.direct_reserve(t):route+=' → Напрямую с вашего сервера'
            if t.startswith('chain:'):
                route+=' · резерв через '+str(N.target_delay(t)//60)+' мин'
            return route
        return {'client':'Шлюз клиента','block':'Блокировка','direct':'Напрямую','paused':'Приостановлено'}[t]
    result['Маршрутизация по доменам и IP']='Включена' if d['enabled'] else 'Выключена'
    result[ECH_LABEL]=ech_label(d)
    if d.get('ech',True):
        result[ECH_LABEL]+=(' · если домен скрыт или его нельзя надёжно определить, '
                            'вместо прямого выхода используется основной шлюз клиента')
    result['Правила']=[{'Список':names[r['list']],
        'Для кого':(clients.get(r['client']) or r['client']) if r['client'] else 'Все клиенты',
        'Выход':exit_name(r['target']),**({} if r.get('enabled',True) else {'Состояние':'Выключено'})}
        for r in sorted(d['rules'],key=lambda r:not r['client'])]
    result['Если правило не подошло']={'Домен виден':exit_name(d['default']),
        'HTTP по IP':exit_name(d['confirmed']),'HTTPS по IP и остальные случаи':exit_name(d['unknown'])}
    return result

def plain_copy(data):
    # This one document is both the open download and the plaintext passed to AES-GCM.
    doc={'format':JSON_FORMAT,'overview':overview(data),**data}
    doc['sha256']=snapshot_hash(doc)
    text=json.dumps(doc,ensure_ascii=False,indent=2,allow_nan=False)+'\n'
    # Leave room for escaping the file in /api/transfer and for the selection.
    if len(text.encode())>=MAX_SNAPSHOT or len(json.dumps(text,ensure_ascii=False).encode())>=11*1024*1024:
        # Large catalog membership arrays have one indent per index. Drop
        # whitespace only. The digest covers the same canonical object.
        text=json.dumps(doc,ensure_ascii=False,separators=(',',':'),allow_nan=False)+'\n'
    check(len(text.encode())<MAX_SNAPSHOT and len(json.dumps(text,ensure_ascii=False).encode())<11*1024*1024,
          'Копия слишком велика для панели.')
    return text

def read_archive(q):
    fmt=archive_format(q)
    text=q.get('archive')
    check(isinstance(text,str) and 0<len(text.encode())<=12*1024*1024,'Выберите файл копии до 12 МиБ.')
    return unseal(text,q['phrase']) if fmt=='encrypted' else unpack(text)

def unpack(text,legacy=False):
    def unique(pairs):
        obj=dict(pairs)
        if len(obj)!=len(pairs):raise ValueError()
        return obj
    try:
        doc=json.loads(text,object_pairs_hook=unique)
        if not isinstance(doc,dict):raise ValueError()
        if legacy and 'format' not in doc and not {'ssh','theme','keenetic','telegram'}.intersection(doc):return doc
        expected=doc.pop('sha256',None)
        if not isinstance(expected,str) or not re.fullmatch('[a-f0-9]{64}',expected):raise ValueError()
        if doc.get('format')!=JSON_FORMAT or type(doc.get('version')) is not int or doc['version']!=1:raise ValueError()
        if set(doc)-{'xray','outbounds','theme','keenetic','telegram'}!={'format','overview','version','time','gateway','published','routes','peers','amnezia','ssh'}:raise ValueError()
        if 'theme' in doc and not valid_theme(doc['theme']):raise ValueError()
        if not all(isinstance(doc[k],dict) for k in ('routes','peers','amnezia','overview','ssh')):raise ValueError()
        if not hmac.compare_digest(expected,snapshot_hash(doc)):raise ValueError()
        if {'keenetic','telegram'}.intersection(doc['routes']):raise ValueError()
        if 'telegram' in doc:validate_telegram(doc['telegram'],doc['routes'])
        if 'keenetic' in doc:validate_keenetic_copy(doc)
        del doc['format'],doc['overview']
        return doc
    except (TypeError,ValueError,OverflowError,RecursionError,KeyError,AttributeError,IndexError):
        raise P.PairError('Это не открытая копия MyProxy или файл изменён. Выберите исходный JSON.') from None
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
        if node.get('imported'):continue
        folder=N.path(int(key)) if int(key) else N.LEG.parent
        cfg=json.loads((folder/'settings.json').read_text())
        v=fields((folder/'link.conf').read_text())
        peers[key]=dict(sk=v['PrivateKey'],pub=v['PublicKey'],keys=[v['PresharedKey'],v['HeaderProtectionKey']],
                       oldport=cfg['peerport'],local=cfg['local'])
    return peers
def ssh_record(node,item):
    # Only the endpoint used for this node, never another host suggested by a request.
    check(isinstance(item,dict) and set(item)=={'host','port','user','fingerprint','kind','secret','locked'}
          and isinstance(item['host'],str) and item['host'] in (node['ip'],node.get('v6'))
          and type(item['port']) is int and 1<=item['port']<=65535
          and isinstance(item['user'],str) and re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',item['user'])
          and isinstance(item['fingerprint'],str) and re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',item['fingerprint'])
          and item['kind'] in ('key','certificate','password') and type(item['locked']) is bool
          and isinstance(item['secret'],str) and 0<len(item['secret'].encode())<=10240
          and (item['kind']!='password' or (len(item['secret'])<=512 and not item['locked'])),
          'Проверьте данные доступа SSH для выбранного сервера.')
    return item

def vault_key(create=False):
    path=N.ROOT/'ssh-vault.key'
    if create and not path.exists() and not path.is_symlink():
        check(not any(v.get('sshAccess') for v in N.settings()['nodes'].values()),'Ключ хранилища SSH недоступен.')
        N.put(path,AESGCM.generate_key(bit_length=256),0o600)
    check(not path.is_symlink() and path.is_file() and path.stat().st_mode&0o077==0,
          'Проверьте ключ хранилища SSH и права на файл.')
    key=path.read_bytes()
    check(len(key)==32,'Повреждён ключ хранилища SSH.')
    return AESGCM(key)

def ssh_context(node,meta):
    return json.dumps(['MyProxy-SSH-1',node['ip'],node.get('ownerKey'),meta],sort_keys=True).encode()

def store_ssh(node,item):
    meta=ssh_record(node,item).copy()
    secret=meta.pop('secret')
    nonce=os.urandom(12)
    box=vault_key(True).encrypt(nonce,secret.encode(),ssh_context(node,meta))
    node['sshAccess']=dict(meta,box=base64.b64encode(nonce+box).decode())

def open_ssh(node):
    try:
        meta=node['sshAccess'].copy()
        box=base64.b64decode(meta.pop('box'),validate=True)
        secret=vault_key().decrypt(box[:12],box[12:],ssh_context(node,meta)).decode()
        return ssh_record(node,dict(meta,secret=secret))
    except Exception:
        raise P.PairError('Не удалось открыть доступ SSH для '+node['name']+'. Сохраните его заново или удалите запись SSH.') from None


TELEGRAM_FIELDS=('enabled','chat','watch','via','down','up')
def validate_telegram(item,st):
    check(type(item) is dict and set(item)==set(TELEGRAM_FIELDS)|{'token'} and type(item['enabled']) is bool,
          'Проверьте настройки Telegram.')
    check(isinstance(item['chat'],str) and re.fullmatch(r'-?[1-9][0-9]{0,18}',item['chat']),
          'Укажите числовой ID чата Telegram. Для группы сохраните знак минус.')
    check(isinstance(item['token'],str) and re.fullmatch(r'[1-9][0-9]{0,18}:[A-Za-z0-9_-]{20,128}',item['token']),
          'Проверьте токен бота из @BotFather.')
    check(all(type(item[k]) is int and 1<=item[k]<=30 for k in ('down','up')),
          'Укажите задержки от 1 до 30 минут.')
    for k in ('watch','via'):
        ids=item[k]
        if ids is None:continue
        check(type(ids) is list and len(ids)<=32 and all(type(n) is int and 0<=n<=220 and
              str(n) in st['nodes'] for n in ids) and len(set(ids))==len(ids),'Проверьте выбранные серверы Telegram.')
        check(ids or not item['enabled'],'Выберите серверы для наблюдения.' if k=='watch' else 'Выберите серверы для отправки.')
    return item

def telegram_key(create=False):
    path=N.ROOT/'telegram-vault.key'
    error='Не удалось открыть хранилище Telegram. Проверьте ключ и права на файл.'
    if create and not path.exists() and not path.is_symlink():
        N.put(path,AESGCM.generate_key(bit_length=256),0o600)
    check(not path.is_symlink() and path.is_file() and not path.stat().st_mode&0o077,error)
    key=path.read_bytes()
    check(len(key)==32,error)
    return AESGCM(key)

def telegram_context(item):
    return ('MyProxy-Telegram-1/'+item['chat']+'/'+item['epoch']).encode()

def open_telegram(st):
    try:
        item=st['telegram']
        raw=base64.b64decode(item['box'],validate=True)
        token=telegram_key().decrypt(raw[:12],raw[12:],telegram_context(item)).decode()
        return validate_telegram(dict({k:item[k] for k in TELEGRAM_FIELDS},token=token),st)
    except Exception:
        raise P.PairError('Не удалось прочитать настройки Telegram. Проверьте хранилище или замените токен.') from None

def store_telegram(st,item,*,restoring=False):
    validate_telegram(item,st)
    previous=st.get('telegram')
    record={k:item[k] for k in TELEGRAM_FIELDS}
    if restoring:
        # Never send to an archived recipient until the administrator enables delivery.
        record['enabled']=False
    elif previous and previous['enabled']==item['enabled'] and previous['chat']==item['chat']:
        try:
            if hmac.compare_digest(open_telegram(st)['token'],item['token']):
                st['telegram']=dict(record,box=previous['box'],epoch=previous['epoch'])
                return
        except P.PairError:pass
    record['epoch']=secrets.token_hex(16)
    nonce=os.urandom(12)
    encrypted=telegram_key(True).encrypt(nonce,item['token'].encode(),telegram_context(record))
    st['telegram']=dict(record,box=base64.b64encode(nonce+encrypted).decode())

def telegram_removed(st,removed):
    # Never let a reused slot inherit an explicit selection, even if it was the last one.
    record=st.get('telegram')
    if not record:return
    for k in ('watch','via'):
        if record[k] is not None:
            record[k]=[n for n in record[k] if str(n) not in removed]
            if not record[k]:record['enabled']=False

def keenetic_key(create=False):
    key=N.ROOT/'keenetic-vault.key'
    error='Не удалось открыть хранилище Keenetic. Проверьте ключ и права на файл.'
    if create and not key.exists() and not key.is_symlink():
        check(not N.settings().get('keenetic'),error)
        N.put(key,AESGCM.generate_key(bit_length=256),0o600)
    check(not key.is_symlink() and key.is_file() and not key.stat().st_mode&0o077,error)
    raw=key.read_bytes()
    check(len(raw)==32,error)
    return AESGCM(raw)

def keenetic_context(ref,url):
    check(valid_ref(ref) and I.keenetic_url(url)==url,'Проверьте привязку Keenetic к клиенту.')
    return json.dumps(['MyProxy-Keenetic-1',ref,url]).encode()

def store_keenetic(st,ref,url,token):
    context=keenetic_context(ref,url)
    token=I.keenetic_token(token)
    nonce=os.urandom(12)
    box=keenetic_key(True).encrypt(nonce,token.encode(),context)
    st.setdefault('keenetic',{})[ref]=dict(url=url,box=base64.b64encode(nonce+box).decode())

def open_keenetic(st,ref):
    try:
        record=st['keenetic'][ref]
        url=record['url']
        raw=base64.b64decode(record['box'],validate=True)
        credential=keenetic_key().decrypt(raw[:12],raw[12:],keenetic_context(ref,url)).decode()
        return dict(url=url,token=I.keenetic_token(credential))
    except Exception:
        raise P.PairError('Не удалось открыть токен Keenetic. Проверьте ключ хранилища или замените токен.') from None

def validate_keenetic_copy(data):
    records=data['keenetic']
    peers=profile_parts(data['amnezia'])[1]
    check(type(records) is dict and records.keys()<=peers.keys(),'Проверьте клиентов Keenetic в копии.')
    for ref,item in records.items():
        check(type(item) is dict and set(item)-{'sync','ipLimit'}=={'url','token'},'Повреждена запись Keenetic.')
        I.ks_ip_limit(item)
        keenetic_context(ref,item['url'])
        I.keenetic_token(item['token'])
        if 'sync' in item:I.ks_validate(item['sync'])

def router_access(st,ref):
    access=open_keenetic(st,ref)
    binding=st['keenetic'][ref]
    if 'ipLimit' in binding:access['ipLimit']=I.ks_ip_limit(binding)
    return access

def restore_router(fresh,ref,access,sync):
    store_keenetic(fresh,ref,access['url'],access['token'])
    if 'ipLimit' in access:fresh['keenetic'][ref]['ipLimit']=I.ks_ip_limit(access)
    # A restored server or a rotated peer must be matched to the live tunnel
    # before the first write, even when automatic updates used to be enabled.
    if sync is not None:
        fresh['keenetic'][ref]['sync']=dict(copy.deepcopy(I.ks_validate(sync)),hold=True)

def restore_keenetic(data,fresh,selected):
    # Re-encrypt only the selected owners. Never contact a router during restore.
    for ref,item in data.get('keenetic',{}).items():
        if ref in selected:restore_router(fresh,ref,item,item.get('sync'))

def valid_xray(rows):
    msg='Проверьте список подписок Xray, имена и исходные ссылки.'
    check(isinstance(rows,dict) and len(rows)<=128,msg)
    names=set();tokens=set();ids=set()
    for ref,v in rows.items():
        check(isinstance(ref,str) and re.fullmatch('[a-f0-9]{24}',ref) and isinstance(v,dict) and
              set(v)-{'client'}=={'name','paused','token','uuid','url'} and type(v['paused']) is bool and
              ('client' not in v or (valid_ref(v['client']) and v['client'] not in rows)) and
              isinstance(v['name'],str) and 1<=len(v['name'])<=64 and v['name'].isprintable() and
              v['name']==v['name'].strip() and isinstance(v['token'],str) and re.fullmatch('[a-f0-9]{64}',v['token'])
              and isinstance(v['uuid'],str) and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}',v['uuid']),msg)
        I.xray_url(v['url'])
        label=(v.get('client'),v['name'].casefold())
        check(label not in names,'У этого клиента уже есть подписка с таким названием.')
        check(v['token'] not in tokens and v['uuid'] not in ids,msg)
        names.add(label);tokens.add(v['token']);ids.add(v['uuid'])
    return rows

def xray_box(create=False):
    p=N.ROOT/'xray-vault.key'
    error='Проверьте ключ хранилища Xray и права доступа к нему.'
    if create and not p.exists() and not p.is_symlink():
        check(not N.settings().get('xray'),error)
        N.put(p,AESGCM.generate_key(bit_length=256),0o600)
    check(not p.is_symlink() and p.is_file() and not p.stat().st_mode&0o077,error)
    key=p.read_bytes()
    check(len(key)==32,error)
    return AESGCM(key)

def save_xray(st,rows):
    valid_xray(rows)
    if not rows:
        st.pop('xray',None)
        return
    nonce=os.urandom(12)
    box=xray_box(True).encrypt(nonce,json.dumps(rows,sort_keys=True).encode(),b'MyProxy-Xray-1')
    st['xray']=base64.b64encode(nonce+box).decode()

def open_xray(st):
    if 'xray' not in st:return {}
    try:
        raw=base64.b64decode(st['xray'],validate=True)
        return valid_xray(json.loads(xray_box().decrypt(raw[:12],raw[12:],b'MyProxy-Xray-1')))
    except Exception:
        raise P.PairError('Не удалось прочитать подписки Xray. Проверьте ключ хранилища или восстановите копию.') from None

def restore_xray(data,st):
    if data.get('xray'):
        ensure_router()
        N.check_xray_port()
        I.ensure_xray()
        save_xray(st,data['xray'])

def outbound_key(create=False):
    p=N.ROOT/'outbound-vault.key'
    error='Проверьте ключ хранилища импортированных серверов и права доступа к нему.'
    if create and not p.exists() and not p.is_symlink():
        check(not any(v.get('outboundBox') for v in N.settings()['nodes'].values()),error)
        N.put(p,AESGCM.generate_key(bit_length=256),0o600)
    check(not p.is_symlink() and p.is_file() and not p.stat().st_mode&0o077,error)
    key=p.read_bytes()
    check(len(key)==32,error)
    return AESGCM(key)

def outbound_context(node):
    return json.dumps(['MyProxy-Outbound-1',node['imported'],node['uid'],node['subscription']]).encode()

def outbound_record(node,item):
    # A JSON snapshot is editable. Never forward raw objects from it to the network service.
    try:
        if not isinstance(item,dict) or set(item)!={'profile','url'} or not isinstance(item['url'],str):raise ValueError()
        profile=E.validate_outbound(item['profile'])
        url=E.subscription_url(item['url']) if item['url'] else ''
        if (node['uid']!=profile['uid'] or node['imported']!=profile['kind']
                or node['subscription'] is not bool(url)):raise ValueError()
        return dict(profile=profile,url=url)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OverflowError):
        raise P.PairError('Проверьте профиль импортированного сервера и ссылку подписки.') from None

def store_outbound(node,record,url=''):
    item=outbound_record(node,dict(profile=record,url=url))
    nonce=os.urandom(12)
    box=outbound_key(True).encrypt(nonce,json.dumps(item,sort_keys=True).encode(),outbound_context(node))
    node['outboundBox']=base64.b64encode(nonce+box).decode()

def open_outbound(node):
    try:
        box=base64.b64decode(node['outboundBox'],validate=True)
        raw=outbound_key().decrypt(box[:12],box[12:],outbound_context(node))
        item=outbound_record(node,json.loads(raw))
        return item['profile'],item['url']
    except Exception:
        raise P.PairError('Не удалось прочитать импортированный профиль. Проверьте ключ хранилища или восстановите копию.') from None

def restore_outbounds(data,fresh,ids):
    for key in ids:
        node=fresh['nodes'][key]
        if not node.get('imported'):continue
        # Archive nodes are reconstructed from a whitelist and never include a box.
        if 'outboundBox' in node:continue
        if node['imported']=='xray':ensure_router()
        item=data['outbounds'][key]
        store_outbound(node,item['profile'],item['url'])


# Service paths are separate from the data plane. One path per subscription
# URL, even when some of its servers are currently disabled. No URLs in keys.
def subscription_key(url):
    return 'import:'+hashlib.sha256(url.encode()).hexdigest()

SSH_AUTO='direct-auto'
def default_path(key):
    # The management path is independent of the tunnel transport. Only an
    # absent SSH preference inherits the default, including on legacy nodes.
    return SSH_AUTO if key.startswith('ssh:') else 'direct'

def path_label(state,via,*,ssh=False):
    if via==SSH_AUTO:return 'Автоматически · сначала напрямую'
    if via=='direct':return 'Только напрямую' if ssh else 'Напрямую'
    if via=='auto':return 'Только через серверы' if ssh else 'Автоматически'
    return ' → '.join(state['nodes'][str(n)]['name'] for n in via)

def translate_path(key,via,ids):
    # Persist record numbers. Resolve them to current network slots only
    # inside the controller. Never fall back to direct on an unknown number.
    if key.startswith('ssh:'):
        value=key[4:]
        check(re.fullmatch(r'0|[1-9][0-9]{0,15}',value) and int(value) in ids,'Не найден сервер SSH.')
        key='ssh:'+str(ids[int(value)])
    if isinstance(via,list):
        check(1<=len(via)<=32 and all(type(n) is int and n in ids for n in via)
              and len(via)==len(set(via)),'Не найдены выбранные серверы подключения.')
        via=[ids[n] for n in via]
    else:check(via in ('direct','auto') or (via==SSH_AUTO and key.startswith('ssh:')),'Проверьте способ подключения.')
    return key,via

def resolved_paths(st):
    paths=st.get('servicePaths',{})
    check(type(paths) is dict,'Проверьте пути подключения.')
    if not paths:return {}
    slots={v:k for k,v in N.server_numbers(st).items()}
    return dict(translate_path(k,v,slots) for k,v in paths.items())

def path_for(st,key):
    default=default_path(key)
    if not st.get('servicePaths'):return default
    numbers=N.server_numbers(st)
    stored=translate_path(key,'direct',numbers)[0]
    via=st['servicePaths'].get(stored,default)
    if via in ('direct','auto',SSH_AUTO):return via
    return translate_path(stored,via,{v:k for k,v in numbers.items()})[1]

def set_path(st,key,via):
    clear=via is None or via==default_path(key)
    key,via=translate_path(key,'direct' if clear else via,N.server_numbers(st))
    paths=st.setdefault('servicePaths',{})
    if clear:paths.pop(key,None)
    else:paths[key]=via
    if not paths:st.pop('servicePaths',None)

def validate_path(st,via,exclude=(),*,ssh=False):
    check(via in ('auto','direct') or (ssh and via==SSH_AUTO) or (type(via) is list and 1<=len(via)<=32 and
          all(type(n) is int and 0<=n<=220 and str(n) in st['nodes'] and n not in exclude for n in via)
          and len(set(via))==len(via)),'Проверьте список серверов для подключения и порядок попыток.')
    return via

def path_owners(data):
    owners={'ssh:'+k:{k} for k in data.get('ssh',{})}
    owners.update({'xray:'+k:set() for k in data.get('xray',{})})
    for k,v in data.get('outbounds',{}).items():
        if v['url']:owners.setdefault(subscription_key(v['url']),set()).add(k)
    return owners

def check_paths(data):
    state=data['routes']
    paths=resolved_paths(state)
    if paths:
        owners=path_owners(data)
        for key,via in paths.items():
            check(key in owners,'В копии не найден владелец настройки подключения.')
            validate_path(state,via,{int(n) for n in owners[key]},ssh=key.startswith('ssh:'))

def import_members(st,unreadable=None):
    # Discovery is best effort so one damaged profile can itself be restored.
    # Export and validation of backup contents still require every profile.
    result={}
    for k,v in st['nodes'].items():
        if v.get('imported') and v.get('subscription'):
            try:_,url=open_outbound(v)
            except P.PairError:
                if unreadable is not None:unreadable.add(k)
                continue
            result.setdefault(subscription_key(url),set()).add(k)
    return result

def unneeded_paths(st,removed):
    # A surviving owner must never silently point to a reused slot.
    if not removed or not st.get('servicePaths'):return
    unreadable=set()
    groups=import_members(st,unreadable)
    # An unreadable survivor could own any subscription. Preserve its path
    # and all its dependencies until the record is repaired or removed.
    unknown=unreadable-removed
    for key,via in resolved_paths(st).items():
        if (key.startswith('ssh:') and key[4:] in removed) or (key.startswith('import:') and not unknown and not groups.get(key,set())-removed):
            set_path(st,key,None)
        elif isinstance(via,list) and any(str(n) in removed for n in via):
            owner=('SSH · '+st['nodes'][key[4:]]['name'] if key.startswith('ssh:') else
                   'Xray · '+open_xray(st)[key[5:]]['name'] if key.startswith('xray:') else
                   'подписка · '+st['nodes'][min(groups.get(key) or unknown)]['name'])
            raise P.PairError('Сначала измените серверы подключения в настройках «'+owner+'».')

def serial(st):
    routes=copy.deepcopy(N.server_routes(st))
    N.check_exits(routes)
    if any('catalog' in g for g in routes.get('domainRouting',{}).get('lists',[])):
        routes['domainRouting']=N.domain_settings(routes['domainRouting'])
    # Retain the old archive shape without exporting deleted-number history.
    if 'next' in routes:routes['next']=max(N.server_numbers(routes).values(),default=0)+1
    if 'dnsOrder' in routes:routes['dnsOrder']=N.dns_order(st)
    data={'version':1,'time':int(time.time()),'gateway':P.gateway(),'published':N.OUTSIDE,'routes':routes,'ssh':{},'peers':link_keys(st),'amnezia':live_files()}
    # До первой правки все назначения автоматические. Сохраняем это явно.
    # Список сверяем с профилями именно этой копии, без изменения живых настроек.
    pins=routes.setdefault('clientExits',{})
    routers=routes.pop('keenetic',{})
    if routes.pop('telegram',None):data['telegram']=open_telegram(st)
    if pins or routers:
        saved=profile_parts(data['amnezia'])[1]
        routes['clientExits']={ref:k for ref,k in pins.items() if ref in saved}
        for ref in routers:
            if ref not in saved:continue
            item=router_access(st,ref)
            if 'sync' in routers[ref]:item['sync']=copy.deepcopy(I.ks_validate(routers[ref]['sync']))
            data.setdefault('keenetic',{})[ref]=item
    if routes.pop('xray',None):data['xray']=open_xray(st)
    for key,node in routes['nodes'].items():
        if node.get('imported'):
            record,url=open_outbound(st['nodes'][key])
            del node['outboundBox']
            data.setdefault('outbounds',{})[key]=dict(profile=record,url=url)
        if node.pop('sshAccess',None):
            data['ssh'][key]=open_ssh(st['nodes'][key])
    check_paths(data)
    return data

def restore_ssh(data,fresh,ids):
    for key in ids:
        if key in data.get('ssh',{}):
            node=fresh['nodes'][key]
            store_ssh(node,data['ssh'][key])

def routing_info(st):
    st=N.server_routes(st)
    result=dict(servers=len(st['nodes']),prefixes=len(st['rules']),default=st['default'],dns=dict(mode='auto'))
    if 'exitProfiles' in st or st.get('clientExits'):
        result.update(exits=len(st['rules']),prefixes=len(N.prefix_index(st)),assignments=len(st.get('clientExits',{})))
    off=sum(N.exit_off(st,k) for k in st['nodes'])
    if off:result['serversOff']=off
    if 'domainRouting' in st:
        d=st['domainRouting']
        disabled=sum(not r.get('enabled',True) or r['target']=='paused' for r in d['rules'])
        if disabled:result['rulesOff']=disabled
        personal=sum(bool(r['client']) for r in d['rules'])
        result.update(lists=len(d['lists']),personal=personal,shared=len(d['rules'])-personal,
                      enabled=d['enabled'],direct=N.domain_direct(d),ech=d.get('ech',True))
        if 'dns' in d:result['dns']=copy.deepcopy(d['dns'])
    return result

class RouterMissing(Exception):pass

def resume_routing(flags,data,fresh):
    enabled=flags.get('resumeRouting',False)
    direct=flags.get('allowDirect',False)
    check(type(enabled) is bool and type(direct) is bool and (enabled or not direct),
          'Проверьте параметры включения маршрутизации.')
    if enabled:
        check(N.domain_enabled(data['routes']) and 'domainRouting' in fresh,'В копии маршрутизация была выключена.')
        check(direct or not N.domain_direct(fresh['domainRouting']),'Подтвердите прямой выход с вашего сервера.')
        fresh['domainRouting']['enabled']=True

def ensure_router():
    # Called after confirmation and before any change. Fetch outside the routing lock.
    try:N.domain_binary()
    except N.DomainError:raise RouterMissing() from None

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
        ref=N._ref(key)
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
def ordered(head,items):
    # The desktop application assigns the next IP after the LAST [Peer].
    peers=sorted(items,key=lambda v:ip.IPv4Address(v['address']))
    return head.rstrip()+'\n\n'+''.join(v['block'].rstrip()+'\n\n' for v in peers)
def subset(files,ids):
    head,items=profile_parts(files)
    selected=selected_profiles(ids,items)
    result=files.copy()
    if (len(selected)!=len(items) or len(json.loads(files[FILES[1]]))!=len(items)
            or list(items.values())!=sorted(items.values(),key=lambda v:ip.IPv4Address(v['address']))):
        result[FILES[0]]=ordered(head,selected)
        result[FILES[1]]=json.dumps([v['row'] for v in selected],ensure_ascii=False)
    check(conf_info(result)[2]==len(selected),'Проверьте число клиентов в копии.')
    return result
def profile_token(q,current):
    payload=json.dumps([q['op'].startswith('clients_'),q['rev'],hashlib.sha256(q['archive'].encode()).hexdigest(),
                        P.gateway(),N.OUTSIDE,current,q.get('numberChoices')],sort_keys=True).encode()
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

def confirm_removed(refs):
    # Неполная таблица имён или временно отключённый профиль не означают удаление.
    files=live_files()
    stored=profile_parts(files)[1]
    present=set(stored)|{N._ref(key) for key in runtime_profiles()}
    present.update(N._ref(row['clientId']) for row in json.loads(files[FILES[1]]))
    check(refs.isdisjoint(present) and files==live_files(),
          'Список Amnezia изменился или профиль ещё существует. Обновите данные.')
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
def admit(blocks):
    cmd('docker','exec','-i',N.CT,'sh','-ec','umask 077; f=$(mktemp); trap \'rm -f "$f"\' EXIT; cat >"$f"; awg addconf "$1" "$f"',
        'clients',N.AWGIF,data=blocks,masked=True)
def append_profiles(st,current,existing,selected):
    expected={v['key']:v['address'] for v in existing.values()}
    check(expected==runtime_profiles() and live_files()==current,'Список клиентов Amnezia изменился. Проверьте файл заново.')
    blocks=''.join(v['block'].rstrip()+'\n' for v in selected)
    amended=current.copy()
    amended[FILES[0]]=ordered(profile_parts(current)[0],[*existing.values(),*selected])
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
        admit(blocks)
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
          'Ключ сервера Amnezia другой. На новом сервере откройте «Настройки → Переезд на другой сервер».')
    def parameters(s):
        values=fields(s)
        values.pop('ListenPort',None)
        return values
    check(parameters(head)==parameters(oldhead),'На сервере отличаются параметры AmneziaWG или подсеть. Проверьте настройки.')
    source=N.server_routes(data['routes'])
    N.check_exits(source)
    profiles=profile_choices(items,existing)
    pins=source.get('clientExits',{})
    conflicts=set()
    options=None
    for profile in profiles:
        ref=profile['id']
        if ref in data.get('keenetic',{}):profile['keenetic']=data['keenetic'][ref]['url']
        if profile['action']!='add' or ref not in pins:continue
        if options is None:options=compare_nodes(st,source,data['peers'],data.get('ssh'),data.get('outbounds'),clients_only=True)
        key=pins[ref]
        label=N.exit_profiles(source)[key]['name'] if key else 'По умолчанию'
        profile['savedExit']=label+' · '+gateway_label(source,N.destinations(source)[key])
        if N.skip_common(source,key):profile['savedExit']+=' · Без общих правил'
        if binding_matches(st,source,key,options,()):
            profile['exitId']=key
        else:
            profile['chooseExit']=True
            conflicts.add(ref)
    if q['op']=='clients_preview':
        prefs=st.get('endpoint',{})
        return dict(profiles=profiles,token=profile_token(q,current),
                    target=prefs.get('domain') if prefs.get('useVPN') else P.gateway(),
                    port=prefs.get('port') or N.OUTSIDE or conf_info(current)[1])
    verify_profile_token(q,current)
    check(q.get('confirm') is True and q.get('clients'),'Подтвердите возврат выбранных клиентов.')
    selected=selected_profiles(q['clients'],items,existing)
    decisions=q.get('exitChoices',{})
    check(isinstance(decisions,dict) and set(decisions)==conflicts.intersection(q['clients']),
          'Выход изменился или удалён. Выберите выход для каждого отмеченного клиента.')
    # Меняем только возвращаемые привязки. Пустая строка закрепляет общий
    # выход, явный null возвращает автовыбор. Молчаливой замены нет.
    resolved=dict(pins)
    for ref,key in decisions.items():
        if key is None:resolved.pop(ref)
        else:
            check(isinstance(key,str) and key in N.destinations(st),'Выберите существующий выход.')
            resolved[ref]=key
    updated=dict(data,routes=dict(source,clientExits=resolved))
    return append_profiles(with_client_state(st,updated,q['clients']),current,existing,selected)
def public_key(sk):
    return cmd(N.B/'musl',N.B/'awg','pubkey',data=R.key(sk)+'\n',masked=True)
def global_ip(value,v):
    a=ip.ip_address(value)
    check(a.version==v and a.is_global and not a.is_multicast and '%' not in str(a),'Некорректный IP в архиве.')
    return str(a)
def plan(data,st,c):
    check(not st.get('telegram'),'На этом входе настроен Telegram. Перед переездом сохраните копию и удалите настройки уведомлений.')
    check(not st.get('keenetic'),'На этом входе есть сохранённый доступ к Keenetic. Перед переездом сохраните копию и уберите привязки роутеров.')
    check(not st.get('xray') and not st['nodes'] and not st['rules'] and not st['default'] and not P.pending() and not N.LEG.exists(),'Перенос доступен на новом входе без подключённых выходов и приглашений.')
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
    saved=data['routes'].get('endpoint',{})
    check(type(saved) is dict,'Проверьте настройки входа в копии.')
    oldport=saved.get('port') or data.get('published') or oldport
    check(type(oldport) is int and 0<oldport<=65535,'Некорректный порт в архиве.')
    oldname=I.domain_name(saved['domain']) if saved.get('domain') else ''
    # A backup must never enable TLS or point new clients at an old DNS name on its own.
    if 'endpoint' in st:fresh['endpoint']=copy.deepcopy(st['endpoint'])
    elif oldname:fresh['endpoint']=dict(domain=oldname,useVPN=False,useSite=False)
    local=st.get('endpoint',{}).get('port') or N.OUTSIDE or port
    canKeep=False
    if N.OUTSIDE and oldport!=local and local==N.OUTSIDE:
        try:
            I.set_port(oldport,True)
            canKeep=True
        except (I.Stop,OSError,RuntimeError,subprocess.TimeoutExpired):pass
    summary=dict(origin=global_ip(data['gateway'],4),target=P.gateway(),port=local,oldport=oldport,canKeep=canKeep,
                 oldDomain=oldname,clients=oldcount,replace=count,servers=[v['name'] for v in fresh['nodes'].values()],default=fresh['default'])
    summary['routing']=routing_info(fresh)
    if 'domainRouting' in fresh:
        # Show the remapped slots, but offer resume only when the archive was enabled.
        summary['routing']['enabled']=N.domain_enabled(data['routes'])
    summary['sshCount']=len(data.get('ssh',{}))
    summary['keeneticCount']=len(data.get('keenetic',{}))
    if 'telegram' in data:summary['telegram']=True
    summary['xrayCount']=len(data.get('xray',{}))
    if 'theme' in data:summary['theme']=data['theme']
    return summary,links,current,files,fresh
def number_conflicts(data,q,local=None,*,live=False):
    """Work only on a verified, in-memory archive. Network slots never change here."""
    routes=data['routes']
    nodes=routes.get('nodes')
    bad='Проверьте номера серверов в копии.'
    check(isinstance(nodes,dict) and len(nodes)<=32,bad)
    by_number={}
    for k,row in nodes.items():
        check(re.fullmatch(r'0|[1-9][0-9]{0,2}',k) and int(k)<=220 and isinstance(row,dict),bad)
        number=row.get('serverNumber',int(k))
        check(type(number) is int and 0<=number<2**53-1,bad)
        by_number.setdefault(number,[]).append(k)
    duplicates={n:sorted(keys,key=int) for n,keys in sorted(by_number.items()) if len(keys)>1}
    if not duplicates:
        check('numberChoices' not in q,'В этой копии нет совпадающих номеров. Повторите проверку.')
        return
    maximum=max(max(by_number),routes.get("next",1)-1) if live else max(by_number)
    if local is not None:
        maximum=max(maximum,local.get('next',1)-1,*N.server_numbers(local).values())
    source=N.server_routes(routes)
    check(all(isinstance(data.get(k,{}),dict) for k in ('ssh','outbounds','peers','xray')),bad)
    check(set(data['peers']).isdisjoint(data.get('outbounds',{})) and
          set(data['peers'])|set(data.get('outbounds',{}))==set(nodes),bad)
    ssh=data.get('ssh',{})
    paths=source.get('servicePaths',{})
    check(isinstance(paths,dict) and len(paths)<=192,bad)
    groups=[]
    reserved={}
    for number,keys in duplicates.items():
        entries=[]
        for k in keys:
            row=nodes[k]
            check(isinstance(row.get('name'),str) and 1<=len(row['name'])<=64 and
                  isinstance(row.get('ip'),str) and 1<=len(row['ip'])<=64,bad)
            n=int(k)
            uses=['действующий сервер'] if live else []
            if n in N.gateways(source) or n in routes.get('active',{}).values():uses.append('выход')
            if n in N.referenced_nodes(source):uses.append('правила или DNS')
            if any(n in (data.get('telegram',{}).get(field) or []) for field in ('watch','via')):uses.append('Telegram')
            if k in ssh and 'ssh:'+str(number) in paths and sum(s in ssh for s in keys)==1:uses.append('путь SSH')
            reserved[k]=uses
            entries.append(dict(key=k,name=row['name'],ip=row['ip'],uses=uses))
        groups.append(dict(number=number,servers=entries))
    # A path contains record numbers, not tunnel slots. Resolve each ambiguous
    # reference explicitly. Never infer a destination from a display name.
    references={}
    owners=path_owners(data)
    for i,(path,via) in enumerate(sorted(paths.items())):
        _,via=translate_path(path,via,{n:n for n in by_number})
        if path.startswith('ssh:'):
            candidates=[k for k in by_number[int(path[4:])] if k in ssh]
            check(candidates,'Не найден владелец доступа SSH в копии.')
            title='SSH · '+' / '.join(nodes[k]['name'] for k in candidates)
            if len(candidates)>1:
                references[str(i)]=dict(label='Владелец доступа SSH · № '+path[4:],keys=candidates)
        else:
            check(path in owners,'Не найден владелец пути в копии.')
            candidates=list(owners[path])
            if path.startswith('xray:'):title='Xray · '+data['xray'][path[5:]]['name']
            else:title='Импорт · '+', '.join(nodes[k]['name'] for k in sorted(candidates,key=int))
        if isinstance(via,list):
            for j,n in enumerate(via):
                if n not in duplicates:continue
                owner_ref=str(i) if str(i) in references else None
                choices=[k for k in duplicates[n] if owner_ref or k not in candidates]
                check(choices,'В копии нет подходящего сервера для подключения.')
                references[f'{i}:{j}']=dict(label=title+' · через № '+str(n),keys=choices,owner=owner_ref)
    if q['op'] in ('preview','settings_preview') and 'numberChoices' not in q:
        return dict(numberConflicts=groups,references=references,maximum=maximum)
    decision=q.get('numberChoices')
    check(type(decision) is dict and set(decision)=={'actions','bindings'} and
          type(decision['actions']) is dict and set(decision['actions'])==set(reserved) and
          type(decision['bindings']) is dict and set(decision['bindings'])==set(references),
          'Выберите, какие серверы оставить в копии.')
    actions=decision['actions']
    bindings=decision['bindings']
    next_id=maximum+1
    skip=set()
    for keys in duplicates.values():
        check(sum(actions[k]=='keep' for k in keys)==1,'Укажите один сервер, за которым останется номер.')
        for k in keys:
            if actions[k]=='skip':
                check(not reserved[k],'Сервер используется в настройках. Выдайте ему новый номер.')
                skip.add(k)
            elif actions[k]=='new':
                check(next_id<2**53-2,bad)
                nodes[k]['serverNumber']=next_id
                next_id+=1
            else:check(actions[k]=='keep',bad)
    for ref,item in references.items():
        check(bindings[ref] in item['keys'] and bindings[ref] not in skip and bindings[ref]!=bindings.get(item.get('owner')),
              'Выберите оставленный сервер для каждой привязки.')
    translated={}
    for i,(path,via) in enumerate(sorted(paths.items())):
        if path.startswith('import:') and owners[path]<=skip:continue
        if path.startswith('ssh:'):
            candidates=[k for k in by_number[int(path[4:])] if k in ssh]
            owner=bindings.get(str(i),candidates[0])
            path='ssh:'+str(nodes[owner].get('serverNumber',int(owner)))
        if isinstance(via,list):
            via=[nodes[bindings[f'{i}:{j}']].get('serverNumber',n) if n in duplicates else n
                 for j,n in enumerate(via)]
        check(path not in translated,bad)
        translated[path]=via
    if paths:routes['servicePaths']=translated
    # Only unreferenced records can be omitted. No routing rule is rewritten.
    for k in skip:
        del nodes[k]
        for field in ('peers','outbounds','ssh'):data.get(field,{}).pop(k,None)
    if skip and 'dnsOrder' in routes:
        routes['dnsOrder']=[n for n in routes['dnsOrder'] if str(n) not in skip]
    N.server_numbers(routes)
    check_paths(data)

def resolve_live_numbers(st,q):
    # Older panels could introduce a duplicate after a downgrade. Resolve it
    # separately, in a draft. No live record can be skipped or deleted here.
    try:N.server_numbers(st)
    except N.DomainError:pass
    else:
        check('liveChoices' not in q,'Проверьте настройки заново. Номера уже различаются.')
        return st,None,[]
    draft=copy.deepcopy(st)
    nodes=draft['nodes']
    local=dict(routes=draft,ssh={k:{} for k,row in nodes.items() if 'sshAccess' in row},
               peers={k:{} for k,row in nodes.items() if not row.get('imported')},
               outbounds={k:dict(url=open_outbound(row)[1] if row.get('subscription') else '')
                          for k,row in nodes.items() if row.get('imported')},
               xray=open_xray(st))
    args=dict(op=q['op'])
    if 'liveChoices' in q:args['numberChoices']=q['liveChoices']
    prompt=number_conflicts(local,args,live=True)
    if prompt:return st,dict(prompt,live=True),[]
    numbers=N.server_numbers(draft)
    draft['next']=max(st.get('next',1),max(numbers.values(),default=0)+1)
    changes=[]
    for n,number in numbers.items():
        old=st['nodes'][str(n)].get('serverNumber',n)
        if old!=number:changes.append([server_label(nodes[str(n)]),old,number])
    return draft,None,changes

def route_plan(data,st,c,*,local):
    valid_xray(data.get("xray",{}))
    old=data['routes']
    profiles=data.get('outbounds',{})
    check(isinstance(old,dict) and all(isinstance(old.get(k),dict) for k in ('nodes','rules')) and
          (isinstance(old.get('active'),dict) or old.get('routingVersion')==2) and
          isinstance(data.get('peers'),dict) and isinstance(profiles,dict) and
          set(data['peers']).isdisjoint(profiles) and set(data['peers'])|set(profiles)==set(old['nodes']),
          'Неполная копия маршрутов.')
    check(len(old['nodes'])<=32 and len(old['rules'])<=128,'Превышен лимит панели.')
    access=data.get('ssh',{})
    check(isinstance(access,dict) and set(access)<=set(data['peers']) and '0' not in access,'Неверный список доступов SSH.')
    old=N.server_routes(old)
    N.check_exits(old)
    check(old.get('routingVersion')==2,'Неизвестный формат назначения серверов.')
    numbers=N.server_numbers(old)
    # This may be a legacy copy. Its historical cursor is not authoritative.
    fresh=dict(rev=st['rev'],nodes={},routingVersion=2,default=old['default'],rules={},
               next=max(numbers.values(),default=0)+1)
    ids={};links=[];names=set();addresses=set();uids=set();places=None if local else P.candidates(st)
    owners=set();remote_keys=set();pairs=set()
    # Channel zero gets a new slot on migration. A different channel can
    # already be listening on the pair associated with a free slot.
    reserved_pairs={v['portPair'] for v in old['nodes'].values()
                    if isinstance(v,dict) and E.pair_ok(v.get('portPair'))}
    for key,row in sorted(old['nodes'].items(),key=lambda item:item[0]=='0'):
        oldn=int(key)
        check(str(oldn)==key and 0<=oldn<=220,'Неверный номер выхода.')
        check(not local or oldn,'В этой копии есть старый туннель awg-link. Используйте перенос на новый вход.')
        n=oldn if oldn else next((v for v in places if str(v) not in old['nodes'] and v not in reserved_pairs),None)
        if not local:check(n in places and n not in ids.values(),'Нет свободного места для исходной подсети.')
        ids[oldn]=n
        name=row['name']
        check(P.valid_server_name(name),'Недопустимое имя сервера.')
        check(name.strip() and name.lower() not in names,'Проверьте имена серверов.')
        names.add(name.lower())
        mode=row.get('transport','ssh6')
        if key in profiles:
            check(oldn and mode=='import' and not row.get('v6') and not row.get('builtIn'),
                  'Проверьте тип импортированного сервера.')
            profile=outbound_record(row,profiles[key])['profile']
            check(profile['uid'] not in uids,'В копии повторяется импортированный профиль.')
            uids.add(profile['uid'])
            try:addr=ip.ip_address(row['ip'])
            except ValueError:addr=None
            check(addr and str(addr)==row['ip'] and E._public(addr) and not getattr(addr,'scope_id',None)
                  and str(addr)!=P.gateway(),'В копии нужен публичный адрес другого сервера.')
            addr=str(addr)
            try:literal=ip.ip_address(profile['host'])
            except ValueError:literal=None
            check(literal is None or str(literal)==addr,'Адрес выхода не совпадает с профилем.')
            fresh['nodes'][key]=dict(code=c.code(row['code']),name=name,ip=addr,v6=None,transport=mode,builtIn=False,
                                     suggest=c.prefix(row['suggest']) if row.get('suggest') else None,
                                     uid=profile['uid'],imported=profile['kind'],subscription=row['subscription'])
            continue
        peer=data['peers'][key]
        addr=global_ip(row['ip'],4)
        check(mode in ('reverse4','ssh6'),'Неизвестный транспорт.')
        v6=global_ip(row['v6'],6) if mode=='ssh6' else None
        if v6 and not local:
            try:R.route('-6',v6)
            except Exception:
                check(not any(s.get('transport')=='reverse4' and s['ip']==addr for s in old['nodes'].values()),
                      'На новом входе нет маршрута IPv6. Для этого VPS в копии уже есть обратное подключение IPv4.')
                mode='reverse4';v6=None
        check((addr,mode) not in addresses and (not v6 or v6 not in addresses),
              'В копии повторяется адрес и способ подключения сервера.')
        addresses.add((addr,mode))
        if v6:addresses.add(v6)
        if not local:
            check(c.netparse(addr,{'nodes':{}})==addr,'Адрес уже используется.')
            if v6:check(c.netparse(v6,{'nodes':{}})==v6,'Адрес уже используется.')
        index=row.get('portPair',n)
        check(E.pair_ok(index) and index not in pairs and type(peer['oldport']) is int and
              (peer['oldport']==E.port(index) or ('portPair' not in row and peer['oldport']==51822)) and
              ('portPair' not in row or (oldn and row.get('externalPort')==peer['oldport'])),
              'Проверьте пару портов выхода. Порты должны быть свободны и не повторяться.')
        pairs.add(index)
        if not local:check(index in places,'Порт из резервной копии занят на новом входе.')
        # Local preview must also work when an unselected exit has no route.
        cfg={} if local else P.ingress(n,addr,mode,v6)
        if 'portPair' in row:cfg['port']=53200+index
        cfg['peerport']=peer['oldport']
        sk=R.key(peer['sk']);pk=R.key(peer['pub'])
        check(isinstance(peer['keys'],list) and len(peer['keys'])==2,'Не хватает парных ключей.')
        shared=''.join(R.key(k)+'\n' for k in peer['keys'])
        check(all(any(base64.b64decode(k)) for k in [sk,pk,*peer['keys']]),'Пустой ключ туннеля.')
        owner=P.fingerprint(public_key(sk))
        check(owner not in owners and pk not in remote_keys,'В копии повторяются ключи туннеля.')
        owners.add(owner);remote_keys.add(pk)
        if local:
            check(peer['local']==N.src(n) and row.get('externalPort',cfg['peerport'])==cfg['peerport'] and
                  row.get('ownerKey',owner)==owner and row.get('fingerprint',P.fingerprint(pk))==P.fingerprint(pk),
                  'Параметры туннеля не совпадают с копией.')
        node=dict(code=c.code(row['code']),name=name,ip=addr,v6=v6,transport=mode,builtIn=False,
                  ownerKey=owner,externalPort=cfg['peerport'])
        if 'portPair' in row:node['portPair']=index
        if not local or row.get('relocated') is True:node['relocated']=True
        if row.get('suggest'):node['suggest']=c.prefix(row['suggest'])
        if mode=='reverse4' or row.get('fingerprint'):node['fingerprint']=P.fingerprint(pk)
        if key in access:
            # SSH management can still use the original IPv6 after a move to a reverse tunnel.
            if not v6 and isinstance(access[key],dict) and access[key].get('host')!=addr:
                node['v6']=global_ip(row['v6'],6)
            ssh_record(node,access[key])
        fresh['nodes'][str(n)]=node
        links.append((n,cfg,sk,pk,shared))
    for oldn,n in ids.items():
        if numbers[oldn]!=n or 'serverNumber' in old['nodes'][str(oldn)]:
            fresh['nodes'][str(n)]['serverNumber']=numbers[oldn]
    check_paths(data)
    for key,via in resolved_paths(old).items():
        set_path(fresh,key,[ids[n] for n in via] if isinstance(via,list) else via)
    if 'dnsOrder' in old:
        order=old['dnsOrder']
        check(type(order) is list and len(order)<=221 and all(type(n) is int and 0<=n<=220 for n in order)
              and len(set(order))==len(order),'Проверьте порядок добавления серверов в копии.')
    if 'dnsOrder' in old or 0 in ids:
        # This is the order the servers were added in, not a list of fixed DNS routes.
        remapped=[ids[n] for n in N.dns_order(old)]
        if 'dnsOrder' in old or remapped!=N.dns_order(fresh):fresh['dnsOrder']=remapped
    for oldn,n in ids.items():
        original=old['nodes'][str(oldn)]
        off=original.get('disabled',False)
        check(type(off) is bool,'Проверьте состояние сервера в резервной копии.')
        if off:fresh['nodes'][str(n)]['disabled']=True
    def destination(value):
        numbers=N.gateway_ids(value)
        check(numbers and all(n in ids for n in numbers),'Проверьте серверы и задержки выходов в копии.')
        return N.gateway_value([ids[n] for n in numbers],N.target_delay(value))
    if old['default'] is not None:fresh['default']=destination(old['default'])
    for key,val in old['rules'].items():
        fresh['rules'][key]=destination(val)
    if 'exitProfiles' in old:fresh['exitProfiles']=copy.deepcopy(old['exitProfiles'])
    if 'clientExits' in old:fresh['clientExits']=old['clientExits'].copy()
    if old.get('skipCommonRules'):fresh['skipCommonRules']=old['skipCommonRules'].copy()
    if 'domainRouting' in old:
        # An archive cannot silently enable direct traffic.
        routes=copy.deepcopy(N.domain_settings(old['domainRouting']))
        check(N.referenced_nodes(old)<=set(ids),'Не найден сервер, указанный в правилах из копии.')
        # Moving the original awg-link can allocate a different local number.
        if ids.get(0):
            def remap(obj,key):
                target=obj[key]
                numbers=N.target_nodes(target)
                if numbers:
                    body,separator,delay=target.partition('@')
                    tail=',direct' if N.direct_reserve(target) else ''
                    obj[key]=body.split(':',1)[0]+':'+','.join(str(ids[n]) for n in numbers)+tail+separator+delay
            for rule in routes['rules']:remap(rule,'target')
            for key in ('default','confirmed','unknown'):
                if key in routes:remap(routes,key)
            for key in routes.get('ipPolicy',{}):remap(routes['ipPolicy'],key)
            if 'servers' in routes.get('dns',{}):
                dns=routes['dns']
                dns['servers']=[ids[n] for n in dns['servers']]
        fresh['domainRouting']=dict(routes,enabled=False)
        N.check_targets(fresh)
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
    if not N.domain_enabled(st) and set(st['nodes'])-set(affected):
        choices={a:n for a,n in N.assignments(st,N.read_peers()).items() if str(n) not in affected}
    N.nft(N.classifier(choices),ns)
    if st.get('xray') and affected:N.stop_xray()
    return ns
def recover(st,previous=None):
    """routes.json is the commit point. Retry interrupted rollback under the controller lock."""
    record=json.loads(journal().read_text())
    if st['rev']==record['rev']:
        # Старая конфигурация могла уже содержать потерянные назначения.
        # Для отката применяем те же блокировки, что и при обычном запуске.
        st=N.runtime_routes(st)
        ns=block_clients(st,record['undo'])
        for key,files in record['undo'].items():
            n=int(key)
            check(str(n)==key and 1<=n<=220,'Проверьте журнал восстановления.')
            N.detach(n,ns)
            if N.path(n).exists():P.clear(n)
            if files is not None:
                N.path(n).mkdir(mode=0o700)
                for name in LINK_FILES:N.put(N.path(n)/name,files[name])
                if not N.exit_off(st,n):P.start(n)
        if previous is None:N.apply(st,force=True)
        else:N.rollback(st,previous,force=True)
    journal().unlink()
def replace_settings(st,fresh,links,keep,reset=False):
    # Store originals of affected local tunnels temporarily, never Amnezia files
    # or the uploaded backup. Existing matching tunnels continue to run.
    if 'paused' in st:fresh['paused']=st['paused']
    if 'clientEntries' in st:fresh['clientEntries']=st['clientEntries']
    if 'endpoint' in st:fresh['endpoint']=st['endpoint']
    undo={}
    for key in sorted((set(st['nodes'])|set(fresh['nodes']))-keep):
        n=int(key)
        check(str(n)==key and 1<=n<=220,'Неверный номер туннеля.')
        folder=N.path(n)
        if key in st['nodes'] and not st['nodes'][key].get('imported'):
            check(not folder.is_symlink() and {p.name for p in folder.iterdir()}==set(LINK_FILES)
                  and all(not (folder/f).is_symlink() for f in LINK_FILES),'Проверьте локальные файлы туннеля '+key+'.')
            undo[key]={f:(folder/f).read_text() for f in LINK_FILES}
        else:
            check(not folder.exists() and not folder.is_symlink(),'Номер туннеля уже занят.')
            undo[key]=None
    previous=N._applied
    ns=block_clients(N.runtime_routes(st),undo) if undo or reset else None
    N.put(journal(),json.dumps(dict(rev=st['rev'],undo=undo)))
    try:
        for key in undo:
            if key in st['nodes']:
                N.detach(int(key),ns)
                if not st['nodes'][key].get('imported'):P.clear(int(key))
        for pair in links:
            n=pair[0]
            if str(n) not in keep:
                P.check_slot({'nodes':{}},n,pair=fresh['nodes'][str(n)].get('portPair'))
                P.configure(*pair)
                if not N.exit_off(fresh,n):P.start(n)
        for key,node in fresh['nodes'].items():
            if node.get('imported') and key not in keep:P.check_slot({'nodes':{}},int(key))
        N.apply(fresh)
        if reset:P.store(None)
        fresh['rev']=st['rev']+1
        N.save(fresh)
    except Exception:
        try:recover(N.settings(),previous)
        except Exception:
            raise P.PairError('Не удалось вернуть прежние настройки. Служба повторит попытку. Проверьте туннели и доступность Amnezia.') from None
        raise P.PairError('Изменения отменены. Возвращены прежние маршруты. Проверьте доступность туннелей.') from None
    journal().unlink()
    return dict(ok=True)
def server_label(node):
    return node['name']+' ('+node['ip']+')'
def compare_nodes(st,source,peers,access=None,profiles=None,*,clients_only=False):
    current=link_keys(st)
    live_numbers={v:str(k) for k,v in N.server_numbers(st).items()} if not clients_only else {}
    result={}
    for key,node in source['nodes'].items():
        matches=[k for k,v in st['nodes'].items() if k==key
                 or (node.get('imported') and v.get('uid')==node['uid'])
                 or (not node.get('imported') and not v.get('imported') and
                     ((v.get('ownerKey') and v['ownerKey']==node.get('ownerKey')) or
                      (k in current and key in peers and current[k]['pub']==peers[key]['pub']) or
                      (not P.parallel(v,node.get('transport','ssh6')) and
                       (v['ip']==node['ip'] or node['v6'] and v.get('v6')==node['v6']))))]
        if node.get('imported') and st['nodes'].get(key,{}).get('imported'):
            try:
                profile,url=open_outbound(st['nodes'][key])
                same_keys=outbound_record(node,profiles[key])==dict(profile=profile,url=url)
            except P.PairError:same_keys=False
        else:
            # Restoring rules or metadata from an earlier backup must not
            # switch a matching tunnel back to a superseded port pair.
            same_keys=key in current and key in peers and dict(current[key],oldport=peers[key]['oldport'])==peers[key]
        identical=same_keys and all(st['nodes'][key].get(f)==node.get(f) for f in ('ip','v6','transport'))
        if identical and N.exit_off(st,key)==N.exit_off(source,key):
            action='same' if all(st['nodes'][key][f]==node[f] for f in ('name','code')) else 'metadata'
            matches=[]
        else:action='replace' if matches else 'add'
        ssh=(access or {}).get(key)
        if action=='same' and not clients_only:
            pathkey=('ssh:'+key if ssh else subscription_key(profiles[key]['url']) if node.get('subscription') else None)
            if pathkey and path_for(st,pathkey)!=path_for(source,pathkey):action='metadata'
        if ssh and action=='same':
            try:same='sshAccess' in st['nodes'][key] and open_ssh(st['nodes'][key])==ssh
            except P.PairError:same=False
            if not same:action='access'
        result[key]=dict(key=key,name=node['name'],ip=node['ip'],code=node['code'],
                         sshKind=ssh['kind'] if ssh else None,
                         action=action,conflicts=matches,
                         differentKeys=key in st['nodes'] and not same_keys)
        number=node.get('serverNumber',int(key))
        other=live_numbers.get(number)
        if action in ('add','replace') and other is not None and other not in matches:
            result[key]['numberConflict']=dict(number=number,key=other,name=server_label(st['nodes'][other]))
        if node.get('disabled'):result[key]['disabled']=True
        if node.get('imported'):
            result[key].update(imported=node['imported'],subscription=node['subscription'])
    return result
def binding_matches(fresh,source,key,options,servers):
    # Ручная привязка хранит идентификатор, название и префикс на неё не влияют.
    target=N.destinations(source)[key]
    return (key in N.destinations(fresh) and N.destinations(fresh)[key]==target and
            N.skip_common(fresh,key)==N.skip_common(source,key) and
            all(k in fresh['nodes'] and k in options and (k in servers or options[k]['action'] in ('same','metadata','access'))
                for k in map(str,N.gateway_ids(target))))

def check_binding(fresh,source,key,options,servers):
    label=N.exit_profiles(source)[key]['name'] if key else 'По умолчанию'
    msg='Сначала восстановите выход «'+label+'» и его серверы из этой копии.'
    check(binding_matches(fresh,source,key,options,servers),msg)

def binding_options(st,source,data):
    # Предлагать возврат в автоматический режим только для клиентов из копии.
    if not (st.get('clientExits') or source.get('clientExits')):return {}
    saved=profile_parts(data['amnezia'])[1]
    current={ref:name for name,ref in N.read_peers().values()}
    def describe(config,ref):
        key=config.get('clientExits',{}).get(ref)
        if key is None:return 'Автоматически'
        if not key:return 'По умолчанию'
        profile=N.exit_profiles(config).get(key)
        return profile['name'] if profile else 'Выход не найден'
    return {ref:[current[ref],describe(st,ref),describe(source,ref)] for ref in sorted(saved.keys() & current.keys())
            if st.get('clientExits',{}).get(ref)!=source.get('clientExits',{}).get(ref)}

def restored_profiles(st,source):
    after=N.exit_profiles(source)
    if 'exitProfiles' in source:return after
    if 'exitProfiles' not in st:
        # В обоих форматах без имён подпись определяется новым маршрутом
        # и именем его первого сервера после применения выбранных изменений.
        return N.exit_profiles(dict(source,nodes={**source['nodes'],**st['nodes']}))
    # В старой копии задан только префикс. Вычисленная из имени сервера
    # подпись не должна менять существующее название даже при смене маршрута.
    before=N.exit_profiles(st)
    return {k:dict(v,name=before[k]['name']) if k in before else v for k,v in after.items()}

def same_exits(st,source):
    before,after=N.exit_profiles(st),restored_profiles(st,source)
    return {k for k,v in source['rules'].items() if st['rules'].get(k)==v and before.get(k)==after[k]
            and N.skip_common(st,k)==N.skip_common(source,k)}

def server_metadata_only(selection,options):
    keys=selection['servers']
    return bool(keys) and all(options[k]['action'] in ('metadata','access') for k in keys) and not any(
        selection.get(k) for k in ('assignments','rules','default','domains','xray'))

def merge_selection(selection,st,source,options,links,c,bindings=None,routers=None,*,renumber=False):
    check(isinstance(selection,dict) and {'servers','rules','default'}<=set(selection)<=
          {'servers','rules','default','domains','resumeRouting','allowDirect','xray','theme','assignments','keenetic','telegram','replaceNumbers'} and
          type(selection.get('telegram',False)) is bool and
          type(selection.get('theme',False)) is bool and
          type(selection.get('xray',False)) is bool and
          type(selection.get('domains',False)) is bool and
          type(selection['default']) is bool,'Выберите настройки из копии.')
    def chosen(field,available):
        keys=selection[field]
        check(type(keys) is list and len(keys)<=len(available) and all(type(k) is str and k in available for k in keys)
              and len(set(keys))==len(keys),'Проверьте выбранные элементы.')
        return keys
    servers=chosen('servers',options)
    replace_numbers=chosen('replaceNumbers',servers) if 'replaceNumbers' in selection else []
    rules=chosen('rules',source['rules'])
    owners=chosen('assignments',bindings or {}) if 'assignments' in selection else []
    devices=chosen('keenetic',routers or {}) if 'keenetic' in selection else []
    if not (owners or servers or rules or selection['default'] or selection.get('domains') or selection.get('xray')):
        if selection.get('telegram'):return copy.deepcopy(st),[],set(),dict(servers=[],routes=[],affected=[],telegramOnly=True)
        if devices:return copy.deepcopy(st),[],set(),dict(servers=[],routes=[],affected=[],keeneticOnly=True)
        if renumber:return copy.deepcopy(st),[],set(),dict(servers=[],routes=[],affected=[],numbersOnly=True)
        check(selection.get('theme'),'Выберите хотя бы один пункт.')
        return st,[],set(),dict(servers=[],routes=[],affected=[],themeOnly=True)
    fresh=copy.deepcopy(st)
    removed=set()
    for key in servers:
        opt=options[key]
        check(opt['action']!='same','Этот сервер уже настроен.')
        removed.update(opt['conflicts'])
    # Selecting another replacement may already free the number. Compute all
    # physical conflicts first, regardless of the order of the user's choices.
    extra_replacements={}
    for key in replace_numbers:
        collision=options[key].get('numberConflict')
        check(collision,'Проверьте выбор заменяемого сервера.')
        old=collision['key']
        if old in removed:continue
        check(old not in servers,'Проверьте выбор заменяемого сервера.')
        check(not any(int(old) in (st.get('telegram',{}).get(f) or []) for f in ('via','watch')),
              'Сервер используется в Telegram. Выберите новый номер или измените уведомления.')
        extra_replacements[key]=old
    removed.update(extra_replacements.values())
    if selection.get('xray'):
        for pathkey in list(fresh.get('servicePaths',{})):
            if pathkey.startswith('xray:'):set_path(fresh,pathkey,'direct')
    unneeded_paths(fresh,removed)
    for key in removed:del fresh['nodes'][key]
    telegram_removed(fresh,removed)
    keep=set(fresh['nodes'])
    changed=[]
    # Allocate new numbers above all selected records, even if the checkboxes
    # were submitted out of order. A replacement must be explicitly selected.
    if any(options[k].get('numberConflict',{}).get('key') in keep for k in servers):
        fresh['next']=max(fresh.get('next',1),max(N.server_numbers(st).values(),default=0)+1,
                          max(source['nodes'][k].get('serverNumber',int(k)) for k in servers)+1)
    for key in servers:
        node=source['nodes'][key]
        opt=options[key]
        if opt['action']=='metadata':
            fresh['nodes'][key].update(name=node['name'],code=node['code'])
        elif opt['action']!='access':
            node=node.copy()
            N.number_exit(fresh,int(key),node,restoring=True)
            fresh['nodes'][key]=node
        changed.append(dict(name=server_label(node),action=opt['action'],sshKind=opt['sshKind'],
                            disabled=N.exit_off(source,key),replaced=[server_label(st['nodes'][k]) for k in opt['conflicts']]))
        if opt.get('numberConflict'):
            changed[-1]['number']=fresh['nodes'][key].get('serverNumber',int(key))
            if key in extra_replacements:
                changed[-1]['action']='replace'
                changed[-1]['replaced'].append(opt['numberConflict']['name'])
    check(len({v['name'].casefold() for v in fresh['nodes'].values()})==len(fresh['nodes']),
          'Имя из копии уже занято другим сервером. Сначала переименуйте его в панели.')
    if servers:
        # A partial restore preserves local history and appends the imported
        # servers in their original order, independently of checkbox order.
        order=[n for n in N.dns_order(st) if str(n) in keep]
        order.extend(n for n in N.dns_order(source) if str(n) in servers and str(n) not in keep)
        if 'dnsOrder' in source or 'dnsOrder' in st or order!=N.dns_order(fresh):
            fresh['dnsOrder']=order
    def destination_label(state,key,exit_id):
        if state is fresh:
            for n in N.gateway_ids(key):
                k=str(n)
                check(k in fresh['nodes'] and (k in servers or options[k]['action'] in ('same','metadata','access')),
                      'Выберите также сервер «'+source['nodes'][k]['name']+'» из копии.')
        return gateway_label(state,key)+(' · Без общих правил' if N.skip_common(state,exit_id) else '')
    routes=[]
    if selection.get('domains'):
        check('domainRouting' in source,'В этой копии нет списков доменов.')
        # Reusing a slot number for another VPN must never redirect a restored rule.
        for number in N.referenced_nodes(source):
            key=str(number)
            purpose='резерва DNS' if number in source['domainRouting'].get('dns',{}).get('servers',()) else 'правил'
            check(key in fresh['nodes'] and (key in servers or (key in keep and
                  options[key]['action'] in ('same','metadata','access'))),
                  'Для '+purpose+' из копии выберите также сервер «'+source['nodes'][key]['name']+'».')
        fresh['domainRouting']=copy.deepcopy(source['domainRouting'])
        state='включено' if N.domain_enabled(fresh) else 'выключено'
        if N.domain_enabled(fresh) and N.domain_direct(fresh['domainRouting']):state+=', разрешён прямой выход'
        routes.append(['Маршрутизация по доменам и IP','Текущие списки и правила','Списки и правила из копии, '+state])
        routes.append([ECH_LABEL,ech_label(st['domainRouting']) if 'domainRouting' in st else 'Не настроена',
                       ech_label(fresh['domainRouting'])])
        routes.append(['Резерв DNS',dns_label(st),dns_label(fresh)])
    elif removed:
        check(not any(str(n) in removed for n in st.get('domainRouting',{}).get('dns',{}).get('servers',())),
              'Заменяемый сервер используется для резерва DNS. Измените список резерва или восстановите правила вместе с серверами.')
        check(not any(str(n) in removed for n in N.referenced_nodes(st)),
              'Заменяемый сервер используется в правилах. Сначала измените их или восстановите правила вместе с серверами.')
    before,after=N.exit_profiles(st),restored_profiles(fresh,source)
    same=same_exits(st,source)
    if rules and ('exitProfiles' in source or 'exitProfiles' in st):fresh['exitProfiles']=copy.deepcopy(before)
    for key in rules:
        code=source['rules'][key]
        check(key not in same,'Этот выход уже настроен.')
        def describe(item):
            return item['name']+(' · '+item['prefix']+'-' if item['prefix'] else '')
        previous=describe(before[key])+' · '+destination_label(st,st['rules'][key],key) if key in before else 'Нет выхода'
        fresh['rules'][key]=code
        fresh=N.with_skip_common(fresh,key,N.skip_common(source,key))
        routes.append(['Выход',previous,describe(after[key])+' · '+destination_label(fresh,code,key)])
        if 'exitProfiles' in fresh:fresh['exitProfiles'][key]=after[key].copy()
    if selection['default']:
        check(st['default']!=source['default'] or N.skip_common(st,'')!=N.skip_common(source,''),
              'Выход по умолчанию уже совпадает.')
        fresh=N.with_skip_common(fresh,'',N.skip_common(source,''))
        routes.append(['Выход по умолчанию',destination_label(st,st['default'],''),destination_label(fresh,source['default'],'')])
        fresh['default']=source['default']
    check(len(fresh['nodes'])<=32 and len(fresh['rules'])<=128,'Превышен лимит серверов или выходов.')
    for ref in owners:
        key=source.get('clientExits',{}).get(ref)
        if key is not None:check_binding(fresh,source,key,options,servers)
        fresh=N.with_exit(fresh,ref,key)
        routes.append(bindings[ref])
    # При замене слота явно показываем затронутые прежние назначения.
    affected=[]
    for key in sorted(removed):
        names=[before[p]['name'] if 'exitProfiles' in st else p+'-' for p,v in st['rules'].items() if int(key) in N.gateway_ids(v) and p not in rules]
        if int(key) in N.gateway_ids(st['default']) and not selection['default']:names.append('выход по умолчанию')
        if not names:continue
        check(key in fresh['nodes'],'Сначала измените выходы сервера «'+st['nodes'][key]['name']+'».')
        affected.append(dict(before=server_label(st['nodes'][key]),after=server_label(fresh['nodes'][key]),rules=names))
    # Только имя, страна или параметры SSH сохраняются без применения маршрутов.
    if server_metadata_only(selection,options):N.check_exits(fresh)
    else:N.check_targets(fresh)
    pending=P.pending()
    if pending:
        check(not pending.get('change') and not any((v['ip']==pending['ip'] and not P.parallel(v,'reverse4'))
              or v['name'].lower()==pending['name'].lower() for v in fresh['nodes'].values())
              and pending.get('prefix') not in N.prefix_index(fresh),'Есть совпадение с открытым приглашением. Завершите его или отзовите.')
    check(len(P.occupied_pairs(fresh))==sum(not row.get('imported') for row in fresh['nodes'].values()),
          'Пара портов уже используется на другом подключении.')
    prepared=[]
    for n,cfg,sk,pk,shared in links:
        key=str(n)
        if key not in servers or key in keep:continue
        node=fresh['nodes'][key]
        try:
            if key not in st['nodes']:P.check_slot({'nodes':{}},n,pair=node.get('portPair'))
            c.netparse(node['ip'],{'nodes':{}})
            if node['transport']=='ssh6':c.netparse(node['v6'],{'nodes':{}})
            params=P.ingress(n,node['ip'],node['transport'],node['v6'])
        except (RuntimeError,c.Reject,P.PairError):
            raise P.PairError('Проверьте адреса, маршруты и доступность порта для '+node['name']+'. Можно снять выбор этого сервера.') from None
        params['peerport']=cfg['peerport']
        if 'portPair' in node:params['port']=53200+node['portPair']
        prepared.append((n,params,sk,pk,shared))
    review=dict(servers=changed,routes=routes,affected=affected)
    return fresh,prepared,keep,review
def settings(q,st,c):
    check('0' not in st['nodes'],'Для исходного туннеля awg-link доступен только перенос на новый вход.')
    op=q['op']
    if op=='settings_reset':
        check(q.get('confirm')=='ОЧИСТИТЬ','Для подтверждения введите ОЧИСТИТЬ.')
        check(q.get('pendingId')==(P.view() or {}).get('id'),'Приглашение изменилось. Проверьте список ещё раз.')
        empty=dict(nodes={},routingVersion=2,rules={},default=None,next=1,rev=st['rev'])
        return replace_settings(st,empty,[],set(),reset=True)
    data=read_archive(q)
    try:
        check(data['version']==1 and type(data['time']) is int and 0<data['time']<253402300800,'Неизвестный формат копии.')
        message='Копия от другого входа или другой установки Amnezia. Для переезда используйте перенос на новый сервер.'
        check(global_ip(data['gateway'],4)==P.gateway(),message)
        live=cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'public-key',masked=True)
        check(R.key(data['amnezia'][FILES[3]].strip())==live,message)
        st,prompt,changed_numbers=resolve_live_numbers(st,q)
        if prompt:return prompt
        conflicts=number_conflicts(data,q,st)
        if conflicts:return conflicts
        fresh,links=route_plan(data,st,c,local=True)
    except (KeyError,AttributeError,TypeError,ValueError,IndexError):
        raise P.PairError('В архиве неполные или некорректные настройки MyProxy.') from None
    except RuntimeError:
        raise P.PairError('Проверьте ключи, Amnezia и доступность сетевых маршрутов на входе.') from None
    options=compare_nodes(st,fresh,data['peers'],data.get('ssh'),data.get('outbounds'))
    bindings=binding_options(st,fresh,data) if op=='settings_preview' or isinstance(q.get('selection'),dict) and q['selection'].get('assignments') else {}
    routers={}
    if data.get('keenetic'):
        routers={ref:[name,data['keenetic'][ref]['url'],ref in st.get('keenetic',{})]
                 for name,ref in N.read_peers().values() if ref in data['keenetic']}
    if op=='settings_preview':
        # Из копии возвращаем только доступные назначения текущих клиентов.
        count=sum(line.strip()=='[Peer]' for line in data['amnezia'][FILES[0]].splitlines())
        return dict(origin=P.gateway(),time=data['time'],clients=count,servers=list(options.values()),renumber=changed_numbers,
                    xrayCount=len(data.get('xray',{})),theme=data.get('theme'),keenetic=routers,telegram='telegram' in data,
                    exitProfiles=restored_profiles(st,fresh),sameExits=sorted(same_exits(st,fresh)),assignments=bindings,
                    rules=fresh['rules'],default=fresh['default'],skipCommonRules=fresh.get('skipCommonRules',[]),
                    routing=routing_info(data['routes']),
                    domains=len(fresh['domainRouting']['lists']) if 'domainRouting' in fresh else None)
    selected=q.get('selection')
    check(isinstance(selected,dict) and (selected.get('domains') is True or
          not ('resumeRouting' in selected or 'allowDirect' in selected)),'Выберите списки и правила из копии.')
    resume_routing(selected,data,fresh)
    merged,prepared,keep,review=merge_selection(selected,st,fresh,options,links,c,bindings,routers,renumber=bool(changed_numbers))
    if changed_numbers:review['renumber']=changed_numbers
    # Describe path changes at confirmation, including the other members of
    # a shared subscription. A legacy backup cannot silently clear their path.
    live_groups=None
    unreadable=set()
    for key,owners in path_owners(data).items():
        if not (owners.intersection(selected['servers']) or key.startswith('xray:') and selected.get('xray')):continue
        via=path_for(fresh,key)
        old=default_path(key)
        if not key.startswith('ssh:') or key[4:] in st['nodes']:old=path_for(st,key)
        if key.startswith('import:'):
            if live_groups is None:live_groups=import_members(st,unreadable)
            others=live_groups.get(key,set()).intersection(keep).difference(selected['servers'])
            names=others|owners.intersection(selected['servers'])
            label='Импорт · '+', '.join(merged['nodes'][k]['name'] for k in sorted(names,key=int))
            if (others or unreadable.intersection(keep)) and via=='direct' and old!='direct':
                review.setdefault('connections',[]).append([label,'Останется текущая загрузка · '+path_label(st,old)])
                continue
        elif key.startswith('xray:'):label='Xray · '+data['xray'][key[5:]]['name']
        else:label='SSH · '+merged['nodes'][key[4:]]['name']
        if isinstance(via,list):
            for n in via:
                k=str(n)
                check(k in merged['nodes'] and (k in selected['servers'] or options[k]['action'] in ('same','metadata','access')),
                      'Для подключения выберите также сервер «'+fresh['nodes'][k]['name']+'» из копии.')
        before=path_label(st,old,ssh=key.startswith('ssh:'))
        after=path_label(merged,via,ssh=key.startswith('ssh:'))
        if old!=via or before!=after:
            review.setdefault('connections',[]).append([label,before+' → '+after])
        set_path(merged,key,via)
    if selected.get('telegram'):
        check('telegram' in data,'В этой копии нет настроек Telegram.')
        for field in ('watch','via'):
            for n in data['telegram'][field] or []:
                key=str(n)
                check(key in merged['nodes'] and (key in selected['servers'] or options[key]['action'] in ('same','metadata','access')),
                      'Для Telegram выберите также сервер «'+fresh['nodes'][key]['name']+'» из копии.')
        review['telegram']=True
    if selected.get('keenetic'):
        review['keenetic']=[routers[ref] for ref in selected['keenetic']]
    if selected.get('domains') and merged.get('domainRouting')!=st.get('domainRouting'):
        for record in merged.get('keenetic',{}).values():
            if record.get('sync',{}).get('auto'):
                record['sync']['hold']=True
                review['keeneticHold']=True
    if selected.get('theme'):
        check('theme' in data,'В этой копии нет темы панели.')
        review['theme']=data['theme']
    if selected.get('xray'):
        check(data.get('xray'),'В копии нет подписок Xray.')
        review['xrayCount']=len(data['xray'])
    # Sign what was actually reviewed. A different selection, file or revision
    # requires a fresh confirmation. Neither secrets nor the file are cached.
    stamp=json.dumps([st['rev'],hashlib.sha256(q['archive'].encode()).hexdigest(),q.get('numberChoices'),q.get('liveChoices'),selected,review],sort_keys=True)
    token=hmac.new(PREVIEW_KEY,stamp.encode(),'sha256').hexdigest()
    if op=='settings_plan':return dict(review,token=token)
    check(op=='settings_restore' and q.get('confirm') is True,'Подтвердите восстановление выбранных настроек.')
    check(isinstance(q.get('token'),str) and hmac.compare_digest(token.encode(),q['token'].encode()),
          'Копия или выбор изменились. Проверьте выбранные настройки заново.')
    # Профиль записывает сама панель. Для одной темы не трогаем маршруты и их ревизию.
    if review.get('themeOnly'):return dict(ok=True,themeOnly=True,theme=review['theme'])
    if selected.get('resumeRouting'):ensure_router()
    if selected.get('keenetic'):restore_keenetic(data,merged,set(selected['keenetic']))
    if selected.get('telegram'):store_telegram(merged,data['telegram'],restoring=True)
    if selected.get('xray'):restore_xray(data,merged)
    restore_ssh(data,merged,selected['servers'])
    restore_outbounds(data,merged,selected['servers'])
    if review.get('numbersOnly') or review.get('telegramOnly') or review.get('keeneticOnly') or server_metadata_only(selected,options):
        merged['rev']+=1
        N.save(merged)
        result=dict(ok=True)
    else:result=replace_settings(st,merged,prepared,keep)
    if 'theme' in review:result['theme']=review['theme']
    return result
def transfer(q,st,c):
    if q['op'] in ('settings_preview','settings_plan','settings_restore','settings_reset'):return settings(q,st,c)
    if q['op']=='export':
        fmt=archive_format(q)
        x=serial(st)
        if 'theme' in q:
            check(valid_theme(q['theme']),'Неизвестная тема панели.')
            x['theme']=q['theme']
        address,port,count=conf_info(x['amnezia'])
        archive=plain_copy(x) if fmt=='json' else seal(x,q['phrase'])
        return dict(archive=archive,format=fmt,routing=routing_info(x['routes']),clients=count,port=N.OUTSIDE or port,
                    sshCount=len(x.get('ssh',{})),keeneticCount=len(x.get('keenetic',{})),telegram='telegram' in x)
    data=read_archive(q)
    if q['op'] in ('clients_preview','clients_restore'):return restore_clients(q,data,st)
    try:conflicts=number_conflicts(data,q)
    except (KeyError,AttributeError,TypeError,ValueError,IndexError):
        raise P.PairError('Проверьте записи серверов и привязки в копии.') from None
    if conflicts:return conflicts
    summary,links,previous,files,fresh=plan(data,st,c)
    if q['op']=='preview':
        profiles=profile_choices(profile_parts(files)[1])
        for row in profiles:
            if row['id'] in data.get('keenetic',{}):row['keenetic']=data['keenetic'][row['id']]['url']
        return dict(summary,profiles=profiles,token=profile_token(q,previous))
    check(q['op']=='restore' and q.get('confirm')==P.gateway(),'Введите IPv4 нового входа.')
    verify_profile_token(q,previous)
    files=subset(files,q.get('clients'))
    # При переезде переносим только выбранных владельцев.
    fresh.pop('clientExits',None)
    fresh=with_client_state(fresh,data,q['clients'])
    resume_routing(q,data,fresh)
    keep=q.get('keepPort') is True
    if keep:
        check(summary['canKeep'],'Старый порт недоступен. Снимите галочку сохранения порта или проверьте копию заново.')
        fresh.setdefault('endpoint',{})['port']=summary['oldport']
        summary['port']=summary['oldport']
    summary['clients']=len(q['clients'])
    pid,ns,paths,inside=N.namespace()
    check(inside==conf_info(files)[1],'Проверьте порт в Amnezia.')
    if N.domain_enabled(fresh):ensure_router()
    restore_xray(data,fresh)
    restore_ssh(data,fresh,data.get('ssh',{}))
    restore_outbounds(data,fresh,data.get('outbounds',{}))
    if 'telegram' in data:
        item=copy.deepcopy(data['telegram'])
        # Only the original awg-link can move to another slot during migration.
        if '0' in data['routes']['nodes']:
            new,=set(fresh['nodes'])-set(data['routes']['nodes'])
            for field in ('watch','via'):
                if item[field] is not None:item[field]=[n or int(new) for n in item[field]]
        store_telegram(fresh,item,restoring=True)
    N.nft(N.host_block(paths,inside))
    N.nft(N.classifier({}),ns)
    made=[];changed=False;forwarded=False
    try:
        for pair in links:
            made.append(pair[0])
            P.configure(*pair)
            if not N.exit_off(fresh,pair[0]):P.start(pair[0])
        check(live_files()==previous,'Список клиентов изменился. Проверьте копию заново.')
        changed=True
        write_files(files)
        check(live_files()==files,'Не все файлы восстановились.')
        if keep:
            I.set_port(summary['oldport'])
            forwarded=True
        made.extend(int(key) for key in data.get('outbounds',{}))
        c.update(fresh)
    except Exception:
        if forwarded:I.set_port(N.OUTSIDE)
        if changed:write_files(previous)
        for n in reversed(made):
            try:
                N.detach(n,ns)
                if str(n) not in data.get('outbounds',{}):P.clear(n)
            except Exception:pass
        N.apply(st)
        raise P.PairError('Не удалось завершить перенос. Проверьте службы и состояние нового входа.')
    return summary

# The Amnezia application is another writer. Always read its current files,
# use its clientId and /32 peer format, and compare both files before saving.
CLIENT_OPS=('client_add','client_rename','client_pause','client_resume','client_delete','client_prepare','client_rotate','client_issued')
AWG_FIELDS='Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4 I1 I2 I3 I4 I5 HeaderProtectionKey ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime KeepaliveTimeout MaxHandshakeAttempts RandomTrailers DisableCookies'.split()

def valid_entry(value):
    if not isinstance(value,str) or len(value)>226:return False
    host,_,port=value.rpartition(':')
    if not re.fullmatch('[1-9][0-9]{0,4}',port) or int(port)>65535:return False
    try:return str(ip.IPv4Address(host))==host
    except ValueError:
        try:return I.domain_name(host)==host
        except I.Stop:return False

def with_entry(st,ref,value):
    # A profile's Endpoint is a snapshot, not the current VPN preference or
    # the peer's observed remote address. Never store any client key here.
    entries=dict(st.get('clientEntries',{}))
    if value is None:entries.pop(ref,None)
    else:entries[ref]=value
    return dict(st,clientEntries=entries)

def with_client_state(st,data,selected):
    paused=data.get('routes',{}).get('paused',[])
    check(type(paused) is list and all(valid_ref(x) for x in paused),'Повреждён список приостановленных клиентов.')
    refs=set(st.get('paused',()))|set(paused).intersection(selected)
    if refs:st=dict(st,paused=sorted(refs))
    pins=data.get('routes',{}).get('clientExits',{})
    if pins or st.get('clientExits'):
        selected=set(selected)
        kept={ref:k for ref,k in st.get('clientExits',{}).items() if ref not in selected}
        kept.update({ref:k for ref,k in pins.items() if ref in selected})
        st=dict(st,clientExits=kept)
        N.check_exits(st)
    saved=data.get('routes',{}).get('clientEntries',{})
    check(isinstance(saved,dict),'Повреждены адреса входа в копии.')
    labels={ref:saved[ref] for ref in selected if ref in saved}
    check(all(valid_ref(k) and valid_entry(v) for k,v in labels.items()),'Проверьте адреса входа выбранных клиентов в копии.')
    if labels or st.get('clientEntries'):
        entries=dict(st.get('clientEntries',{}))
        for ref in selected:entries.pop(ref,None)
        st=dict(st,clientEntries={**entries,**labels})
    if data.get('keenetic') or st.get('keenetic'):
        # A peer removed outside the panel may have left an old credential.
        # Returning a client restores only the access shown in the preview.
        selected=set(selected)
        others={ref:item for ref,item in st.get('keenetic',{}).items() if ref not in selected}
        st=dict(st,keenetic=others)
        restore_keenetic(data,st,selected)
        if not st['keenetic']:st.pop('keenetic')
    return st

def valid_ref(s):
    return isinstance(s,str) and re.fullmatch('[0-9a-f]{24}',s)

def client_name(name,items):
    check(isinstance(name,str) and 1<=len(name.strip())<=64 and
          re.fullmatch(r'[\w .@()+\[\]-]+',name.strip()) and any(c.isalnum() for c in name),
          'Укажите имя до 64 символов. Можно использовать буквы, цифры, пробелы, дефис и точку.')
    name=name.strip()
    check(all(name.casefold()!=v['name'].casefold() for v in items.values()),'Такое имя уже есть в Amnezia.')
    return name

def free_ip(net,items):
    taken={ip.IPv4Address(v['address']) for v in items.values()}|{net.ip}
    for addr in net.network.hosts():
        if addr not in taken and int(addr)%256 not in (0,255):return str(addr)
    raise P.PairError('В сети Amnezia нет свободных адресов.')

def protocol(head):
    # Amnezia saves its client-only I1–I5 values as comments in awg0.conf.
    params={}
    for line in head.splitlines():
        key,sep,value=line.strip().partition('=')
        key=key.strip()
        if re.fullmatch(r'#\s*I[1-5]',key):key=key[-2:]
        if not sep or key not in AWG_FIELDS or not value.strip():continue
        value=value.strip()
        check(key not in params and re.fullmatch(r'[ -~]{1,4096}',value) and
              not any(t in value for t in '#;[]') and ('=' not in value or key=='HeaderProtectionKey'),
              'Проверьте параметры AmneziaWG на сервере.')
        params[key]=value
    if any(params.get(k,'').lower() not in ('','false','0','off') for k in AWG_FIELDS[16:]):version='3.1'
    elif 'S3' in params or 'S4' in params or any('-' in params.get('H'+n,'') for n in '1234'):version='2'
    elif any(k.startswith('I') for k in params):version='1.5'
    else:version=''
    return params,version

def admin_template(st):
    """Only the selected Amnezia container, without a client, SSH secret or server private key."""
    endpoint=I.endpoint(st)
    check(endpoint['ready'],'Проверьте порт VPN в настройках подключения.')
    check(N.CT in ('amnezia-awg','amnezia-awg2'),'Полный доступ поддерживается только для штатного контейнера AmneziaWG.')
    # Do not load the clients table, server key files, PSK or peer sections.
    header=cmd('docker','exec',N.CT,'awk',
               r'/^[ \t]*\[Peer\]/{exit} !/^[ \t]*PrivateKey[ \t]*=/{print}',destination(FILES[0]),
               timeout=5,masked=True)
    values=fields(header)
    check(header.strip().startswith('[Interface]') and values.get('ListenPort')==str(N.INSIDE) and
          cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'listen-port',timeout=5,masked=True)==str(N.INSIDE),
          'Настройки AmneziaWG изменились. Проверьте активный контейнер и порт.')
    try:net=ip.IPv4Interface(values['Address'])
    except (ValueError,KeyError):raise P.PairError('Проверьте адрес сети AmneziaWG.') from None
    params,version=protocol(header)
    awg=dict(params,port=str(endpoint['port']),transport_proto='udp',subnet_address=str(net.ip),
             subnet_cidr=str(net.network.prefixlen))
    if version:awg['protocol_version']=version
    return dict(hostName=endpoint['ip'],container=N.CT,awg=awg)

def encode_profile(name,net,addr,head,files,host,port):
    def b64(value):return base64.b64encode(value).decode()
    def url(value):return base64.urlsafe_b64encode(value).rstrip(b'=').decode()
    def pack(obj):return json.dumps(obj,ensure_ascii=False,separators=(',',':'))
    params,version=protocol(head)
    container='amnezia-awg2' if N.CT=='amnezia-awg2' or (N.CT!='amnezia-awg' and version in ('2','3.1')) else 'amnezia-awg'
    server=R.key(files[FILES[3]].strip())
    psk=R.key(files[FILES[4]].strip())
    check(public_key(files[FILES[2]].strip())==server==cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'public-key',masked=True),
          'Ключ активного сервера отличается от файла Amnezia. Обновите данные.')
    for value in (server,psk):
        check(b64(base64.b64decode(value))==value and any(base64.b64decode(value)),'Проверьте ключи Amnezia.')
    sk=X25519PrivateKey.generate()
    private=b64(sk.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
    public=b64(sk.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
    keep='25-35' if version=='3.1' else '25'
    dns1,dns2='1.1.1.1','1.0.0.1'
    allowed=['0.0.0.0/0','::/0']
    conf='\n'.join(['[Interface]',f'Address = {addr}/32',f'DNS = {dns1}, {dns2}',f'PrivateKey = {private}',
                    *(k+' = '+params[k] for k in AWG_FIELDS if k in params),'','[Peer]',f'PublicKey = {server}',
                    f'PresharedKey = {psk}','AllowedIPs = '+', '.join(allowed),f'Endpoint = {host}:{port}',
                    'PersistentKeepalive = '+keep,''])
    client=dict(params,config=conf,hostName=host,port=port,client_ip=addr,client_priv_key=private,
                client_pub_key=public,server_pub_key=server,psk_key=psk,clientId=public,
                allowed_ips=allowed,persistent_keep_alive=keep,mtu='1376')
    awg=dict(params,port=str(port),transport_proto='udp',subnet_address=str(net.ip),
             subnet_cidr=str(net.network.prefixlen),last_config=pack(client))
    if version:awg['protocol_version']=version
    raw=pack(dict(format_version=1,description=name,hostName=host,dns1=dns1,dns2=dns2,
                  defaultContainer=container,containers=[dict(container=container,awg=awg)])).encode()
    # qCompress + QDataStream(qint16 magic, quint8 count/index, QByteArray).
    payload=struct.pack('>I',len(raw))+zlib.compress(raw,8)
    parts=[payload[i:i+850] for i in range(0,len(payload),850)]
    qr=[url(struct.pack('>hBBI',1984,len(parts),i,len(part))+part) for i,part in enumerate(parts)]
    guest=dict(name=name,ref=N._ref(public),address=addr,endpoint=f'{host}:{port}',vpn='vpn://'+url(payload),conf=conf,qr=qr)
    block=f'[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\nAllowedIPs = {addr}/32\n\n'
    created=time.strftime('%a %b %e %H:%M:%S %Y').replace('  ',' ')
    row=dict(clientId=public,userData=dict(clientName=name,creationDate=created))
    return guest,dict(name=name,address=addr,row=row,block=block,key=public)

def rotation_token(st,current,ref,public,until,entry):
    # Only a short-lived proof and the new PUBLIC key come back from the browser.
    payload=json.dumps([st['rev'],ref,public,until,entry,current],sort_keys=True).encode()
    return hmac.new(PREVIEW_KEY,b'rotate:'+payload,'sha256').hexdigest()

def rotate_profile(q,st,current,items,head,ref):
    target=items[ref]
    endpoint=I.endpoint(st)
    check(endpoint['ready'],'Проверьте порт VPN перед заменой ключа.')
    entry=f"{endpoint['host']}:{endpoint['port']}"
    if q['op']=='client_prepare':
        net=ip.IPv4Interface(fields(head)['Address'])
        guest,v=encode_profile(target['name'],net,target['address'],head,current,endpoint['host'],endpoint['port'])
        until=int(time.time())+600
        public=v['key']
        guest['replacement']=dict(until=until,public=public,token=rotation_token(st,current,ref,public,until,entry))
        return guest
    public=q.get('public');until=q.get('until');token=q.get('token')
    check(q.get('confirm')==target['name'],'Для замены ключа введите имя клиента.')
    check(type(until) is int and time.time()<until and isinstance(public,str) and len(public)==44 and
          isinstance(token,str) and hmac.compare_digest(token.encode(),rotation_token(st,current,ref,public,until,entry).encode()),
          'Срок подтверждения истёк или данные изменились. Не используйте этот файл. Подготовьте новый ключ ещё раз.')
    check(N._ref(public) not in items,'Такой клиент уже есть.')
    psk=R.key(current[FILES[4]].strip())
    block=f"[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\nAllowedIPs = {target['address']}/32\n\n"
    return edit_profile(st,current,items,head,ref,None,dict(target,key=public,block=block,entry=entry))

def edit_profile(st,current,items,head,ref,new_name,replacement=None):
    N.check_targets(st)
    target=items[ref]
    expected={v['key']:v['address'] for v in items.values()}
    key=target['key']
    rows=json.loads(current[FILES[1]])
    result=current.copy()
    fresh=dict(st,rev=st['rev']+1)
    if new_name is None:
        fresh=with_entry(fresh,ref,None)
        if ref in st.get('keenetic',{}):
            fresh['keenetic']=dict(st['keenetic'])
            del fresh['keenetic'][ref]
            if replacement:
                restore_router(fresh,N._ref(replacement['key']),router_access(st,ref),st['keenetic'][ref].get('sync'))
            if not fresh['keenetic']:fresh.pop('keenetic')
        if ref in st.get('clientExits',{}):
            fresh=N.with_exit(fresh,ref,None)
            if replacement:fresh=N.with_exit(fresh,N._ref(replacement['key']),st['clientExits'][ref])
        peers=[v for k,v in items.items() if k!=ref]
        if replacement:
            new_ref=N._ref(replacement['key'])
            fresh=with_entry(fresh,new_ref,replacement['entry'])
            links=open_xray(st)
            if any(v.get('client')==ref for v in links.values()):
                for v in links.values():
                    if v.get('client')==ref:v['client']=new_ref
                save_xray(fresh,links)
            peers.append(replacement)
            for row in rows:
                if row['clientId']==key:row['clientId']=replacement['key']
        else:rows=[row for row in rows if row['clientId']!=key]
        if 'domainRouting' in st:
            rules=st['domainRouting']['rules']
            fresh['domainRouting']=dict(st['domainRouting'],rules=[
                dict(r,client=N._ref(replacement['key'])) if r['client']==ref else r
                for r in rules if replacement or r['client']!=ref])
        result[FILES[0]]=ordered(head,peers)
        if ref in st.get('paused',[]):
            fresh['paused']=[k for k in st['paused'] if k!=ref]
            if replacement:fresh['paused'].append(N._ref(replacement['key']))
    else:
        for row in rows:
            if row['clientId']==key:row['userData']['clientName']=new_name
    result[FILES[1]]=json.dumps(rows,ensure_ascii=False)
    after={v['key']:v['address'] for v in profile_parts(result)[1].values()}
    check(runtime_profiles()==expected and live_files()==current,'Список Amnezia изменился. Обновите данные.')
    written=[]
    try:
        # While the files and the live interface disagree, fail closed for this IP.
        N.apply(dict(st,paused=[*st.get('paused',()),ref]))
        for name in FILES[:2]:
            if current[name]==result[name]:continue
            write_client_file(name,current[name],result[name])
            written.append(name)
        if new_name is None:
            check(runtime_profiles()==expected,'Изменился список подключений.')
            cmd('docker','exec',N.CT,'awg','set',N.AWGIF,'peer',key,'remove',masked=True)
            if replacement:admit(replacement['block'])
        check(runtime_profiles()==after and live_files()==result,'Список клиентов изменился.')
        N.apply(fresh)
        N.save(fresh)
    except Exception:
        try:
            for name in reversed(written):write_client_file(name,result[name],current[name])
            if new_name is None and live_files()==current:
                if replacement and runtime_profiles()==after:
                    cmd('docker','exec',N.CT,'awg','set',N.AWGIF,'peer',replacement['key'],'remove',masked=True)
                if runtime_profiles()=={k:a for k,a in expected.items() if k!=key}:admit(target['block'])
            N.apply(N.runtime_routes(st))
            if runtime_profiles()!=expected or live_files()!=current:raise RuntimeError()
        except Exception:raise P.PairError('Список изменился во время операции. Проверьте клиента в Amnezia.') from None
        raise P.PairError('Изменения отменены. Прежний список клиентов сохранён.') from None
    if new_name is None:
        N.usage.rekey(ref,new_ref if replacement else None)
    return dict(ok=True)

def manage_client(q,st,c):
    op=q['op']
    if op=='client_issued':
        # The old file and the rewritten one stay in the browser. Accept only
        # the endpoint already configured for this revision, never an arbitrary label.
        ref=q.get('ref')
        peers=N.read_peers()
        check(valid_ref(ref) and isinstance(q.get('address'),str) and
              peers.get(q['address'])==(q.get('previous'),ref),'Клиент изменился. Обновите данные.')
        prefs=I.endpoint(st)
        entry=f"{prefs['host']}:{prefs['port']}"
        check(prefs['ready'] and q.get('endpoint')==entry,'Адрес входа изменился. Подготовьте конфиг заново.')
        if st.get('clientEntries',{}).get(ref)!=entry:
            # Serialized by the controller lock. This annotation does not
            # change the routing revision or cause a firewall refresh.
            N.save(with_entry(st,ref,entry))
        return dict(ok=True)
    current=live_files()
    head,items=profile_parts(current)
    if op=='client_add':
        name=client_name(q.get('name'),items)
        net=ip.IPv4Interface(fields(head)['Address'])
        address=free_ip(net,items)
        endpoint=I.endpoint()
        check(endpoint['ready'],'Проверьте внешний порт в настройках подключения.')
        guest,v=encode_profile(name,net,address,head,current,endpoint['host'],endpoint['port'])
        ref=N._ref(v['key'])
        fresh=N.with_exit(st,ref,q.get('exitId'))
        append_profiles(with_entry(fresh,ref,guest['endpoint']),current,items,[v])
        return guest
    ref=q.get('ref')
    check(valid_ref(ref) and ref in items and q.get('address')==items[ref]['address'] and
          q.get('previous')==items[ref]['name'] and items[ref]['row'],'Клиент изменился в Amnezia. Обновите данные.')
    if op in ('client_prepare','client_rotate'):return rotate_profile(q,st,current,items,head,ref)
    if op in ('client_pause','client_resume'):
        paused=set(st.get('paused',()))
        check((ref in paused)==(op=='client_resume'),'Состояние клиента изменилось.')
        check(runtime_profiles().get(items[ref]['key'])==items[ref]['address'] and live_files()==current,
              'Список Amnezia изменился. Обновите данные.')
        if op=='client_pause':paused.add(ref)
        else:paused.remove(ref)
        c.update(dict(st,paused=sorted(paused)))
        return dict(ok=True)
    if op=='client_rename':
        return edit_profile(st,current,items,head,ref,client_name(q.get('name'),items))
    check(op=='client_delete' and q.get('confirm')==items[ref]['name'],'Для удаления введите имя клиента.')
    return edit_profile(st,current,items,head,ref,None)
