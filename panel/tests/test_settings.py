"""Offline settings test. Temporary keys, real archive format, no system commands."""
import base64,copy,json,os,secrets,sys,tempfile,time
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import control as C, network as N, reverse as P, transfer as T

def key():
    return base64.b64encode(os.urandom(32)).decode()
def public(sk):
    pub=X25519PrivateKey.from_private_bytes(base64.b64decode(sk)).public_key()
    return base64.b64encode(pub.public_bytes(Encoding.Raw,PublicFormat.Raw)).decode()
def refused(fn,*args,**kwargs):
    try:fn(*args,**kwargs)
    except (C.Reject,P.PairError) as exc:return str(exc)
    raise AssertionError('Expected rejection')
def choice(servers=(),rules=(),default=False):
    return dict(servers=list(servers),rules=list(rules),default=default)
def profile_lab(current):
    """Emulate only the fixed local file and peer operations used by append_profiles."""
    def profiles():
        return {v['key']:v['address'] for v in T.profile_parts(current[0])[1].values()}
    runtime=profiles()
    def docker(*args,**kw):
        assert args[:2]==('docker','exec')
        if args[-1]=='public-key':return current[0][T.FILES[3]].strip()
        if args[-1]=='allowed-ips':return '\n'.join(k+'\t'+a+'/32' for k,a in runtime.items())
        if args[-1]=='remove':
            assert args[-3]=='peer'
            del runtime[args[-2]]
            return
        assert args[2]=='-i' and 'awg addconf' in args[-3] and '[Interface]' not in kw['data']
        for key,addr in profiles().items():
            if key not in runtime:
                assert key in kw['data']
                runtime[key]=addr
    def write(name,previous,updated):
        assert name in T.FILES[:2] and previous==current[0][name]
        current[0][name]=updated
    T.cmd=docker;T.write_client_file=write
    return runtime
def fixture(root):
    N.ROOT=root;N.CONF=root/'routes.json';N.LEG=root/'legacy'
    N.CT='test-awg';N.AWGIF='awg3'
    N.put(root/'gateway','8.8.8.8')
    C.U.running=lambda:False
    C.netparse=lambda value,st:value
    N.R.route=lambda family,addr:('eth0',P.gateway() if family=='-4' else '2606:4700:4700::1001')
    T.public_key=public
    P.check_slot=lambda st,n,**kwargs:None
    events=[]
    N.namespace=lambda:(123,['vpn'],[['test','172.16.0.2']],50501)
    N.detach=lambda n,ns:events.append(('detach',n))
    N.attach=lambda n,*a:events.append(('attach',n))
    P.start=lambda n:events.append(('start',n))
    N.nft=lambda rules,ns=(),check=False:events.append(('check' if check else 'vpn' if ns else 'host',rules))
    N.cmd=lambda *a,**kw:None
    names=['IL-A','CZ-A','Tablet','ZZ-Test']
    clients={'10.8.1.'+str(i):(name,'test') for i,name in enumerate(names,1)}
    N.read_peers=lambda:clients.copy()
    sk=key();pub=public(sk)
    conf=f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {sk}\n'
    rows=[]
    for addr,(name,_) in clients.items():
        pk=public(key())
        conf+=f'[Peer]\nPublicKey = {pk}\nAllowedIPs = {addr}/32\n'
        rows.append(dict(clientId=pk,userData=dict(clientName=name)))
    files=dict(zip(T.FILES,[conf,json.dumps(rows),sk,pub+'\n',key()]))
    T.live_files=lambda:copy.deepcopy(files)
    def read_public(*args,**kwargs):
        assert args==('docker','exec',N.CT,'awg','show',N.AWGIF,'public-key')
        return pub
    T.cmd=read_public
    def no_write(*a,**kw):raise AssertionError('Amnezia profiles must be untouched')
    T.write_files=no_write
    st=dict(nodes={},active={'IL':1,'CZ':3},rules={'IL':'IL','CZ':'CZ','WORK':'CZ'},default='IL',rev=7,next=5)
    for n,code,addr,mode in [(1,'IL','1.1.1.1','ssh6'),(3,'CZ','9.9.9.9','reverse4'),(4,'IL','8.8.4.4','reverse4')]:
        v6='2606:4700:4700::1111' if mode=='ssh6' else None
        cfg=P.ingress(n,addr,mode,v6)
        sk=key();pk=public(key())
        P.configure(n,cfg,sk,pk,P.shared())
        row=dict(name=code+'-0'+str(n),ip=addr,code=code,transport=mode,v6=v6,ownerKey=P.fingerprint(public(sk)),
                 builtIn=False,externalPort=54000+n)
        if not v6:row['fingerprint']=P.fingerprint(pk)
        st['nodes'][str(n)]=row
    st=N.server_routes(st)
    N.save(st)
    return st,events,clients,files

def main(root,plain=False):
    original,events,clients,files=fixture(root)
    phrase=secrets.token_urlsafe(24)
    raw=T.serial(original)
    args=dict(format='json') if plain else dict(phrase=phrase)
    archive=C.run(dict(op='export',rev=7,theme='dark',**args))['archive']
    assert T.read_archive(dict(archive=archive,**args))['theme']=='dark'
    if plain:
        assert json.loads(archive)['routes']==dict(original,clientExits={}) and phrase not in archive
        assert json.loads(archive)['overview']['Тема панели']=='Тёмная'
        for invalid in ('auto','',False,{},[],None):
            doc=json.loads(archive)
            doc.pop('sha256')
            doc['theme']=invalid
            doc['sha256']=T.snapshot_hash(doc)
            refused(T.unpack,json.dumps(doc))
        refused(T.read_archive,dict(archive=archive,phrase=phrase))
        refused(T.read_archive,dict(archive=archive.replace('IL-01','IL-03'),**args))
        refused(T.read_archive,dict(archive='{"time":0,'+archive[1:],**args))
    clients['10.8.1.5']=('CZ-New','test')
    live=copy.deepcopy(clients)
    T.live_files=lambda:(_ for _ in ()).throw(AssertionError('Do not read client profiles'))
    def call(op='settings_preview',**kwargs):
        q=dict(op=op,archive=archive,rev=N.settings()['rev'],**args)
        q.update(kwargs)
        return C.run(q)
    def plan(sel):return call('settings_plan',selection=sel)
    def restore(sel,review):
        return call('settings_restore',selection=sel,confirm=True,token=review['token'])
    def apply(sel):
        review=plan(sel)
        restore(sel,review)
        assert not T.journal().exists()
        return review
    def reset(**kw):
        params=dict(op='settings_reset',confirm='ОЧИСТИТЬ',rev=N.settings()['rev'])
        params.update(kw)
        return C.run(params)
    info=call()
    assert info['clients']==4 and len(clients)==5
    assert info['theme']=='dark'
    theme=dict(choice(),theme=True)
    legacy=T.plain_copy(raw) if plain else T.seal(raw,phrase)
    assert call(archive=legacy).get('theme') is None
    refused(call,'settings_plan',archive=legacy,selection=theme)
    for invalid in (1,'dark',None):refused(plan,dict(choice(),theme=invalid))
    review=plan(theme)
    assert review['theme']=='dark' and review['themeOnly'] is True
    with patch.object(N,'save',side_effect=AssertionError('Запись маршрутов')),patch.object(N,'apply',side_effect=AssertionError('Смена маршрутов')):
        assert restore(theme,review)==dict(ok=True,themeOnly=True,theme='dark')
    assert not events and N.settings()==original and not T.journal().exists()
    print('PASS восстановление только темы, старые копии и проверка выбора', 'JSON' if plain else 'mpbackup')
    assert all(node['action']=='same' for node in info['servers'])
    assert not any(v in json.dumps(info) for v in [files[T.FILES[2]],'clientsTable',raw['peers']['1']['sk']])
    refused(call,phrase='bad'+phrase)
    refused(call,archive=archive[:-8]+'AAAA')
    refused(call,archive=T.seal(dict(raw,gateway='1.0.0.1'),phrase))
    wrong=copy.deepcopy(raw);wrong['amnezia'][T.FILES[3]]=key()
    refused(call,archive=T.seal(wrong,phrase))
    bad=copy.deepcopy(raw);bad['routes']['nodes']['0']=bad['routes']['nodes'].pop('1')
    bad['peers']['0']=bad['peers'].pop('1')
    refused(call,archive=T.seal(bad,phrase))
    refused(reset,confirm='yes');refused(reset,rev=6)
    P.store(dict(name='pending',code='DE',ip='8.8.4.7',id='join',until=int(time.time()+600)))
    refused(reset)
    assert not events and N.settings()==original
    reset(pendingId='join')
    assert not P.pending() and not T.journal().exists()
    assert N.settings()==dict(nodes={},rules={},default=None,routingVersion=2,next=1,rev=8)
    assert events[0][0]=='host' and events[1]==('vpn',N.classifier({})) and events[2][0]=='detach'
    assert all(not N.path(i).exists() for i in (1,3,4))
    assert not any(N.assignments(N.settings(),clients).values())
    assert all(node['action']=='add' for node in call()['servers'])
    print('PASS archive, identity, tampering, stale forms, explicit reset, invitation, guard before teardown')
    events.clear()
    assert 'CZ-03' in refused(plan,choice(rules=['CZ']))
    for bad in [choice(),choice(['0']),choice(['1','1']),choice(['1'],['NO']),choice(['3'],[],True)]:
        refused(plan,bad)
    first=choice(['3'],['CZ'])
    review=plan(first)
    assert 'theme' not in review
    refused(restore,dict(first,theme=True),review)
    refused(call,'settings_restore',selection=first,token=review['token'])
    refused(restore,choice(['3'],['WORK']),review)
    refused(call,'settings_restore',selection=first,confirm=True,token=review['token'],archive=T.seal(raw,phrase))
    assert not events
    with patch.object(P,'start',side_effect=RuntimeError('offline')):refused(restore,first,review)
    assert not T.journal().exists() and not N.path(3).exists() and N.settings()['rev']==8
    assert 'theme' not in restore(first,review)
    state=N.settings()
    assert state['rules']=={'CZ':'3'} and N.gateways(state)=={3} and state['default'] is None
    assert set(state['nodes'])=={'3'} and 'Endpoint' not in (N.path(3)/'link.conf').read_text()
    assert N.assignments(state,clients)['10.8.1.5']==3
    assert N.assignments(state,clients)['10.8.1.4'] is None
    state['rules'].update(IL='3',KEEPME='3');N.save(state)
    before=(N.path(3)/'link.conf').read_bytes()
    events.clear()
    apply(choice(['1']))
    assert N.settings()['rules']['IL']=='3' and ('detach',3) not in events
    assert before==(N.path(3)/'link.conf').read_bytes()
    events.clear()
    with patch.object(P,'ingress',side_effect=AssertionError('Unselected exit')):
        review=apply(choice(rules=['IL'],default=True))
    assert len(review['routes'])==2 and N.settings()['rules']=={'KEEPME':'3','IL':'1','CZ':'3'}
    assert N.settings()['default']=='1' and not any(e[0] in ('start','detach') for e in events)
    restored=N.assignments(N.settings(),clients)
    assert restored['10.8.1.4']==restored['10.8.1.3']==1
    print('PASS selective merge, missing dependency, plan binding, partial startup failure, independent default and prefix')
    state=N.settings()
    state['nodes']['1'].update(name='Another',code='RU')
    N.save(state)
    assert next(v for v in call()['servers'] if v['key']=='1')['action']=='metadata'
    events.clear()
    apply(choice(['1']))
    assert N.settings()['nodes']['1']['name']=='IL-01' and N.settings()['nodes']['1']['code']=='IL'
    assert not events and N.settings()['rules']==state['rules']
    state=N.settings()
    state['nodes']['1'].update(name='Another',ip='1.1.1.2')
    N.save(state)
    previous=(N.path(1)/'link.conf').read_bytes()
    assert next(v for v in call()['servers'] if v['key']=='1')['action']=='replace'
    replace=choice(['1']);review=plan(replace)
    assert review['servers'][0]['replaced']==['Another (1.1.1.2)']
    assert 'IL-' in review['affected'][0]['rules'] and 'выход по умолчанию' in review['affected'][0]['rules']
    with patch.object(P,'start',side_effect=[RuntimeError('failed'),None]):
        refused(restore,replace,review)
    assert N.settings()==state and (N.path(1)/'link.conf').read_bytes()==previous and not T.journal().exists()
    with patch.object(P,'start',side_effect=KeyboardInterrupt):
        try:restore(replace,review)
        except KeyboardInterrupt:pass
        else:raise AssertionError('interruption expected')
    assert T.journal().exists() and T.journal().stat().st_mode & 0o777==0o600
    refused(reset)
    T.recover(N.settings())
    assert not T.journal().exists() and N.settings()==state and (N.path(1)/'link.conf').read_bytes()==previous
    restore(replace,review)
    apply(choice(['4']))
    state=N.settings();state['rules']['IL']='4';state['default']='4';N.save(state)
    switch=apply(choice(rules=['IL'],default=True))
    assert len(switch['routes'])==2 and N.settings()['rules']['IL']==N.settings()['default']=='1'
    assert 'KEEPME' in N.settings()['rules'] and 'WORK' not in N.settings()['rules']
    assert '4' in N.settings()['nodes']
    reset()
    apply(choice(['1','3','4'],['WORK','IL','CZ'],True))
    after=N.settings()
    assert {**after,'rev':7}==original and T.link_keys(after)==raw['peers']
    assert clients==live and not T.journal().exists()
    print('PASS explicit replacement, affected prefixes, rollback, restart recovery, both transports, full round trip, live clients preserved')
    # Only the separate full migration may replace profiles, on a clean ingress.
    reset()
    N.put(root/'gateway','1.0.0.1')
    current=[copy.deepcopy(files)]
    T.live_files=lambda:copy.deepcopy(current[0])
    T.write_files=lambda value:current.__setitem__(0,copy.deepcopy(value))
    P.candidates=lambda st:list(range(1,221))
    assert 'уже есть клиенты' in refused(call,'preview')
    assert current[0]==files
    newkey=key()
    current[0]=dict(zip(T.FILES,[
        f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {newkey}\n',
        '[]',newkey,public(newkey),key()]))
    migration=call('preview')
    assert migration['clients']==4 and current[0]['clientsTable']=='[]'
    assert migration['theme']=='dark' and 'theme' not in call('preview',archive=legacy)
    moved=call('restore',confirm=P.gateway(),clients=[v['id'] for v in migration['profiles']],token=migration['token'])
    assert moved['theme']=='dark' and 'theme' not in N.settings()
    assert current[0]==files and T.conf_info(current[0])[2]==4
    print('PASS separate full migration restores four server profiles on a fresh ingress only')
    reset()
    current[0]=dict(zip(T.FILES,[
        f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {newkey}\n',
        '[]',newkey,public(newkey),key()]))
    migration=call('preview')
    move=dict(confirm=P.gateway(),token=migration['token'])
    ids=[v['id'] for v in migration['profiles']]
    refused(call,'restore',clients=[],**move)
    refused(call,'restore',clients=['other'],**move)
    refused(call,'restore',clients=[ids[2],ids[2]],**move)
    selected=[ids[0],ids[2]]
    result=call('restore',clients=selected,**move)
    assert result['clients']==2 and list(T.profile_parts(current[0])[1])==selected
    assert [row['userData']['clientName'] for row in json.loads(current[0]['clientsTable'])]==['IL-A','Tablet']
    assert current[0][T.FILES[2]]==files[T.FILES[2]]
    print('PASS migration with just two selected profiles, no unselected peer blocks or metadata')
    runtime=profile_lab(current)
    previous=copy.deepcopy(current[0])
    preview=call('clients_preview')
    assert 'theme' not in preview
    assert [v['action'] for v in preview['profiles']]==['same','add','same','add']
    assert not any(k in json.dumps(preview) for k in [*runtime,files[T.FILES[2]]])
    request=dict(clients=[ids[1]],token=preview['token'],confirm=True)
    for changes in [dict(clients=[ids[0]]),dict(token='stale'),dict(clients=[]),dict(confirm=False)]:
        refused(call,'clients_restore',**dict(request,**changes))
    current[0]['clientsTable']+=' '
    refused(call,'clients_restore',**request)
    current[0]=copy.deepcopy(previous)
    with patch.object(N,'apply',side_effect=[None,RuntimeError('fail after admission'),None]):
        refused(call,'clients_restore',**request)
    assert previous==current[0] and len(runtime)==2
    assert call('clients_restore',**request)==dict(added=1)
    assert len(runtime)==3 and list(T.profile_parts(current[0])[1])==ids[:3]
    assert current[0][T.FILES[2]]==previous[T.FILES[2]]
    assert all(T.profile_parts(current[0])[1][k]==v for k,v in T.profile_parts(previous)[1].items())
    other=public(key())
    current[0][T.FILES[0]]+='[Peer]\nPublicKey = '+other+'\nAllowedIPs = 10.8.1.4/32\n'
    runtime[other]='10.8.1.4'
    preview=call('clients_preview')
    assert preview['profiles'][3]['action']=='occupied'
    refused(call,'clients_restore',clients=[ids[3]],token=preview['token'],confirm=True)
    assert runtime[other]=='10.8.1.4'
    print('PASS individual missing profile, stale preview, add-only rollback, occupied IP retained, no server key replacement')

def repair_ports(root):
    fixture(root)
    st=N.settings()
    row=st['nodes']['3']
    owner=row['ownerKey']
    folder=N.path(3)
    files={f:(folder/f).read_bytes() for f in T.LINK_FILES}
    peer=T.fields(files['link.conf'].decode())['PublicKey']
    local=public(files['private'])
    port='53203'
    replies=[]
    restarts=[]
    def command(*args,**options):
        nonlocal port
        if args[0]=='systemctl':
            if args[1]=='is-active':return 'active'
            assert args[1:]==('restart',C.managed_unit(3))
            restarts.append(3)
            port=T.fields((folder/'link.conf').read_text())['ListenPort']
            return ''
        if args[0]=='ping':return replies.pop(0) if replies else ''
        assert args[3]==N.ifname(3)
        if args[2]=='set':
            assert args[4]=='listen-port'
            port=args[5]
            return ''
        return {'public-key':local,'peers':peer,'listen-port':port,
                'endpoints':peer+'\t'+row['ip']+':54048'}[args[4]]
    with patch.object(C,'cmd',side_effect=command),patch.object(N,'health') as health,\
         patch.object(N,'tunnel_unreachable',return_value=True) as lost,\
         patch.object(C.socket,'socket') as udp,\
         patch.object(N,'external_ip',side_effect=N.DomainError) as probe,patch.object(N,'recheck'),\
         patch.object(N,'apply',side_effect=AssertionError('must not reapply client routes')):
        health.read.return_value=('pending',)
        refused(C.repair_check,st,3,owner)
        health.read.return_value=('up',)
        assert C.repair_check(st,3,owner)
        probe.assert_not_called()
        health.read.return_value=('down',)
        refused(C.repair_check,st,3,'wrong')
        refused(C.repair_check,st,1,st['nodes']['1']['ownerKey'])
        lost.return_value=False
        refused(C.repair_check,st,3,owner)
        lost.return_value=True
        assert not C.repair_check(st,3,owner)
        assert 48 not in C.repair_slots(dict(nodes={'48':dict(imported='xray')}))
        for slot in (True,0,3,4,221):refused(C.apply_pair,st,3,owner,slot,peer)
        refused(C.apply_pair,st,3,owner,48,public(key()))
        bind=udp.return_value.__enter__.return_value.bind
        bind.side_effect=OSError()
        refused(C.apply_pair,st,3,owner,48,peer)
        bind.assert_called_once_with(('0.0.0.0',53248))
        bind.side_effect=None
        assert not restarts
        # An external IP check that fails after switching must roll back the
        # local profile and restart only the target tunnel.
        refused(C.apply_pair,st,3,owner,48,peer)
        assert restarts==[3] and port=='53203' and N.settings()==st and not T.journal().exists()
        assert all((folder/f).read_bytes()==raw for f,raw in files.items())
        probe.side_effect=None
        probe.return_value=row['ip']
        assert C.repair_check(st,3,owner)
        replies.extend([None]*4+[''])
        assert C.apply_pair(st,3,owner,48,peer)==dict(applied=True,node=3,slot=48,ip=row['ip'])
        assert not replies
        expected=copy.deepcopy(st)
        expected['rev']+=1
        expected['nodes']['3'].update(portPair=48,externalPort=54048)
        assert N.settings()==expected and not T.journal().exists()
        assert port=='53248' and restarts==[3] and (folder/'private').read_bytes()==files['private']
        assert (folder/'link.conf').read_bytes()==files['link.conf'].replace(b'53203',b'53248')
        assert json.loads((folder/'settings.json').read_text())==C.E.pair(json.loads(files['settings.json']),48)
        assert 48 not in C.repair_slots(expected)
        refused(C.apply_pair,st,3,owner,62,peer)
        assert C.routing_stamp(st)==C.routing_stamp(expected)
        expected['nodes']['3']['relocated']=True
        health.read.return_value=('down',None)
        C.confirm_moves(expected)
        assert expected['nodes']['3']['relocated']
        health.read.return_value=('up',row['ip'])
        C.confirm_moves(expected)
        assert 'relocated' not in N.settings()['nodes']['3']
    print('PASS manual repair health checks, ownership, rollback, keys, routes and occupied pairs')

def gateway_snapshot(root,plain):
    old,events,clients,files=fixture(root)
    # A repaired reverse tunnel keeps its slot, server number, keys, SSH
    # preference and /30. Only the two UDP ports belong to a different pair.
    row=old['nodes']['3']
    row.update(portPair=48,externalPort=54048,serverNumber=103)
    cfg=N.path(3)/'settings.json'
    N.put(cfg,json.dumps(C.E.pair(json.loads(cfg.read_text()),48)))
    link=N.path(3)/'link.conf'
    N.put(link,link.read_text().replace('ListenPort = 53203','ListenPort = 53248'))
    T.store_ssh(row,dict(host=row['ip'],user='root',port=22,secret='example',locked=False,kind='password',
                         fingerprint='SHA256:'+'A'*43))
    T.set_path(old,'ssh:3',T.SSH_AUTO)
    old.update(default='chain:1,3,4@420',rules={'WORK':'chain:4,1@1800','HOME':'chain:3,4'})
    old['nodes']['4']['disabled']=True
    N.save(old)
    args=dict(format='json') if plain else dict(phrase=secrets.token_urlsafe(24))
    args['archive']=C.run(dict(op='export',rev=7,**args))['archive']
    data=T.read_archive(args)
    expected=copy.deepcopy(old)
    expected['nodes']['3'].pop('sshAccess')
    assert data['routes']==dict(expected,clientExits={},next=104)
    assert data['peers']['3']['oldport']==54048
    for bad in (True,0,221,4,47,None):
        invalid=copy.deepcopy(data)
        invalid['routes']['nodes']['3']['portPair']=bad
        refused(T.route_plan,invalid,old,C,local=True)
    invalid=copy.deepcopy(data)
    invalid['routes']['nodes']['3'].update(portPair=4,externalPort=54004)
    invalid['peers']['3']['oldport']=54004
    refused(T.route_plan,invalid,old,C,local=True)
    with patch.object(P,'candidates',return_value=list(range(1,221))):
        moved,links=T.route_plan(data,dict(nodes={},rev=1),C,local=False)
        migrated=next(c for n,c,*_ in links if n==3)
        assert migrated['port']==53248 and migrated['peerport']==54048
        assert moved['nodes']['3']['portPair']==48
        # Moving the original channel zero must also skip a free channel
        # number whose two ports have been assigned to a repaired tunnel.
        legacy=copy.deepcopy(data)
        routes=legacy['routes']
        routes['nodes']['0']=dict(routes['nodes']['4'],ip='8.8.4.1',name='Original',externalPort=51822)
        legacy['peers']['0']=dict(legacy['peers']['4'],sk=key(),pub=public(key()),oldport=51822)
        with patch.object(P,'candidates',return_value=[1,3,4,48,49]):
            moved,_=T.route_plan(legacy,dict(nodes={},rev=1),C,local=False)
            assert moved['nodes']['49']['externalPort']==51822
        route=N.R.route
        def only_ipv4(family,addr):
            if family=='-6':raise RuntimeError('No IPv6')
            return route(family,addr)
        with patch.object(N.R,'route',side_effect=only_ipv4):
            moved,_=T.route_plan(data,dict(nodes={},rev=1),C,local=False)
            assert moved['nodes']['1']['transport']=='reverse4'
            assert moved['nodes']['1']['fingerprint']==P.fingerprint(data['peers']['1']['pub'])
    if plain:
        overview=json.loads(args['archive'])['overview']
        assert overview['Выход по умолчанию']=='IL-01 → CZ-03 → IL-04 · резерв через 7 мин'
        assert overview['Префиксы']['WORK-']=='IL-04 → IL-01 · резерв через 30 мин'
    for bad_target in ('chain:1,4,1','chain:1,5','chain:1,direct','chain:1,3@61','chain:3,4@1860'):
        bad=dict(data,routes=dict(old,default=bad_target))
        refused(T.route_plan,bad,old,C,local=True)
        bad=dict(data,routes=dict(old,rules={'CZ':bad_target}))
        refused(T.route_plan,bad,old,C,local=True)
    C.run(dict(op='settings_reset',rev=7,confirm='ОЧИСТИТЬ'))
    def request(op,**kw):return C.run(dict(op=op,rev=N.settings()['rev'],**args,**kw))
    def apply(sel):
        plan=request('settings_plan',selection=sel)
        request('settings_restore',selection=sel,confirm=True,token=plan['token'])
        return plan
    assert request('settings_preview')['default']==old['default']
    blank=N.settings()
    refused(apply,choice(['1','3'],default=True))
    refused(apply,choice(['1'],['WORK']))
    assert blank==N.settings() and not T.journal().exists()
    review=apply(choice(['1','3','4'],['HOME'],True))
    restored=N.settings()
    assert N.server_numbers(restored)[3]==103 and T.path_for(restored,'ssh:3')==T.SSH_AUTO
    assert restored['nodes']['3']['portPair']==48 and T.open_ssh(restored['nodes']['3'])['secret']=='example'
    assert json.loads(cfg.read_text())['port']==53248 and 'ListenPort = 53248' in link.read_text()
    assert '7 мин' in str(review['routes']) and N.settings()['default']==old['default']
    assert N.settings()['rules']=={'HOME':'chain:3,4'} and N.settings()['nodes']['4']['disabled']
    # Another repair happened since this backup. Restoring WORK alone
    # must not replace the server or rewind its working port pair.
    restored['nodes']['3'].update(portPair=62,externalPort=54062)
    N.put(cfg,json.dumps(C.E.pair(json.loads(cfg.read_text()),62)))
    N.put(link,link.read_text().replace('ListenPort = 53248','ListenPort = 53262'))
    N.save(restored)
    events.clear()
    review=apply(choice(rules=['WORK']))
    assert N.settings()['nodes']['3']['portPair']==62 and 'ListenPort = 53262' in link.read_text()
    assert '30 мин' in str(review['routes']) and N.settings()['rules']==old['rules']
    assert not any(e[0] in ('start','detach') for e in events)
    print('PASS порядок и задержки обычных выходов, выборочное восстановление и проверка всех резервов',args.get('format','encrypted'))

def route_snapshot(root,plain):
    old,events,clients,files=fixture(root)
    person=next(iter(T.profile_parts(files)[1]))
    d=dict(enabled=True,default='direct',unknown='block',confirmed='node:3',
           lists=[dict(id='a',name='Пример',subdomains=True,domains=['example.org','1.1.1.1']),
                  dict(id='b',name='Сеть',subdomains=True,domains=['blocked.example']),
                  dict(id='bip',name='Сеть · IP',subdomains=False,domains=['1.0.0.0/24'])],
           rules=[dict(list='bip',client='',target='block'),dict(list='a',client=person,target='node:3'),
                  dict(list='a',client='',target='node:1'),dict(list='b',client='',target='block')])
    # A mixed list stays mixed; a separate pair must never merge on restore.
    # Definitions appear once even for shared + personal rules.
    suffix=('.'+'a'*63)*3+'.'+'b'*49+'.test'
    names=[f's{i:05d}'+suffix for i in range(9_996)]
    assert len(names[0])==253
    d['lists'][0]['domains'].extend(names)
    old['domainRouting']=d
    N.save(old)
    args=dict(format='json') if plain else dict(phrase=secrets.token_urlsafe(24))
    saved=C.run(dict(op='export',rev=7,**args))
    args['archive']=saved['archive']
    assert 2*1024*1024<len(args['archive'].encode())<12*1024*1024
    assert saved['routing']==dict(servers=3,prefixes=3,default='1',lists=3,personal=1,shared=3,enabled=True,direct=True,ech=True,dns=dict(mode='auto'))
    assert T.read_archive(args)['routes']==dict(old,clientExits={})
    if plain:
        rows=json.loads(args['archive'])['overview']['Правила']
        assert rows[0]=={'Список':'Пример','Для кого':'IL-A','Выход':'CZ-03'}
        assert args['archive'].count(names[-1])==1 and 'mp-list-' not in args['archive'] and 'mp-ip-' not in args['archive']
    else:assert 'example.org' not in args['archive']
    def request(op,**kw):return C.run(dict(op=op,rev=N.settings()['rev'],**args,**kw))
    def plan(sel):return request('settings_plan',selection=sel)['token']
    def apply(sel,token):return request('settings_restore',selection=sel,confirm=True,token=token)
    C.run(dict(op='settings_reset',rev=7,confirm='ОЧИСТИТЬ'))
    assert request('settings_preview')['routing']==saved['routing']
    sel=dict(choice(['1','3','4'],list(old['rules']),True),domains=True)
    active=dict(sel,resumeRouting=True,allowDirect=True)
    refused(plan,dict(active,allowDirect=False))
    refused(plan,dict(active,domains=False))
    refused(apply,active,plan(sel))
    apply(sel,plan(sel))
    current=N.settings()
    assert current['domainRouting']==dict(d,enabled=False)
    assert all(current[k]==old[k] for k in ('nodes','routingVersion','rules','default'))
    active=dict(choice(),domains=True,resumeRouting=True,allowDirect=True)
    token=plan(active)
    downloads=[]
    def binary(download=False):
        if download:downloads.append(True)
        elif not downloads:raise N.DomainError('Not present')
        return root/'router'
    with patch.object(N,'domain_binary',side_effect=binary),patch.object(N,'apply') as install:
        refused(apply,active,'stale')
        assert not downloads
        apply(active,token)
        assert downloads==[True] and install.call_args.args[0]['domainRouting']==d
    restored=N.settings()['domainRouting']
    assert restored==d
    assert N.domain_decision(restored,person,'example.org','1.0.0.5')==('node:3','Пример')
    assert N.domain_decision(restored,'f'*24,'example.org','1.0.0.5')==('node:1','Пример')
    assert N.domain_decision(restored,person,'','1.1.1.1')==('node:3','Пример')
    assert N.domain_decision(restored,'f'*24,'','1.0.0.5')==('block','Сеть · IP')
    assert N.domain_decision(restored,'f'*24,'blocked.example','1.0.0.5')==('block','Сеть')
    assert N.domain_decision(N.settings()['domainRouting'],person,names[-1])[0]=='node:3'
    assert N.domain_decision(N.settings()['domainRouting'],'f'*24,names[-1])[0]=='node:1'
    print('PASS 10 000 routing entries, consent, safe default, preview binding and resume',saved['format'])

def add_with_ssh(root):
    st,events,clients,files=fixture(root)
    pin='SHA256:'+key()[:-1]
    private=key()
    request=dict(op='add',name='FR-Test',host='8.8.4.6',user='root',port=22,code='FR',rev=st['rev'],
                 fingerprint=pin,credential=secrets.token_urlsafe(20),remember=False,checkIPv6=True)
    with patch.object(C,'user_ssh',return_value={'ipv6':'missing_gateway'}) as transport, \
         patch.object(P,'candidates',return_value=[6]),patch.object(P,'keypair',return_value=(private+'\n',public(private))):
        with patch.object(C,'ingress6',return_value=None):
            assert C.run(dict(request))=={'ipv6':{'status':'no_ingress'}} and not transport.called
        assert refused(C.run,dict(request,confirmIPv6={'dev':'eth0'})) and not transport.called
        assert C.run(dict(request))=={'ipv6':{'status':'missing_gateway'}}
        assert refused(C.run,dict(request,checkIPv6=False))
        assert refused(C.run,dict(request,allowUnverified=True,rev=0))
        assert not events and N.settings()==st
    print('PASS failed checks leave exits and settings untouched, no gateway repair through SSH')
    for n,remember in [(6,True),(7,False)]:
        value=secrets.token_urlsafe(24)
        data=dict(n=n,v4='8.8.4.'+str(n),v6='2606:4700:4700::'+str(n),pub=public(key()),kind='password')
        with patch.object(C,'user_ssh',return_value=data) as transport,patch.object(P,'candidates',return_value=[n]), \
             patch.object(P,'keypair',return_value=(private+'\n',public(private))):
            request=dict(op='add',name='FR-0'+str(n),host=data['v6'],user='root',port=2222,code='FR',prefix='FR',
                         fingerprint=pin,credential=value,remember=remember)
            assert C.run(request)['added']==n and 'credential' not in request
            sent=transport.call_args.args[0]
            assert sent['via']==T.SSH_AUTO and T.path_for(N.settings(),'ssh:'+str(n))==T.SSH_AUTO
            assert sent['password']==value and value not in json.dumps(sent['payload'])
            node=N.settings()['nodes'][str(n)]
            assert ('sshAccess' in node)==remember and value not in N.CONF.read_text()
            if remember:assert T.open_ssh(node)['secret']==value
    assert N.settings()['rules']==st['rules'] and N.settings()['default']==st['default']
    print('PASS adding an SSH exit with saved and one-time login, original routes unchanged')

def access_roundtrip(root):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import BestAvailableEncryption,PrivateFormat
    st,events,clients,files=fixture(root)
    pin='SHA256:'+key()[:-1]
    secret=secrets.token_hex(24)
    phrase=secrets.token_hex(24)
    pinpass=secrets.token_hex(12)
    private=Ed25519PrivateKey.generate().private_bytes(Encoding.PEM,PrivateFormat.OpenSSH,
                                                     BestAvailableEncryption(pinpass.encode())).decode()
    def run(op,**kw):return C.run(dict(op=op,rev=N.settings()['rev'],**kw))
    def store(n,value,protected=False):
        args=dict(id=n,user='root',port=2222,credential=value,host=st['nodes'][str(n)]['ip'],fingerprint=pin)
        if n==3:args['via']='direct'
        if protected:args['keyPass']=pinpass
        with patch.object(C,'user_ssh',return_value=dict(kind='key' if protected else 'password')):
            run('ssh_store',**args)
    with patch.object(C,'user_ssh',return_value={'fingerprint':pin}) as transport:
        assert run('ssh_pin',id=1,host='1.1.1.1',port=22)['fingerprint']==pin
        assert transport.call_args.args[0]['via']==T.SSH_AUTO
        refused(run,'ssh_pin',id=1,host='9.9.9.9',port=22)
        assert transport.call_count==1
    store(1,secret)
    store(3,private,True)
    assert not events
    stored=N.settings()
    keyfile=root/'ssh-vault.key'
    assert keyfile.stat().st_mode&0o777==0o600
    assert all(k not in N.CONF.read_text() for k in (secret,pinpass,private.splitlines()[1]))
    entry=stored['nodes']['1']['sshAccess']
    with patch.object(N,'status',return_value=1),patch.object(P,'command',return_value='ok'),patch.object(C.I,'endpoint',return_value=None),patch.object(C.U,'status',return_value={}):
        public_state=run('state')
    assert public_state['nodes']['1']['ssh']['kind']=='password'
    assert public_state['nodes']['1']['ssh']['via']==T.SSH_AUTO
    assert public_state['nodes']['3']['ssh']['via']=='direct'
    assert all(x not in json.dumps(public_state) for x in (secret,pinpass,entry['box'],'sshAccess'))
    with patch.object(C,'user_ssh',return_value=dict(kind='password')) as transport:
        run('ssh_test',id=1,host='9.9.9.9',port=22,fingerprint='other',user='nobody')
        sent=transport.call_args.args[0]
        assert sent==dict(op='check',host='1.1.1.1',port=2222,user='root',password=secret,keyPass='',fingerprint=pin,
                          via=T.SSH_AUTO,exclude=[1])
        refused(run,'ssh_move',id=1,confirm='IL-01')
        assert transport.call_count==1
    bad=copy.deepcopy(stored['nodes']['1']);bad['sshAccess']['user']='other'
    refused(T.open_ssh,bad)
    with patch.object(C,'user_ssh',side_effect=C.Reject('SSH denied')):
        refused(run,'ssh_store',id=1,host='1.1.1.1',port=22,fingerprint=pin,user='root',credential='another')
    assert N.settings()==stored
    with patch.object(T.time,'time',return_value=int(time.time())):
        plain=run('export',format='json',theme='light')
        encrypted=run('export',phrase=phrase,theme='light')
    assert json.loads(plain['archive'])['theme']=='light'
    assert plain['sshCount']==2 and all(x not in plain['archive'] for x in (pinpass,entry['box'],'sshAccess'))
    assert json.loads(plain['archive'])['ssh']['1']['secret']==secret
    assert json.loads(plain['archive'])['ssh']['3']['secret']==private
    wire=base64.b64decode(encrypted['archive'])[len(T.MAGIC):]
    raw=T.AESGCM(T.derive(phrase,wire[:16])).decrypt(wire[16:28],wire[28:],T.MAGIC)
    assert raw==plain['archive'].encode()
    print('PASS decrypted bytes match downloaded JSON including password, private key and all routes')
    assert encrypted['sshCount']==2 and secret not in encrypted['archive']
    copy_args=dict(archive=encrypted['archive'],phrase=phrase)
    data=T.read_archive(copy_args)
    assert data==T.read_archive(dict(archive=plain['archive'],format='json'))
    assert data['ssh']['1']['secret']==secret and data['ssh']['3']['locked'] and pinpass not in json.dumps(data)
    run('ssh_forget',id=1,confirm='IL-01')
    assert 'sshAccess' not in N.settings()['nodes']['1']
    copy_args=dict(archive=plain['archive'],format='json')
    info=run('settings_preview',**copy_args)
    assert info['servers'][0]['action']=='access' and secret not in json.dumps(info)
    sel=dict(choice(['1']),theme=True)
    review=run('settings_plan',**copy_args,selection=sel)
    assert secret not in json.dumps(review) and review['theme']=='light'
    assert run('settings_restore',**copy_args,selection=sel,confirm=True,token=review['token'])['theme']=='light'
    assert not events and T.open_ssh(N.settings()['nodes']['1'])['secret']==secret
    assert T.path_for(N.settings(),'ssh:1')==T.SSH_AUTO
    run('settings_reset',confirm='ОЧИСТИТЬ')
    copy_args=dict(archive=encrypted['archive'],phrase=phrase)
    oldkey=keyfile.read_bytes();keyfile.unlink()
    N.put(root/'gateway','1.0.0.1')
    fresh=key()
    current=[dict(zip(T.FILES,[f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {fresh}\n',
                                   '[]',fresh,public(fresh),key()]))]
    T.live_files=lambda:copy.deepcopy(current[0])
    T.write_files=lambda value:current.__setitem__(0,copy.deepcopy(value))
    P.candidates=lambda st:list(range(1,221))
    move=run('preview',**copy_args)
    assert move['sshCount']==2 and not keyfile.exists() and secret not in json.dumps(move)
    run('restore',**copy_args,token=move['token'],clients=[v['id'] for v in move['profiles']],confirm=P.gateway())
    moved=N.settings()['nodes']
    assert keyfile.read_bytes()!=oldkey and T.open_ssh(moved['1'])['secret']==secret
    assert T.open_ssh(moved['3'])['secret']==private and 'sshAccess' not in moved['4']
    assert T.path_for(N.settings(),'ssh:1')==T.SSH_AUTO and T.path_for(N.settings(),'ssh:3')=='direct'
    with patch.object(C,'user_ssh',return_value=dict(kind='password',moved=True)) as transport:
        refused(run,'ssh_move',id=1,confirm='CZ-03')
        assert not transport.called
        run('ssh_move',id=1,confirm='IL-01',payload={'wrong':'ignored'})
        sent=transport.call_args.args[0]
        assert sent['op']=='move' and sent['fingerprint']==pin and sent['password']==secret
        assert sent['via']==T.SSH_AUTO
        assert sent['payload']==dict(n=1,pair=1,owner=moved['1']['ownerKey'],transport='ssh6',exit='1.1.1.1',
                                     gateway=P.gateway(),peer='2606:4700:4700::1001')
        assert not N.settings()['nodes']['1'].get('relocated') and N.settings()['nodes']['3']['relocated']
    print('PASS SSH save, metadata only, pinning, access-only recovery, encrypted move, fresh vault, explicit channel change')

@patch.object(P,'installer_status',new=lambda kind='exit':dict(installer='ok'))
def channel_tests(root,netparse):
    st,events,_,_=fixture(root)
    N.BASE=Path(__file__).resolve().parents[1]
    C.netparse=netparse
    commands=[]
    peer=T.link_keys(st)['1']['pub']
    v6=st['nodes']['1']['v6']
    def command(*args,**kw):
        if args[0]=='ip':return '[{"addr_info":[{"local":"8.8.8.8"}]}]'
        if args[:2]==('systemctl','is-active'):return 'active'
        if args[:2]==('systemctl','restart'):commands.append('restart');return ''
        if args[2]=='set':commands.append(args[-1]);return ''
        if args[2]=='show':return peer+' '+commands[-1]
        raise AssertionError(args[:2])
    def run(op,**kwargs):return C.run(dict(op=op,rev=N.settings()['rev'],**kwargs))
    with patch.object(C.U,'BASE',N.BASE):
        assert run('installer_check',kind='ipv6')==dict(installer='ok',ref=C.U.current())
    with patch.object(C.U,'current',side_effect=['v1.2.3','v1.2.4']):
        refused(run,'installer_check',kind='exit')
    refused(run,'installer_check',kind='other')
    refused(run,'installer_check',kind='exit',url='elsewhere')
    for error in ('missing','invalid'):
        with patch.object(P,'installer_status',return_value=dict(installer=error,message='file unavailable')):
            for op in ('transport_invite','invite'):
                assert run(op,id=1,mode='reverse4')==dict(installer=error,error='file unavailable')
                assert not P.pending()
            q=dict(id=1,mode='repair4',owner=st['nodes']['1']['ownerKey'])
            with patch.object(C,'repair_check',side_effect=[True,False]):
                assert run('transport_invite',**q)==dict(working=True)
                assert run('transport_invite',**q)==dict(installer=error,error='file unavailable')
            assert not P.pending()
    def ticket(mode):
        result=run('transport_invite',id=1,mode=mode)
        assert result['token'] not in result['command']+str(P.view()) and ' switch ' in result['command']
        return dict(op='enroll',id=result['pending']['id'],token=result['token'],used=[],pub=peer,
                    v6=v6 if mode=='ssh6' else '',**{'from':'1.1.1.1'})
    with patch.object(C,'cmd',side_effect=command),patch.object(N,'external_ip',return_value='1.1.1.1') as probe:
        base=T.link_keys(st)
        for mode in ('reverse4','ssh6'):
            q=ticket(mode)
            refused(C.run,{k:v for k,v in q.items() if k!='v6'})
            for bad in (dict(pub=public(key())),dict(token='A'*32),{'from':'8.8.4.4'}):
                refused(C.run,dict(q,stage='check',**bad))
            refused(C.run,dict(q,stage='apply'))
            assert C.run(dict(q,stage='check'))['ready']
            assert C.run(dict(q,stage='apply'))['applied']
            assert C.run(dict(q,stage='status'))['applied']
            refused(C.run,dict(q,stage='apply'))
            saved=N.settings()
            assert saved['nodes']['1']['transport']==mode and T.link_keys(saved)==base
            assert all(saved[k]==st[k] for k in ('rules','default','next'))
            assert ('Endpoint =' in (N.path(1)/'link.conf').read_text())==(mode=='ssh6')
            assert not T.journal().exists() and not P.pending()
        before=N.settings()
        original={f:(N.path(1)/f).read_bytes() for f in T.LINK_FILES}
        q=ticket('reverse4')
        C.run(dict(q,stage='check'))
        probe.return_value='8.8.4.4'
        refused(C.run,dict(q,stage='apply'))
        assert not C.run(dict(q,stage='status'))['applied'] and commands[-1]=='restart'
        assert N.settings()==before and all((N.path(1)/f).read_bytes()==data for f,data in original.items())
        assert not P.pending() and not T.journal().exists()
        print('PASS IPv6 -> reverse IPv4 -> IPv6, binding, replay, lost reply and failed probe rollback')
        add=dict(host='1.1.1.1',name='IL (IPv4)',code='IL')
        sk=key()
        with patch.object(P,'candidates',return_value=[5,6]),patch.object(P,'keypair',return_value=(sk,public(sk))):
            with patch.object(P,'installer_status',return_value=dict(installer='unavailable',message='network')):
                result=run('invite',**add)
                assert result['warning']=='network' and 'sha256sum' in result['command']
            claim=dict(op='enroll',id=result['pending']['id'],token=result['token'],used=[5],
                       pub=public(key()),**{'from':add['host']})
            refused(C.run,claim)
            with patch.object(P.E,'PortOffer') as ports:
                trial=ports.return_value
                trial.params.return_value=dict(slots=[6],probe='a'*64)
                assert C.run(dict(claim,stage='ports'))['slots']==[6]
                assert C.run(dict(claim,stage='join',slot=6,proof='b'*64))['node']==6
                trial.confirmed.assert_called_once_with(6,'b'*64)
                trial.close.assert_called_once()
            refused(run,'invite',**dict(add,name='IL-again'))
            refused(run,'transport_invite',id=1,mode='reverse4')
            for reverse in (True,False):
                refused(C.pinned,dict(op='fingerprint',host=add['host'],port=22,reverse4=reverse),N.settings())
            for addr in ('127.0.0.1','8.8.8.8'):
                refused(run,'invite',**dict(add,host=addr,name='IL-local'))
            assert T.link_keys(N.settings())['1']==base['1']
            assert N.settings()['rules']==st['rules'] and N.settings()['default']==st['default']
            for mode,n,host,other in [('ssh6',5,'9.9.9.9','2606:4700:4700::2222'),
                                      ('reverse4',7,'1.0.0.1',None)]:
                sk=key();P.keypair.return_value=(sk,public(sk))
                P.candidates.return_value=[n]
                account=dict(n=n,v4=host,v6=other,pub=public(key()),kind='password')
                with patch.object(C,'user_ssh',return_value=account):
                    args=dict(host=host,port=22,reverse4=mode=='reverse4')
                    run('fingerprint',**args)
                    assert run('add',name='new ('+str(n)+')',code='IL',user='root',credential='fixture',
                               fingerprint='SHA256:'+key()[:-1],**args)['added']==n
        paired=N.settings()
        paired.update(default='chain:1,6',rules={'WORK':'chain:3,5@180'})
        N.save(paired)
        for fmt in (dict(format='json'),dict(phrase=secrets.token_urlsafe(24))):
            archive=run('export',**fmt)['archive']
            data=T.read_archive(dict(archive=archive,**fmt))
            fresh,links=T.route_plan(data,paired,C,local=True)
            assert fresh['default']==paired['default'] and fresh['rules']==paired['rules']
            opts=T.compare_nodes(paired,fresh,data['peers'])
            assert all(i['action']=='same' and not i['conflicts'] for i in opts.values())
            missing=copy.deepcopy(paired);del missing['nodes']['6']
            assert T.compare_nodes(missing,fresh,data['peers'])['6']['action']=='add'
            with patch.object(P,'candidates',return_value=list(range(1,10))):
                moved,_=T.route_plan(data,dict(nodes={},rev=1),C,local=False)
                assert N.server_numbers(moved)==N.server_numbers(paired)
            invalid=copy.deepcopy(data)
            invalid['routes']['nodes']['7']['ip']='1.1.1.1'
            refused(T.route_plan,invalid,paired,C,local=True)
        print('PASS simultaneous native tunnels, SSH, invitation, duplicate guards, JSON/encrypted restore and migration')

def saved_channels(root,netparse):
    original,events,_,_=fixture(root)
    C.netparse=netparse
    N.BASE=Path(__file__).resolve().parents[1]
    def run(op,**kwargs):return C.run(dict(op=op,rev=N.settings()['rev'],**kwargs))
    def command(*args,**kw):
        assert args==('ip','-j','addr')
        return '[{"addr_info":[{"local":"8.8.8.8"}]}]'
    pin='SHA256:'+key()[:-1]
    unlock=secrets.token_hex(12)
    original['next']=41
    for k,kind in [('1','password'),('3','key')]:
        row=original['nodes'][k]
        T.store_ssh(row,dict(user='deploy',port=2222,kind=kind,host=row['v6'] or row['ip'],
                    fingerprint=pin,locked=kind=='key',secret=secrets.token_hex(27)))
    T.set_path(original,'ssh:1',[3,4])
    N.save(original)
    original=N.settings()
    def channel(n):
        source=original['nodes'][str(n)]
        return dict(id=n,owner=source['ownerKey'],reverse4=n==1,code='IL',name='Тест (IPv4)' if n==1 else 'Тест (IPv6)',
                    keyPass='' if n==1 else unlock,via=[4,3] if n==1 else 'auto',remember=True,allowUnverified=False)
    keys=T.link_keys(original)
    def pair():
        sk=key()
        return sk,public(sk)
    with patch.object(C,'cmd',side_effect=command),patch.object(C,'ingress6',return_value='2606:4700:4700::1001'),\
         patch.object(P,'candidates',return_value=[5,6]),patch.object(P,'keypair',side_effect=pair),\
         patch.object(C,'user_ssh') as send,patch.object(N,'apply',side_effect=AssertionError('Changed routing')):
        for bad in (dict(id=True),dict(id=4,owner=original['nodes']['4']['ownerKey']),dict(id=123),dict(owner='other'),
                    dict(host='1.0.0.1'),dict(port=23),dict(user='root'),dict(credential='other'),dict(fingerprint=pin),
                    dict(keyPass='test'),dict(via=[1]),dict(via=[]),dict(reverse4=False),dict(reverse4=1),
                    dict(allowUnverified=True),dict(name='bad/name'),dict(name='IL-01'),dict(name='x'*33)):
            refused(run,'channel_add',**dict(channel(1),**bad))
        refused(run,'channel_add',**dict(channel(3),keyPass=''))
        refused(C.run,dict(channel(1),op='channel_add',rev=original['rev']-1))
        send.assert_not_called()
        send.side_effect=C.Reject('SSH pin mismatch')
        refused(run,'channel_add',**channel(1))
        assert N.settings()==original and not events
        send.side_effect=None
        for n,target in [(1,5),(3,6)]:
            source=original['nodes'][str(n)]
            entry=T.open_ssh(source)
            if n==3:
                before=N.settings()
                send.return_value=dict(ipv6='missing_gateway')
                assert run('channel_add',**channel(n))==dict(ipv6=dict(status='missing_gateway'))
                assert N.settings()==before
            send.return_value=dict(n=target,v4=source['ip'],v6='2606:4700:4700::9999' if n==3 else None,
                                   pub=public(key()),kind=entry['kind'])
            assert run('channel_add',**channel(n))=={'added':target}
            sent=send.call_args.args[0]
            assert sent['op']=='add' and sent['host']==source['ip'] and sent['port']==2222 and sent['user']=='deploy'
            assert sent['fingerprint']==pin and sent['password']==entry['secret'] and sent['keyPass']==channel(n)['keyPass']
            assert sent['via']==channel(n)['via']
            if sent['via']=='auto':assert sent['exclude']==[n]
            assert ('peer4' in sent['payload'])==(n==1) and ('peer6' in sent['payload'])==(n==3)
            assert all(value not in str(sent['payload']) for value in (entry['secret'],unlock))
            state=N.settings()
            new=state['nodes'][str(target)]
            assert new['transport']!=source['transport'] and new['ip']==source['ip'] and new['ownerKey']!=source['ownerKey']
            assert new['sshAccess']['box']!=source['sshAccess']['box'] and T.open_ssh(new)==dict(entry,host=source['ip'])
            assert entry['secret'] not in N.CONF.read_text() and unlock not in N.CONF.read_text()
            assert T.path_for(state,'ssh:'+str(target))==channel(n)['via']
            assert state['nodes'][str(n)]==source and T.link_keys(state)[str(n)]==keys[str(n)]
            assert all(state[k]==original[k] for k in ('rules','default'))
            assert N.server_numbers(state)[target]==41+(target-5)
            send.reset_mock()
            refused(run,'channel_add',**dict(channel(n),name='Повтор'))
            send.assert_not_called()
        assert T.path_for(N.settings(),'ssh:1')==[3,4]
        run('server_edit',id=1,code='IL',name='Израиль (IPv6)')
        for invalid in ('A/B','A;B','A(B)<x>','z'*33):refused(run,'server_edit',id=1,code='IL',name=invalid)
        state=N.settings()
        with patch.object(N,'status',return_value=1),patch.object(P,'command',return_value='ok'),\
             patch.object(C.I,'endpoint',return_value=None),patch.object(C.U,'status',return_value={}):
            view=json.dumps(run('state'))
        assert all(x not in view for x in (unlock,'sshAccess',T.open_ssh(state['nodes']['5'])['secret']))
        for fmt in (dict(format='json'),dict(phrase=secrets.token_urlsafe(24))):
            archive=run('export',**fmt)['archive']
            data=T.read_archive(dict(archive=archive,**fmt))
            assert unlock not in str(data)
            fresh,_=T.route_plan(data,state,C,local=True)
            T.restore_ssh(data,fresh,data['ssh'])
            for k in ('1','3','5','6'):
                assert T.open_ssh(fresh['nodes'][k])==T.open_ssh(state['nodes'][k])
                assert fresh['nodes'][k]['name']==state['nodes'][k]['name']
                assert T.path_for(fresh,'ssh:'+k)==T.path_for(state,'ssh:'+k)
        run('ssh_forget',id=1,confirm=state['nodes']['1']['name'])
        assert T.open_ssh(N.settings()['nodes']['5'])==T.open_ssh(state['nodes']['5'])
    print('PASS saved SSH channels in both directions, pin, locked key, independent paths, backup and name validation')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')):
        saved_channels(Path(d),C.netparse)
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')):
        channel_tests(Path(d),C.netparse)
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')):
        add_with_ssh(Path(d))
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')):
        access_roundtrip(Path(d))
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')):
        repair_ports(Path(d))
    for plain in (False,True):
        for test in (main,route_snapshot,gateway_snapshot):
            with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')):
                test(Path(d),plain)
