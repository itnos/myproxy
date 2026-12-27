"""Выходы на временной установке. Без реальных VPN и обращений к сети."""
import copy,json,secrets,tempfile
from pathlib import Path
from unittest.mock import patch
import test_clients as lab
from test_settings import choice
from test_clients import C,N,T,P,request

def refused(fn,*args,**kwargs):
    try:fn(*args,**kwargs)
    except (N.DomainError,C.Reject,P.PairError):return
    raise AssertionError('Недопустимая операция принята')

def client(i):
    c=N.client_rows(N.settings())[i]
    return dict(previous=c['name'],address=c['address'],ref=c['ref'])

def new_exit(name='Дом',p='',**args):
    return request('exit_save',name=name,exitId=None,prefix=p,**args)['exitId']

def ordinary(root):
    files,active,events=lab.load_lab(root)
    before=N.settings()
    peers=N.read_peers()
    a,b,d,e=map(client,range(4))
    default=N.assignments(before,peers)
    assert list(default.values())==[1,3,1,1]
    assert N.classify('cZ-Тест',before)=='3' and N.classify('Unknown-Router',before)=='1'
    assert N.classify('',before) is None
    legacy=dict(before,exitProfiles=N.exit_profiles(before))
    assert N.assignments(legacy,peers)==default and C.routing_stamp(legacy)==C.routing_stamp(before)
    assert N.routing_health(legacy)==N.routing_health(before)
    assert len(legacy['exitProfiles'])==3
    key=new_exit(id=3)
    assert N.assignments(N.settings(),peers)==default
    assert key not in N.prefix_index(N.settings())
    for name in ['Дом',' дом ','','ПО УМОЛЧАНИЮ','Дом\nГород','a'*65]:
        refused(new_exit,name,id=1)
    refused(new_exit,'Другой','CZ',id=3,affected=[])
    refused(request,'exit_delete',exitId='',confirm='По умолчанию',affected=[])
    refused(request,'client_exit',exitId='unknown',**d)
    refused(request,'client_exit',exitId=key,**dict(d,previous='Другой'))
    refused(C.run,dict(op='client_exit',rev=7,exitId=key,**d))
    refused(request,'delete',prefix='CZ')
    refused(C.retire,N.settings(),3,None)
    request('client_exit',exitId=key,**d)
    request('client_exit',exitId='',**b)
    assert list(N.assignments(N.settings(),peers).values())==[1,1,3,1]
    row=N.client_rows(N.settings())[1]
    assert row['manual'] and row['autoExit']=='CZ' and row['exitId']==''
    request('client_exit',exitId=None,**b)
    assert b['ref'] not in N.settings()['clientExits']
    assert N.assignments(N.settings(),peers)[b['address']]==3
    old=N.settings()
    with patch.object(N,'apply',side_effect=AssertionError('Применение при переименовании')):
        request('exit_save',name='Офис',prefix='',exitId=key,id=3)
    assert C.routing_stamp(N.settings())==C.routing_stamp(old)
    assert N.settings()['clientExits']=={d['ref']:key}
    refused(request,'exit_save',name='Офис',prefix='ZZ',exitId=key,id=3,affected=[])
    request('exit_save',name='Офис',prefix='ZZ',exitId=key,id=3,affected=[e['ref']])
    assert N.assignments(N.settings(),peers)[e['address']]==3
    request('client_pause',**d)
    assert N.assignments(N.settings(),peers)[d['address']] is None
    delete=dict(exitId=key,confirm='Офис',affected=sorted([e['ref'],d['ref']]))
    for obj in [delete,dict(delete,replacement=key),dict(delete,replacement='IL',affected=[])]:
        refused(request,'exit_delete',**obj)
    old=N.settings()
    with patch.object(N,'save',side_effect=OSError('Нет места')):
        refused(request,'exit_delete',replacement='IL',**delete)
    assert old==N.settings()
    request('exit_delete',replacement='IL',**delete)
    state=N.settings()
    assert key not in state['rules'] and key not in state['exitProfiles']
    assert state['clientExits']=={d['ref']:'IL',e['ref']:'IL'} and state['paused']==[d['ref']]
    assert state['nodes']==before['nodes'] and state['default']==before['default']
    request('client_resume',**d)
    assert N.assignments(N.settings(),peers)==default
    bad=dict(state,clientExits={d['ref']:key},paused=[])
    refused(N.check_targets,bad)
    assert N.assignments(bad,peers)[d['address']] is None
    view=N.runtime_routes(bad)
    N.check_targets(view)
    assert list(N.assignments(view,peers).values())==[1,3,None,1]
    print('PASS переход без смены маршрутов, назначение и возврат, подтверждение удаления, пауза и откат')

def lifecycle(root):
    lab.load_lab(root)
    key=new_exit(id=3)
    request('client_add',name='IL-Demo',exitId=key)
    who=client(-1)
    assert N.assignments(N.settings(),N.read_peers())[who['address']]==3
    request('client_rename',name='Новый',**who)
    who['previous']='Новый'
    token=request('client_prepare',**who)['replacement']
    request('client_rotate',**who,confirm=who['previous'],**token)
    fresh=client(-1)
    assert fresh['ref']!=who['ref'] and N.settings()['clientExits']=={fresh['ref']:key}
    assert N.assignments(N.settings(),N.read_peers())[fresh['address']]==3
    request('client_delete',**fresh,confirm=fresh['previous'])
    assert not N.settings().get('clientExits')
    request('client_add',name='Повтор')
    assert client(-1)['address']==who['address'] and N.client_rows(N.settings())[-1]['serverId']=='1'
    print('PASS создание с выходом, смена имени и ключа, удаление и повторная выдача адреса')

def policies(root):
    lab.load_lab(root)
    one,two=client(0),client(1)
    key=new_exit(id=3)
    request('client_exit',exitId=key,**one)
    request('client_exit',exitId='',**two)
    peers=N.read_peers()
    links={k*24:dict(client=who['ref'],paused=False,uuid='test') for k,who in [('a',one),('b',two)]}
    cfg=dict(enabled=True,default='client',confirmed='direct',unknown='client',ech=True,
             lists=[dict(id='web',name='Web',subdomains=True,domains=['example.org','8.8.8.8'])],
             rules=[dict(list='web',client='',target='block'),dict(list='web',client=one['ref'],target='node:1')],
             dns=dict(servers=[4],delay=60))
    st=dict(N.settings(),domainRouting=cfg)
    N.save(st)
    for i,node in st['nodes'].items():
        N.health.record(int(i),node,True)
        N.dns_health.record(int(i),node,True)
    def preview(who,host):
        return request('domain_preview',config=cfg,ref=who['ref'],host=host)
    for host in ('example.org','8.8.8.8'):
        assert preview(one,host)['target']=='node:1'
        assert preview(two,host)['target']=='block'
    assert preview(one,'other.org')['target']=='node:3'
    assert preview(two,'other.org')['target']=='node:1'
    assert preview(one,'1.1.1.1')['target']=='node:3'
    for enabled in (True,False):
        state=dict(st,domainRouting=dict(cfg,enabled=enabled))
        for dynamic in (False,True):
            for xray in (False,True):
                if not enabled and not xray:continue
                plan=N.SwitchPlan() if dynamic else None
                if xray:raw,_=N.xray_config(state,links,peers,plan=plan)
                else:raw,_,_=N.domain_config(state,peers,plan)
                rules=json.loads(raw)['route']['rules']
                for who,link,n in [(one,'a',3),(two,'b',1)]:
                    if xray:items=[r for r in rules if link*24 in r.get('auth_user',[])]
                    else:items=[r for r in rules if who['address']+'/32' in r.get('source_ip_cidr',[])]
                    def selected(r):
                        tag=r.get('outbound')
                        return plan.selected.get(tag,tag) if plan else tag
                    assert any(r.get('port')==53 and selected(r)=='exit'+str(n) for r in items),items
                    assert any('domain_regex' in r and selected(r)=='exit'+str(n) for r in items),items
                    if enabled:assert any(selected(r)=='http-ip-'+str(N.DIRECT)+'-'+str(n) for r in items),items
    assert set(N.xray_access(dict(st,paused=[one['ref']]),links,peers))=={'b'*24}
    protected=dict(st,domainRouting=dict(cfg,default='direct'))
    plan=N.SwitchPlan()
    N.domain_config(protected,peers,plan)
    assert plan.selected[plan.tags[('guard','default',key)]]=='ech-'+str(N.DIRECT)+'-3'
    print('PASS единый владелец Amnezia и Xray, персональные и общие домены и IP, DNS, ECH и HTTP')

def no_common(root):
    lab.load_lab(root)
    one,two,three,four=map(client,range(4))
    # Клиент по префиксу и клиент вручную на одном выходе. У остальных
    # те же серверы могут использоваться с обычными общими правилами.
    request('client_exit',exitId='CZ',**one)
    peers=N.read_peers()
    group=dict(id='web',name='Web',subdomains=True,domains=['example.org','8.8.8.0/24'])
    private=dict(list='web',client=one['ref'],target='node:4')
    cfg=dict(enabled=True,default='direct',confirmed='direct',unknown='block',ech=True,
             lists=[group,dict(group,id='more',name='More',domains=['other.org'])],
             rules=[dict(list='web',client='',target='node:1'),private,
                    dict(list='more',client='',target='block')],dns=dict(servers=[4],delay=60))
    st=dict(N.settings(),domainRouting=cfg)
    N.save(st)
    for i,node in st['nodes'].items():
        N.health.record(int(i),node,True)
        N.dns_health.record(int(i),node,True)
    def edit(value):
        return request('exit_save',exitId='CZ',name=N.exit_profiles(st)['CZ']['name'],prefix='CZ',id=3,
                       skipCommonRules=value)
    for invalid in [1,'false',None,[]]:refused(edit,invalid)
    with patch.object(N,'apply',side_effect=RuntimeError()),patch.object(N,'rollback') as rollback:
        refused(edit,True)
        assert rollback.called and N.settings()==st
    with patch.object(N,'apply') as apply:
        edit(True)
        assert apply.call_count==1
    active=N.settings()
    assert C.routing_stamp(active)!=C.routing_stamp(st)
    assert active['skipCommonRules']==['CZ']
    assert active['domainRouting']==cfg and active['clientExits']==st['clientExits']
    for who in (one,two,three,four):
        assert C.ks_sources(st,who['ref'])==C.ks_sources(active,who['ref'])
    assert len(C.ks_sources(active,two['ref']))==2
    def preview(who,host):
        return request('domain_preview',config=cfg,ref=who['ref'],host=host)
    for host in ('a.example.org','8.8.8.8'):
        assert preview(one,host)['target']=='node:4'
        assert preview(two,host)['target']=='node:3'
        assert preview(three,host)['target']=='node:1'
    for host in ('other.org','unlisted.org','1.1.1.1'):
        for who in (one,two):
            result=preview(who,host)
            assert result['target']=='node:3' and result['skipCommonRules'] and not result.get('name')
            for scheme in ('http','https'):
                assert C.probe_expected(active,who['ref'],3,host,'1.1.1.1',scheme,skip_shared=True)['target']=='node:3'
    assert preview(three,'other.org')['target']=='block'
    assert preview(three,'unlisted.org')['target']=='direct'
    assert preview(three,'1.1.1.1')['confirmed']=='direct'
    links={k*24:dict(client=who['ref'],paused=False,uuid='test') for k,who in zip('abc',(one,two,three))}
    for xray in (False,True):
        for mode in (None,False,True):
            plan=N.SwitchPlan(mode) if mode is not None else None
            if xray:raw,_=N.xray_config(active,links,peers,plan=plan)
            else:raw,_,_=N.domain_config(active,peers,plan)
            model=json.loads(raw)
            assert [s['tag'] for s in model['route']['rule_set']]==['mp-list-web','mp-ip-web','mp-list-more']
            if plan:
                resolver=plan.dns['CZ']
                assert set(plan.groups[resolver]['outbounds'])=={'closed','exit3'}
                assert 'exit4' in plan.groups[plan.dns['']]['outbounds']
            def tags(who,k):
                def applies(r):
                    if xray:return k*24 in r.get('auth_user',[])
                    return who['address']+'/32' in r.get('source_ip_cidr',[])
                rows=[r for r in model['route']['rules'] if applies(r) and r['action']!='resolve']
                def label(r):
                    tag=r.get('outbound','reject')
                    return plan.selected.get(tag,tag) if plan else tag
                return [(r.get('rule_set',r.get('port')),label(r)) for r in rows]
            assert tags(one,'a')==[(53,'exit3'),('mp-list-web','exit4'),('mp-ip-web','exit4'),(None,'exit3')]
            assert tags(two,'b')==[(53,'exit3'),(None,'exit3')]
            common=tags(three,'c')
            assert common.index(('mp-list-web','exit1'))<common.index(('mp-list-more','reject'))<common.index(('mp-ip-web','exit1'))
    def isolated(state):
        return json.loads(N.domain_config(state,{two['address']:peers[two['address']]})[0])['route']
    assert 'rule_set' not in isolated(active)
    denied=isolated(dict(active,paused=[two['ref']]))
    assert not any(r.get('action')=='route' for r in denied['rules'])
    off=copy.deepcopy(active)
    off['nodes']['3']['disabled']=True
    assert not any(r.get('action')=='route' for r in isolated(off)['rules'])
    # Даже при разрешённом общем резерве DNS и прямом выходе трафик
    # остаётся в группе клиента. Если вся группа упала, нет обхода.
    chain=copy.deepcopy(active)
    chain['rules']['CZ']='chain:3,1'
    chain['nodes']['3']['disabled']=True
    snap=N.snapshot(chain)
    assert N.routing_health(snap)['resolver','CZ']==1
    assert [r.get('outbound') for r in isolated(snap)['rules'] if r['action']=='route']==['exit1','exit1']
    chain['nodes']['1']['disabled']=True
    snap=N.snapshot(chain)
    assert N.routing_health(snap)['resolver','CZ'] is None
    assert not any(r.get('action')=='route' for r in isolated(snap)['rules'])
    assert N.dns_primary(snap,two['previous'],None,two['ref']) is None
    # Прямое исключение и запрет для одного клиента остаются персональными.
    for target in ('direct','block'):
        personal=dict(cfg,rules=[*cfg['rules'],dict(private,client=two['ref'],target=target)])
        assert request('domain_preview',config=personal,ref=two['ref'],host='example.org')['target']==target
        row=next(r for r in isolated(dict(active,domainRouting=personal))['rules'] if 'rule_set' in r)
        if target=='block':assert row['action']=='reject'
        else:assert row['outbound']=='ech-'+str(N.DIRECT)+'-3'
    with patch.object(N,'apply'),patch.object(C,'probe'):
        edit(False)
        assert 'skipCommonRules' not in N.settings()
        assert preview(two,'a.example.org')['target']=='node:1'
        request('default',id=1,skipCommonRules=True)
        assert preview(three,'unlisted.org')['target']=='node:1'
        assert preview(two,'unlisted.org')['target']=='direct'
        key=new_exit(id=1,skipCommonRules=True)
        request('exit_save',id=1,exitId=key,name='Переименован',prefix='')
        assert N.skip_common(N.settings(),key)
        request('exit_delete',exitId=key,confirm='Переименован',affected=[])
        assert N.settings()['skipCommonRules']==['']
    print('PASS выход без общих правил, персональные исключения, IP и DNS, оба входа, Keenetic, откат')

def default_mode(root):
    lab.load_lab(root)
    before=N.settings()
    for route,params in [('1',dict(id=1)),('chain:1,3',dict(servers=[1,3],delay=60))]:
        for disabled in (False,True):
            st=dict(copy.deepcopy(before),default=route)
            for n in (1,3):
                st['nodes'][str(n)]['disabled']=disabled
                N.health.record(n,st['nodes'][str(n)],False)
            N.save(st)
            with patch.object(C,'probe',side_effect=C.Reject('down')) as probe,patch.object(N,'apply') as apply:
                for on in (True,False):
                    request('default',skipCommonRules=on,**params)
                    assert N.settings()['default']==route and N.skip_common(N.settings(),'')==on
                    assert N.skip_common(apply.call_args.args[0],'')==on
                assert not probe.called and apply.call_count==2
                # Новое назначение всё равно требует проверки доступности.
                saved=N.settings()
                refused(request,'default',id=3,skipCommonRules=True)
                refused(request,'default',servers=[3,1],delay=60,skipCommonRules=True)
                assert probe.call_count==1 and apply.call_count==2 and N.settings()==saved
    print('PASS режим по умолчанию меняется при отказе и отключении, смена серверов проверяется')

def scoped_dns(root):
    lab.load_lab(root)
    now=0
    N.health=N.ExitHealth(lambda:now)
    N.dns_health=N.ExitHealth(lambda:now)
    peers=N.read_peers()
    links={str(i)*24:dict(client=ref,paused=False,uuid='test') for i,(_,ref) in enumerate(peers.values(),1)}
    # Одинаковые приоритеты. В общей очереди посторонний 4 раньше собственного 1.
    d=dict(enabled=True,default='client',confirmed='client',unknown='client',lists=[],rules=[])
    st=dict(N.settings(),default='chain:3,1',rules={'CZ':'chain:3,1'},skipCommonRules=['CZ'],
            domainRouting=d,dnsOrder=[4,3,1])
    def tick(t,expected,*,dns=True,up=True,spare=True):
        nonlocal now
        now=t
        for n in (1,3,4):
            node=st['nodes'][str(n)]
            N.health.record(n,node,up if n==3 else True)
            N.dns_health.record(n,node,dns if n==3 else spare if n==1 else True)
        snap=N.snapshot(st)
        live=N.routing_health(snap)
        N._applied=live
        assert (live['base','CZ'],live['resolver','CZ'],live['resolver',''])==expected,(t,live)
        status={}
        C.gateway_status(status,st)
        assert status['dnsByPrefix']=={'CZ':expected[1],'':expected[2]}
        # Статическая конфигурация и оба вида живых селекторов должны совпадать.
        for xr in (False,True):
            for mode in (None,False,True):
                plan=N.SwitchPlan(mode) if mode is not None else None
                raw=(N.xray_config(snap,links,peers,plan=plan) if xr else N.domain_config(snap,peers,plan))[0]
                rows=json.loads(raw)['route']['rules']
                if plan:
                    allowed={'closed','exit3','exit1'}
                    if not N.skip_common(st,'CZ'):allowed.add('exit4')
                    assert set(plan.groups[plan.dns['CZ']]['outbounds'])==allowed
                for i,n in ((2,expected[1]),(3,expected[2])):
                    key,user=('auth_user',str(i)*24) if xr else ('source_ip_cidr',f'10.8.1.{i}/32')
                    row=next(r for r in rows if r.get('port')==53 and user in r.get(key,()))
                    actual=row.get('outbound','closed')
                    if plan:actual=plan.selected[actual]
                    assert actual==('closed' if n is None else 'exit'+str(n)),(t,i,row)
    tick(0,(3,3,3))
    tick(30,(3,3,3),dns=False)
    tick(89,(3,3,3),dns=False)
    tick(90,(3,1,4),dns=False)
    # Меняем только галочку во время сбоя. Ранее применённый чужой
    # резерв должен исключаться сразу, без сброса таймера отказа.
    st=N.with_skip_common(st,'CZ',False)
    tick(91,(3,4,4),dns=False)
    st=N.with_skip_common(st,'CZ',True)
    assert N.applied_dns(st,3,'CZ') is None
    tick(92,(3,1,4),dns=False)
    # Диагностика должна взять применённый DNS 1, но ожидать сервер 3
    # для самого сайта. Общая блокировка действует только на соседнем выходе.
    N.save(dict(st,domainRouting=dict(d,default='block')))
    for via in ('amnezia','xray'):
        for i,resolver,want in ((1,1,'node:3'),(2,4,'block')):
            answer=dict(outcome='blocked',actual='block') if want=='block' else dict(outcome='response',actual=want,status=200)
            with patch.object(C,'probe_plan',return_value=([],lambda:True,{})), \
                    patch.object(N,'probe_run',side_effect=[dict(addresses=['8.8.8.8']),answer]) as send, \
                    patch.object(N,'domain_binary',return_value='test'),patch.object(C.E,'_local_ips',return_value=set()):
                result=request('route_probe',ref=client(i)['ref'],host='other.example',via=via,scheme='https')
                assert send.call_args_list[0].kwargs['binding']==N.xray_binding(resolver)
                assert result['saved']['target']==want and result['outcome']==('blocked' if want=='block' else 'match')
    tick(120,(3,1,4))
    tick(180,(3,1,4))
    tick(239,(3,1,4))
    tick(240,(3,3,3))
    tick(270,(3,3,3),up=False,dns=False)
    tick(330,(1,1,1),up=False,dns=False)
    tick(360,(1,1,1))
    tick(420,(1,1,1))
    tick(480,(3,3,3))
    # Вручную доступно только пересечение двух списков. Смена разрешений
    # исключает уже работающий резерв сразу, без ожидания следующего сбоя.
    d['dns']=dict(servers=[4,1],delay=120)
    tick(510,(3,3,3),dns=False)
    tick(570,(3,3,3),dns=False)
    tick(630,(3,1,4),dns=False)
    d['dns']['servers']=[4]
    assert N.applied_dns(st,3,'CZ') is None
    tick(631,(3,None,4),dns=False)
    d['dns']['servers']=[4,1]
    tick(632,(3,1,4),dns=False)
    tick(660,(3,1,4),dns=False,spare=False)
    tick(720,(3,1,4),dns=False,spare=False)
    tick(780,(3,None,4),dns=False,spare=False)
    tick(781,(3,1,4),dns=False)
    assert N.dns_node(st,4,'CZ') is None
    d['dns']=dict(servers=[],delay=60)
    assert N.dns_node(st,3,'CZ')==N.applied_dns(st,3,'CZ')==3
    assert not N.dns_nodes(st)
    off=dict(st,domainRouting=dict(d,enabled=False))
    raw=N.xray_config(off,links,peers)[0]
    rows=json.loads(raw)['route']['rules']
    assert next(r for r in rows if '2'*24 in r.get('auth_user',[]) and r.get('port')==53)['outbound']=='exit3'
    print('PASS DNS внутри выхода, общий и ручной резерв, оба входа, отказ, таймер и возврат')

def failover(root):
    lab.load_lab(root)
    tick=[0]
    N.health=N.ExitHealth(lambda:tick[0])
    for k,node in N.settings()['nodes'].items():N.health.record(int(k),node,True)
    key=new_exit(servers=[3,1],delay=60)
    one=client(0)
    request('client_exit',exitId=key,**one)
    st=N.settings()
    st['rules']['CZ']='chain:3,1@300'
    peers=N.read_peers()
    def sample(at,good,second=True):
        tick[0]=at
        N.health.record(3,st['nodes']['3'],good)
        N.health.record(1,st['nodes']['1'],second)
        snap=N.snapshot(st)
        N._applied=N.routing_health(snap)
        return list(N.assignments(snap,peers).values())[:2]
    assert sample(0,True)==[3,3]
    assert sample(5,False)==[3,3]
    assert sample(65,False)==[1,3]
    assert sample(70,True)==[1,3]
    assert sample(130,True)==[1,3] and sample(190,True)==[3,3]
    st['nodes']['3']['disabled']=True
    assert sample(200,True)==[1,1]
    st['nodes']['1']['disabled']=True
    assert sample(210,False,False)==[None,None]
    st['nodes']['3']['disabled']=False
    assert sample(220,True,False)==[3,3]
    print('PASS разные пороги при общем сбое, возврат, выключение и первый оживший сервер')

def backup(root,plain):
    files,runtime,_=lab.load_lab(root)
    one,two=client(0),client(1)
    for i,node in N.settings()['nodes'].items():N.health.record(int(i),node,True)
    key=new_exit(servers=[3,1],delay=1800)
    request('client_exit',exitId=key,**one)
    request('client_exit',exitId='',**two)
    old=N.settings()
    old['nodes']['4']['disabled']=True
    old['default']='chain:1,4@420'
    old['skipCommonRules']=['',key]
    N.save(old)
    args=dict(format='json') if plain else dict(phrase=secrets.token_urlsafe(24))
    args['archive']=request('export',theme='dark',**args)['archive']
    data=T.read_archive(args)
    assert data['routes']==old and data['theme']=='dark'
    if plain:assert '30 мин' in json.loads(args['archive'])['overview']['Выходы']['Дом']
    # Фильтр переноса оставляет назначения только выбранного владельца.
    with patch.object(P,'candidates',return_value=range(1,221)):
        moved,_=T.route_plan(data,old,C,local=False)
    assert moved['skipCommonRules']==['',key]
    if plain:assert json.loads(args['archive'])['overview']['Выходы без общих правил']==['По умолчанию','Дом']
    for invalid in (False,'CZ',['missing'],['',''],[None]):
        refused(T.route_plan,dict(data,routes=dict(old,skipCommonRules=invalid)),old,C,local=True)
    moved.pop('clientExits',None)
    selected=T.with_client_state(moved,data,[one['ref']])
    assert selected['clientExits']=={one['ref']:key}
    for bad in [dict(clientExits={one['ref']:'missing'}),dict(exitProfiles={}),dict(clientExits={'x':'IL'})]:
        refused(T.route_plan,dict(data,routes=dict(old,**bad)),old,C,local=True)
    def restore(sel,opts=args):
        token=request('settings_plan',**opts,selection=sel)['token']
        return request('settings_restore',**opts,selection=sel,token=token,confirm=True)
    request('settings_reset',confirm='ОЧИСТИТЬ')
    info=request('settings_preview',**args)
    assert info['exitProfiles']==old['exitProfiles'] and set(info['assignments'])=={one['ref'],two['ref']}
    refused(restore,dict(choice(),assignments=[one['ref']]))
    sel=dict(choice(list(old['nodes']),list(old['rules']),True),assignments=[one['ref']],theme=True)
    assert restore(sel)['theme']=='dark'
    restored=N.settings()
    assert restored['clientExits']=={one['ref']:key}
    assert restored['nodes']['4']['disabled']
    for field in ('default','rules','exitProfiles','skipCommonRules'):assert restored[field]==old[field]
    unmarked=copy.deepcopy(restored)
    del unmarked['skipCommonRules']
    N.save(unmarked)
    legacy={k:v for k,v in args.items() if k!='archive'}
    legacy['archive']=request('export',theme='dark',**legacy)['archive']
    info=request('settings_preview',**args)
    assert key not in info['sameExits'] and info['skipCommonRules']==['',key]
    restore(choice(rules=[key]))
    assert N.settings()['skipCommonRules']==[key]
    restore(choice(default=True))
    assert N.settings()['skipCommonRules']==['',key]
    # Старый архив без флага возвращает выбранный выход в прежний режим.
    options={k:dict(action='same') for k in old['nodes']}
    assert not T.binding_matches(N.settings(),unmarked,key,options,())
    restore(choice(rules=[key]),legacy)
    assert N.settings()['skipCommonRules']==['']
    assert T.binding_matches(N.settings(),unmarked,key,options,())
    restore(choice(default=True),legacy)
    assert 'skipCommonRules' not in N.settings()
    restore(choice(rules=[key],default=True))
    restore(dict(choice(),assignments=[two['ref']]))
    assert N.settings()['clientExits']==old['clientExits']
    request('exit_save',exitId=key,name='Временный',prefix='',servers=[3,1],delay=1800)
    restore(choice(rules=[key]))
    assert N.settings()['exitProfiles']==old['exitProfiles']
    request('client_delete',**one,confirm=one['previous'])
    assert one['ref'] not in N.settings()['clientExits']
    preview=request('clients_preview',**args)
    request('clients_restore',clients=[one['ref']],confirm=True,token=preview['token'],**args)
    assert N.settings()['clientExits']==old['clientExits']
    print('PASS возврат выходов, ручных назначений, отказ без зависимостей, выбор одного владельца и тема', 'JSON' if plain else 'mpbackup')

if __name__=='__main__':
    for fn in [ordinary,lifecycle,policies,no_common,default_mode,scoped_dns,failover,lambda root:backup(root,True),lambda root:backup(root,False)]:
        with tempfile.TemporaryDirectory() as tmp,patch.object(N,'health',N.ExitHealth()),patch.object(N,'dns_health',N.ExitHealth()),patch.object(N,'_applied',{}):
            fn(Path(tmp))
