"""Offline controller tests. No credentials, network, clocks or live routing required."""
import copy,datetime,json,os,sys,tempfile,uuid
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='192.0.2.1'
import network as N, control as C, web as W, transfer as T, exit_profile as E

one='1'*24
two='2'*24
client={'10.8.1.1':('CZ-One',one),'10.8.1.2':('IL-Two',two)}
rules=[dict(list='s',client='',target='direct'),dict(list='s',client=one,target='chain:2,3,1')]
d=dict(enabled=True,default='direct',unknown='chain:2,3,1@120',confirmed='node:3',
       lists=[dict(id='s',name='Service',subdomains=True,domains=['example.org'])],rules=rules)
st=dict(rev=5,routingVersion=2,nodes={str(i):dict(name='N'+str(i),ip='8.8.4.'+str(i)) for i in (1,2,3)},
        rules={'CZ':'1','IL':'2'},default=None,domainRouting=d)
def reject(fn,*args):
    try:fn(*args)
    except (N.DomainError,C.Reject):return
    raise AssertionError('Accepted unsafe value')
def server_routes(root):
    N.ROOT=root;N.CONF=root/'routes.json'
    # Старый код направления может отличаться от подписи сервера.
    state=copy.deepcopy(st)
    for key,row in state['nodes'].items():
        row.update(code='IL' if key!='3' else 'AU',transport='ssh6')
    state.pop('routingVersion')
    state.update(active={'IL':2,'CZ':1},rules={'IL':'IL','WORK':'CZ'},default='CZ')
    old=dict(d,default='country:IL',unknown='country:DE',confirmed='country:CZ',rules=[
        dict(rules[0],target='country:CZ'),dict(rules[1],target='country:IL',enabled=False)])
    state['domainRouting']=old
    N.save(state)
    before=N.CONF.read_bytes()
    fresh=N.settings()
    assert 'active' not in fresh and fresh['routingVersion']==2
    assert fresh['rules']=={'IL':'2','WORK':'1'} and fresh['default']=='1'
    assert N.settings()==N.server_routes(fresh) and N.CONF.read_bytes()==before
    new=fresh['domainRouting']
    assert [new[k] for k in ('default','unknown','confirmed')]==['node:2','block','node:1']
    assert new['rules'][1]==dict(rules[1],target='node:2',enabled=False)
    assert N.domain_decision(new,one,'example.org')==('node:1','Service')
    assert N.domain_decision(new,one,'1.1.1.1')==('block',None)
    assert N.domain_decision(dict(new,rules=[dict(new['rules'][1],enabled=True),new['rules'][0]]),one,'example.org')==('node:2','Service')
    legacy=dict(old,ipPolicy=dict(confirmed='country:IL',uncertain='country:CZ'))
    del legacy['confirmed']
    assert N.server_routes(dict(state,domainRouting=legacy))['domainRouting']['ipPolicy']==dict(confirmed='node:2',uncertain='node:1')
    reject(N.domain_settings,old)
    reject(N.server_routes,dict(state,routingVersion=2))
    reject(N.server_routes,dict(state,active={'CZ':True}))
    reject(N.server_routes,dict(state,active={'CZ':1,'IL':5}))
    assert N.CONF.read_bytes()==before
    with patch.object(C.U,'running',return_value=False),patch.object(C.P,'pending',return_value=None), \
         patch.object(N,'apply') as apply,patch.object(C,'probe') as probe:
        def submit(op,**args):return C.run(dict(op=op,rev=N.settings()['rev'],**args))
        request=dict(op='server_edit',id=3,code='RU',rev=5,name='Тестовый сервер')
        for bad in (dict(id=True),dict(id=9),dict(name='N1'),dict(name=''),dict(code='AUS'),dict(code='ru'),
                    dict(rev=4),dict(ip='8.8.8.8'),dict(name='../x')):
            reject(C.run,dict(request,**bad))
        assert N.CONF.read_bytes()==before
        C.run(request)
        edited=N.settings()
        assert 'active' not in json.loads(N.CONF.read_bytes())
        assert all(edited[k]==fresh[k] for k in ('rules','default','domainRouting'))
        assert edited['nodes']['3']==dict(fresh['nodes']['3'],name='Тестовый сервер',code='RU')
        assert C.routing_stamp(edited)==C.routing_stamp(fresh)
        assert N.ExitUsage.key(3,edited['nodes']['3'])==N.ExitUsage.key(3,fresh['nodes']['3'])
        assert N._identity(3,edited['nodes']['3'])==N._identity(3,fresh['nodes']['3'])
        reject(C.run,request)
        assert not apply.called and not probe.called
        submit('rule',prefix='IL1',id=1)
        submit('rule',prefix='IL2',id=2)
        submit('rule',prefix='HOME',id=3)
        submit('default',id=3)
        paired=N.settings()
        assert C.routing_stamp(paired)!=C.routing_stamp(edited)
        names=['IL1-A','il2-A','IL-A','WORK-A','HOME-A','Test','ZZ-A']
        peers={'10.8.1.'+str(i):(name,str(i)*24) for i,name in enumerate(names,1)}
        assert list(N.assignments(paired,peers).values())==[1,2,2,1,3,3,3]
        # Выключение сервера не отменяет привязку к настроенному префиксу.
        offline=copy.deepcopy(paired)
        offline['nodes']['2']['disabled']=True
        offline['domainRouting']['enabled']=False
        assert list(N.assignments(offline,peers).values())==[1,None,None,1,3,3,3]
        assert N.dns_nodes(paired)=={1,2,3}
        reject(C.run,dict(op='default',rev=paired['rev'],code='IL'))
        reject(C.run,dict(op='rule',rev=paired['rev'],prefix='XX',code='IL'))
        apply.reset_mock()
        submit('server_edit',id=3,code='DE',name='Тестовый сервер')
        submit('server_edit',id=2,code='',name='Другой')
        after=N.settings()
        assert not apply.called and after['domainRouting']==new and C.routing_stamp(after)==C.routing_stamp(paired)
        assert N.assignments(after,peers)==N.assignments(paired,peers) and N.dns_nodes(after)==N.dns_nodes(paired)
        submit('rule',prefix='IL1',old='IL1',id=3)
        assert list(N.assignments(N.settings(),peers).values())==[3,2,2,1,3,3,3]
        submit('delete',prefix='IL2')
        assert N.assignments(N.settings(),peers)['10.8.1.2']==3
        assert N.settings()['domainRouting']==new
    print('PASS старые назначения, одинаковые страны, префиксы, запрет автоподмены, смена подписей, статистика и DNS')

def direct_reserve():
    t='chain:2,direct'
    policy=dict(d,default=t,unknown='block',confirmed='client',rules=[])
    assert N.domain_settings(policy)==policy and N.domain_direct(policy)
    for key in ('unknown','confirmed'):reject(N.domain_settings,dict(policy,**{key:t}))
    reject(N.domain_settings,dict(policy,rules=[dict(rules[0],target=t)]))
    reject(N.domain_settings,dict(policy,dns=dict(servers=['direct'],delay=60)))
    reject(N.domain_settings,{k:v for k,v in policy.items() if k!='confirmed'})
    for bad in ('chain:direct','chain:2,direct,1','chain:direct,2,direct','chain:2,2,direct',
                'node:direct','node:2,direct','chain:2,direct@9','chain:'+','.join(map(str,range(33)))+',direct'):
        reject(N.domain_settings,dict(policy,default=bad))
    for bad in (1,0,None,'false',[],{}):
        reject(N.domain_settings,dict(policy,rules=[dict(rules[0],enabled=bad)]))
    assert not N.domain_direct(dict(policy,default='block',rules=[dict(rules[0],enabled=False)]))
    for delay in (60,120,300):
        target=t+('' if delay==60 else '@'+str(delay))
        cfg=dict(st,domainRouting=dict(policy,default=target))
        tick=[0]
        with patch.object(N,'health',N.ExitHealth(lambda:tick[0])),patch.object(N,'_applied',{}):
            def result():
                snap=N.snapshot(cfg)
                N._applied=N.routing_health(snap)
                return N.route_node(snap,target,1)
            def sample(at,good):
                tick[0]=at
                N.health.record(2,cfg['nodes']['2'],good)
                return result()
            assert result() is None
            assert sample(0,False) is None and sample(5,True)==2
            for sec in range(10,delay+10,30):assert sample(sec,False)==2
            assert sample(delay+10,False)==N.DIRECT
            assert sample(delay+20,True)==N.DIRECT and sample(delay+80,True)==N.DIRECT
            assert sample(delay+140,True)==2
            for sec in range(150,delay+151,30):sample(delay+sec,False)
            assert result()==N.DIRECT
            # Уже разрешённый прямой выход сохраняется. Без истории
            # назначения отсутствие замера его включить не может.
            tick[0]+=96
            assert result()==N.DIRECT
            assert N.routing_health(N.snapshot(cfg,previous={}))['default'] is None
            assert sample(tick[0],True)==N.DIRECT
            assert sample(tick[0]+60,True)==N.DIRECT
            assert sample(tick[0]+60,True)==2
    cfg=copy.deepcopy(st)
    cfg['domainRouting']=policy
    cfg['nodes']['2']['disabled']=True
    assert N.route_node(cfg,t,1)==N.DIRECT
    assert N.route_node(cfg,'node:2',1) is None
    with patch.object(N,'health',N.ExitHealth()),patch.object(N,'_applied',{}):
        N._applied=N.routing_health(cfg)
        assert N._applied['default']==N.DIRECT
        cfg['nodes']['2'].pop('disabled')
        assert N.routing_health(cfg)['default']==N.DIRECT
        N.health.record(2,cfg['nodes']['2'],None)
        assert N.routing_health(cfg)['default']==N.DIRECT
        cfg['nodes']['2']['uid']='replaced'
        assert N.routing_health(cfg)['default'] is None
        cfg['nodes']['2']['disabled']=True
        cfg['domainRouting']=dict(policy,default='chain:3,direct@300')
        N.health.record(3,cfg['nodes']['3'],None)
        assert N.routing_health(cfg)['default'] is None
    cfg['domainRouting']=dict(policy,default='chain:2,3,direct')
    with patch.object(N,'health',N.ExitHealth()):
        assert N.route_node(cfg,'chain:2,3,direct',1) is None
        N.health.record(3,cfg['nodes']['3'],True)
        assert N.route_node(cfg,'chain:2,3,direct',1)==3
    print('PASS прямой резерв только для видимого домена, сбой 1/2/5 минут, запуск, восстановление и выключение')


def priority():
    tick=[0]
    N.health=N.ExitHealth(lambda:tick[0])
    for bad in ('node:-1','node:221','node:1@120','chain:1,1','chain:1,02','chain:direct,2',
                'chain:1,2@5','chain:1,2@60','chain:2,1@120@300','chain:2,1@','chain:1','chain:0,1,0'):
        reject(N.domain_settings,dict(d,default=bad))
    assert N.target_nodes('chain:0,1,220@120')==(0,1,220)
    longest='chain:'+','.join(map(str,range(100,132)))+',direct@1800'
    assert N.target_nodes(longest)==tuple(range(100,132)) and N.target_delay(longest)==1800
    reject(N.check_targets,dict(st,domainRouting=dict(d,default='node:4')))
    reject(C.remove_node,dict(confirm='N3'),st,3)
    def expect(*want):
        snap=N.snapshot(st)
        for suffix,n in zip(('','@120','@300'),want):
            target='chain:2,3,1'+suffix
            assert N.route_node(snap,target,1)==n,(tick,target,n,N.route_node(snap,target,1))
            N._applied[target]=n
        N._applied.update(N.routing_health(snap))
    def sample(at,down=()):
        tick[0]=at
        for n in (1,2,3):
            row=st['nodes'][str(n)]
            N.health.record(n,row,None if n in down else row['ip'])
    expect(None,None,None)
    sample(0);expect(2,2,2)
    sample(30,[2]);sample(89,[2]);expect(2,2,2)
    for _ in range(10):sample(89,[2])
    expect(2,2,2)
    sample(90);sample(121,[2]);sample(180,[2]);expect(2,2,2)
    sample(181,[2,3]);expect(1,2,2)
    sample(182,[2]);expect(1,2,2)
    sample(240,[2]);expect(1,2,2)
    sample(241,[2]);expect(1,3,2)
    for t in (301,361,420):sample(t,[2])
    expect(3,3,2)
    sample(421,[2]);expect(3,3,3)
    sample(450);sample(510);sample(569);expect(3,3,3)
    sample(570,[2]);sample(571);sample(631);sample(690);expect(3,3,3)
    sample(691);expect(2,2,2)
    for t in range(720,1021,30):sample(t,[1,2,3])
    expect(None,None,None)
    # Match one personal rule even when its chain is down. No shared or
    # default direct fallback. Both listeners must select the same action.
    link='c'*24
    auth={link:dict(client=one,uuid=str(uuid.uuid4()),paused=False)}
    def compiled(action):
        raw=N.domain_config(st,client)[0]
        with patch.object(N.R,'route',return_value=('en0','8.8.8.8')):xr=N.xray_config(st,auth,client)[0]
        for config in (raw,xr):
            route=next(r for r in json.loads(config)['route']['rules'] if 'rule_set' in r)
            assert route['action']==action and route.get('outbound')==('exit2' if action=='route' else None)
    compiled('reject')
    sample(1050);sample(1110);sample(1170)
    compiled('route')
    assert N.route_node(st,'client',1)==1 and N.route_node(st,'client',2)==2
    assert N.route_node(st,'node:2',1)==2
    fake=dict(st,nodes=dict(st['nodes']))
    fake['nodes']['2']=dict(fake['nodes']['2'],ip='1.0.0.1')
    assert N.route_node(fake,'node:2',1) is None
    with patch.object(N,'settings',return_value=st),patch.object(N,'read_peers',return_value=client):
        draft=dict(d,rules=[dict(rules[1],target='node:1')],unknown='client',confirmed='client')
        q=dict(op='domain_preview',host='example.org',ref=one,rev=5,config=draft)
        result=C.domains(q)
        assert result['target']=='node:1' and result['saved']['target']=='node:2'
        assert result['saved']['chain']=='chain:2,3,1'
        st['paused']=[one]
        assert C.domains(q)['blocked']
        del st['paused']
    tick[0]+=96
    expect(None,None,None)
    print('PASS 60/120/300s delays, short failure, 120s stable return, stale probes, same AWG/Xray owner, no fallback')

def ordinary_gateways(root):
    # Все решения читают один замер сервера. Время не зависит от состава
    # правил, количества клиентов, запросов интерфейса и вызовов расчёта.
    clock=[0]
    tracker=N.ExitHealth(lambda:clock[0])
    peers={'10.8.1.1':('Office-Router',one),'10.8.1.2':('cz-Phone',two),
           '10.8.1.3':('Tablet','3'*24),'10.8.1.4':('CZ-Paused','4'*24)}
    short='chain:1,2,3'
    long='chain:1,3,2@300'
    site='chain:1,2@180'
    policy=dict(d,default='client',unknown='client',confirmed='client',
                rules=[dict(rules[1],target=site),dict(rules[0],target='block')])
    state=dict(copy.deepcopy(st),rules={'CZ':long},default=short,paused=['4'*24],domainRouting=policy)
    with patch.object(N,'health',tracker),patch.object(N,'dns_health',N.ExitHealth(lambda:clock[0])), \
         patch.object(N,'_applied',{}),patch.object(N,'ROOT',root),patch.object(N,'CONF',root/'routes.json'), \
         patch.object(C.U,'running',return_value=False):
        def sample(at,*down):
            clock[0]=at
            for n in (1,2,3):
                row=state['nodes'][str(n)]
                tracker.record(n,row,None if n in down else row['ip'])
                N.dns_health.record(n,row,True)
        def check(a,b,c):
            snap=N.snapshot(state)
            assert list(N.assignments(snap,peers).values())==[a,b,a,None],clock
            assert N.route_node(snap,site,a)==c
            assert N.gateway(snap,short)==a and N.gateway(snap,long)==b
            assert N.route_node(snap,'client',a)==a and N.route_node(snap,'client',b)==b
            assert N.domain_decision(policy,one,'example.org')==(site,'Service')
            assert N.domain_decision(policy,two,'example.org')==('block','Service')
            off=dict(state,domainRouting=dict(policy,enabled=False))
            assert list(N.assignments(off,peers).values())==[a,b,a,None]
            assert N.monitored(off)=={n for n in (1,2,3) if not N.exit_off(off,n)}
            N._applied.update(N.routing_health(snap))
            assert N.applied_gateways(state)=={short:None if a is None else str(a),long:None if b is None else str(b)}
            assert C.probe_expected(snap,one,a,'elsewhere.test','','https',short)['chain']==short
        check(None,None,None)
        sample(0);check(1,1,1)
        sample(30,1);sample(89,1);check(1,1,1)
        sample(90,1);check(2,1,1)
        sample(150,1);sample(209,1);check(2,1,1)
        sample(210,1);check(2,1,2)
        before=copy.deepcopy(tracker.rows)
        # Создали и изменили назначение на третьей минуте одного сбоя.
        for wait in N.DELAYS:
            value=N.gateway_value([1,2],wait)
            assert N.gateway_ids(value)==(1,2) and N.target_delay(value)==wait
            cfg=dict(state,rules={'CZ':value})
            assert N.assignments(cfg,peers)['10.8.1.2']==(2 if wait<=180 else 1)
        assert tracker.rows==before and len(tracker.rows)==3
        assert tracker.downtime(1,state['nodes']['1'])==180 and tracker.downtime(2,state['nodes']['2']) is None
        with patch.object(N,'settings',return_value=state),patch.object(N,'read_peers',return_value=peers):
            form=dict(op='domain_preview',host='other.example',ref=one,rev=5,config=policy)
            assert C.domains(form)==dict(target='node:2',name=None,chain=short)
            assert C.domains(dict(form,ref=two))==dict(target='node:1',name=None,chain=long)
            assert C.domains(dict(form,ref='4'*24))['blocked']
        sample(270,1);sample(329,1);check(2,1,2)
        sample(330,1)
        # Отображаем только применённые маршруты. Новый замер ещё не меняет панель.
        assert N.applied_gateways(state)=={short:'2',long:'1'}
        check(2,3,2)
        with patch.object(N,'_named_peers',return_value=peers),patch.object(N,'_ref',side_effect=lambda v:v), \
             patch.object(N.usage,'poll',return_value=({one:(2,1)},{})), \
             patch.object(N.usage,'describe',side_effect=lambda ref,present,*args:dict(seen=present)):
            rows=N.client_rows(state)
            assert [c['serverId'] for c in rows[:3]]==['2','3','2']
            assert rows[0]['seen'] and not rows[1]['seen'] and rows[3]['paused']
        with patch.object(N,'status',return_value=None):
            status=C.server_status(state)
            assert status['gatewayExits']=={short:'2',long:'3'}
            assert status['gatewayDns']=={short:2,long:3}
            assert status['nodes']['1']['downSeconds']==300
        sample(360,1,2);sample(420,1,2);check(3,3,2)
        sample(450)
        assert tracker.downtime(1,state['nodes']['1']) is None
        sample(510);sample(569);check(3,3,2)
        sample(570);check(1,1,1)
        # Короткие отдельные отказы не складываются.
        sample(600,1);sample(650,1);sample(660);sample(680,1);sample(730,1);check(1,1,1)
        sample(740)
        snapshot=N.snapshot(state)
        state['nodes']['1']['disabled']=True
        check(2,3,2)
        state['nodes']['2']['disabled']=True
        state['nodes']['3']['disabled']=True
        check(None,None,None)
        for row in state['nodes'].values():row.pop('disabled')
        for t in range(750,2550,30):sample(t,1)
        late=dict(state,default='chain:1,3@1800')
        assert N.assignments(late,peers)['10.8.1.1']==3  # нет текущего выхода, выбираем отвечающий
        sample(2550,1)
        assert N.assignments(late,peers)['10.8.1.1']==3
        assert N.gateway(snapshot,short)==1
        assert N.gateway(dict(late,nodes={k:v for k,v in late['nodes'].items() if k!='1'}),late['default']) is None
        clock[0]+=96
        check(None,None,None)
        # Даже при полном отказе префикса нет перехода на общий выход.
        isolated=dict(state,default='3',rules={'CZ':'chain:1,2'},domainRouting=dict(policy,
            rules=[dict(rules[0],target='node:3')]))
        sample(2700,1,2)
        snap=N.snapshot(isolated)
        assert list(N.assignments(snap,peers).values())==[3,None,3,None]
        raw,allowed,direct=N.domain_config(snap,peers)
        assert not direct and allowed['10.8.1.2'] is None and '10.8.1.4' not in allowed
        assert N.dns_node(snap,N.dns_primary(snap,'cz-Phone',None))==1
        assert N.dns_primary(dict(isolated,domainRouting=dict(policy,dns=dict(servers=[],delay=60))),'cz-Phone',None) is None
        link='c'*24
        auth={link:dict(client=two,uuid=str(uuid.uuid4()),paused=False)}
        with patch.object(N.R,'route',return_value=('en0','8.8.8.8')):
            xr=N.xray_config(snap,auth,peers)[0]
        for conf in (raw,xr):
            items=json.loads(conf)['route']['rules']
            assert next(r for r in items if 'rule_set' in r)['outbound']=='exit3'
            assert any('domain_regex' in r and r['action']=='reject' for r in items)
        assert not N.xray_access(dict(isolated,rules={},default=None),auth,peers)
        config=dict(copy.deepcopy(st),rules={},default='1')
        config['nodes']['2']['fingerprint']='lab'
        N.save(config)
        with patch.object(N,'apply') as apply:
            args=dict(op='default',rev=5,servers=[1,2],delay=420,confirmations={'2':'lab'})
            for bad in (dict(servers=[1]),dict(servers=[1,1]),dict(servers=[2,999]),dict(servers=[True,2]),
                        dict(servers=[2,'direct']),dict(servers=[2,{}]),dict(delay=61),dict(delay=420.0),
                        dict(delay=True),dict(delay=1860),dict(id=None),dict(rev=4),dict(confirmations={})):
                reject(C.run,dict(args,**bad))
            reject(C.run,args)  # оба выхода пока недоступны
            assert not apply.called and N.settings()==config
            sample(2710)
            C.run(args)
            C.run(dict(op='rule',rev=6,prefix='LAB',servers=[3,2,1],delay=1800))
            saved=N.settings()
            assert saved['default']=='chain:1,2@420' and saved['rules']=={'LAB':'chain:3,2,1@1800'}
            reject(C.retire,saved,2,3)
            reject(C.run,args)
            with patch.object(N,'apply',side_effect=[RuntimeError('test'),None]) as failed:
                reject(C.run,dict(args,rev=7,delay=120))
                assert failed.call_count==2 and {k:v for k,v in failed.call_args.args[0].items() if k!='_healthy'}==saved
            assert N.settings()==saved
            C.run(dict(op='default',rev=7,id=None))
            C.run(dict(op='rule',rev=8,prefix='LAB',old='LAB',id=1))
            assert N.settings()['default'] is None and N.settings()['rules']=={'LAB':'1'}
    print('PASS общий счётчик, 30 порогов, разные маршруты, старые настройки, пауза, проверка ввода и откат')

def recovery_cases():
    cfg=copy.deepcopy(st)
    common='chain:1,2'
    cfg.update(default=common,rules={'CZ':common+'@300'})
    policy=cfg['domainRouting']
    policy.update(default=common,unknown='client',confirmed='client',dns=dict(servers=[2,1],delay=60),
                  rules=[dict(list='s',client=one,target=common),dict(list='s',client='',target=common+'@300')])
    clock=[0]
    with patch.object(N,'health',N.ExitHealth(lambda:clock[0])),patch.object(N,'_applied',{}), \
         patch.object(N,'dns_health',N.ExitHealth(lambda:clock[0])):
        def sample(t,live):
            clock[0]=t
            for n in (1,2):
                node=cfg['nodes'][str(n)]
                N.health.record(n,node,n in live)
                N.dns_health.record(n,node,n in live)
        def apply():
            snap=N.snapshot(cfg)
            N._applied=N.routing_health(snap)
            return N._applied
        for t,live,want in [(0,[1,2],1),(30,[],1),(89,[],1),(90,[],None),(120,[2],2),(150,[1,2],2),
                            (210,[1,2],2),(240,[1,2],2),(269,[1,2],2),(270,[1,2],1)]:
            sample(t,live)
            result=apply()
            for slot in [('base',''),'default',('site','s',one),('resolver','')]:
                assert result[slot]==want,(slot,t,result)
            assert result['base','CZ']==result['site','s','']==1
        # Задержки и состав меняются во время одного сбоя. После правки
        # оба списка одинаковы, но у них разные предыдущие выходы.
        for t in (300,360,420,480):
            sample(t,[2])
            result=apply()
        assert result['base','']==2 and result['base','CZ']==1
        cfg['default']=cfg['rules']['CZ']
        policy['rules'][0]['target']=policy['rules'][1]['target']
        policy['dns'].update(delay=1800)
        result=apply()
        assert result['base','']==result['site','s',one]==result['resolver','']==2
        assert result['base','CZ']==result['site','s','']==1
        assert N.applied_assignments(cfg)=={'':'2','CZ':'1'}
        assert N.assignments(cfg,client)=={'10.8.1.1':1,'10.8.1.2':2}
        for who,want in [(one,'node:2'),(two,'node:1')]:
            assert C.probe_expected(N.snapshot(cfg),who,1,'example.org','','https')['target']==want
        cfg['rules']['CZ']=common+'@180'
        assert apply()['base','CZ']==2
        cfg['rules']['CZ']='chain:1,2,3@1800'
        assert apply()['base','CZ']==2
        sample(510,[1,2]);assert apply()['base','CZ']==2
        sample(550,[2]);assert apply()['base','CZ']==2
        for t in (570,630,689):
            sample(t,[1,2]);assert apply()['base','CZ']==2
        sample(690,[1,2]);assert apply()['base','CZ']==1
        # Сбой после применения Amnezia. Старый маршрут ещё внутри порога.
        sample(720,[2]);sample(780,[2])
        old=copy.deepcopy(cfg)
        cfg['rules']['CZ']=common
        steps=[]
        def failed(st,force=False):
            N._applied=N.routing_health(N.snapshot(st))
            steps.append(N._applied['base','CZ'])
            if len(steps)==1:raise N.XrayUnavailable('test')
        with patch.object(N,'settings',return_value=old),patch.object(N,'apply',side_effect=failed):
            reject(C.update,cfg)
        assert steps==[2,1],steps
        clock[0]+=96
        assert N.health.read(2,cfg['nodes']['2'])[0]=='stale'
        assert N.assignments(cfg,client)==dict.fromkeys(client)
    print('PASS первый ответ, возврат в 270 с, одна история, одинаковые списки, DNS, пороги, откат и устаревшие замеры')

def interrupted_observations():
    now=[0]
    cfg=dict(st,default='chain:1,2',rules={})
    with patch.multiple(N,health=N.ExitHealth(lambda:now[0]),_applied={},_broken_bridges=set()):
        def tick(t,answers):
            now[0]=t
            for n,ok in answers.items():N.health.record(n,cfg['nodes'][str(n)],ok)
            N._applied=N.routing_health(cfg)
            return N._applied['base','']
        assert tick(0,{1:True,2:True})==1
        assert tick(96,{})==1
        assert N.health.read(1,cfg['nodes']['1'])[0]=='stale'
        assert N.gateway(N.snapshot(cfg,previous={}),cfg['default'],'') is None
        assert N.gateway(N.snapshot(cfg,unusable={1}),cfg['default'],'') is None
        assert tick(120,{1:False,2:True})==1
        assert tick(180,{1:False,2:True})==2
        # После паузы в измерениях не засчитываем неизвестное время
        # в 120 секунд стабильной связи. Старый отказ не забыт.
        assert tick(280,{1:True,2:True})==2
        assert tick(340,{1:True,2:True})==2
        assert tick(400,{1:True,2:True})==1
        # Ten minutes of confirmed failure, then a missing local measurement.
        # An unobserved interval cannot erase the failure or extend its length.
        for t in range(430,1031,30):
            assert tick(t,{1:False,2:True})==(1 if t<490 else 2)
        first=cfg['nodes']['1']
        assert N.health.read(1,first)[0]=='down'
        assert tick(1130,{2:True})==2 and N.health.read(1,first)[0]=='stale'
        live=N.observed(N.health,{1,2},cfg)
        assert 1 not in live['samples'] and 1 not in live['held']
        assert tick(1150,{1:False,2:True})==2
        assert N.health.read(1,first,600)[0]=='down'
        assert N.health.read(1,first,660)[0]=='checking'
        assert tick(1180,{1:True,2:True})==2 and N.health.read(1,first)[0]=='recovering'
        assert tick(1240,{1:True,2:True})==2
        assert tick(1300,{1:True,2:True})==1 and N.health.read(1,first)[0]=='up'
    print('PASS старый успешный замер держит только действующее назначение, пропуск не ускоряет возврат')

def port_conflict():
    cfg=dict(st,xray=True)
    for ready,problem,accept in [(True,N.XrayPortBusy,False),(False,N.XrayUnavailable,False),
                                 (False,N.XrayPortBusy,True)]:
        with patch.multiple(N,settings=lambda:cfg,xray_ready=lambda state:ready),patch.object(N,'save') as save, \
             patch.object(N,'rollback') as revert,patch.object(N,'apply',side_effect=problem('порт')):
            if accept:
                assert 'Xray' in C.update(dict(cfg))
                save.assert_called_once()
                revert.assert_not_called()
            else:
                reject(C.update,dict(cfg))
                save.assert_not_called()
                revert.assert_called_once()
    print('PASS при ранее занятом порте Xray разрешена правка Amnezia, при новом отказе выполнен откат')

def isolated_failures():
    cfg=copy.deepcopy(st)
    cfg.update(default='2',rules={'CZ':'chain:1,9'})
    cfg['domainRouting'].update(unknown='node:9',dns=dict(servers=[9],delay=180))
    old=copy.deepcopy(cfg)
    reject(N.check_targets,cfg)
    view=N.runtime_routes(cfg)
    N.check_targets(view)
    assert N.assignments(view,client)=={'10.8.1.1':None,'10.8.1.2':2}
    assert view['domainRouting']['unknown']=='block' and cfg==old
    assert N.dns_node(view,2,'') is None and N.applied_dns(view,2,'') is None
    try:N.save(view)
    except RuntimeError:pass
    else:raise AssertionError('Временные ограничения записаны вместо настроек')
    cfg.update(rules={'CZ':'chain:1,2'},domainRouting=dict(d,enabled=False))
    with patch.multiple(N,_broken_bridges=set(),_applied={},health=N.ExitHealth(lambda:0),
                        namespace=lambda:(1,[],[],51820),nft=lambda *a,**k:None,
                        guard_legacy=lambda *a:None,read_peers=lambda:client,
                        panel_address=lambda:None,panel_link=lambda *a:None,
                        domain_wan=lambda:Path('/dev/null/nonexistent')), \
         patch.object(N,'attach') as attach,patch.object(N,'sync_xray') as sync:
        for n in (1,2):N.health.record(n,cfg['nodes'][str(n)],True)
        def broken(n,*args):
            if n==1:raise RuntimeError('мост')
        attach.side_effect=broken
        sync.side_effect=N.DomainError('порт')
        try:N.apply(cfg,force=True)
        except N.XrayUnavailable:pass
        else:raise AssertionError('Ожидалась ошибка запуска Xray')
        assert N._broken_bridges=={1} and N._applied['base','CZ']==2
        N.health.record(1,cfg['nodes']['1'],True)
        snap=N.snapshot(cfg)
        assert N.assignments(snap,client)['10.8.1.1']==2
        assert N.gateway(snap,'1') is None
        attach.side_effect=sync.side_effect=None
        N.apply(snap,force=True)
        assert not N._broken_bridges and N.gateway(N.snapshot(cfg),'1')==1
    print('PASS повреждённое назначение, раздельный отказ моста и Xray, восстановление без потери маршрута')

def monitor_recovery(root):
    """Время задаётся тестом, монитор и порядок применения настоящие."""
    cfg=dict(st,default='chain:1,2',rules={},domainRouting=dict(d,enabled=False),xray=True)
    class Done(BaseException):pass
    now=[0]
    bridges=[];xray=[];decisions=[]
    def attach(n,*args):
        if n==1:
            bridges.append(now[0])
            if not now[0]:raise RuntimeError('мост')
    def sync(s,peers):
        xray.append((now[0],N.gateway(s,s['default'],'')))
        if not now[0]:raise N.DomainError('порт')
    def wait(seconds):
        decisions.append(N._applied.get(('base','')))
        now[0]+=seconds
        if now[0]>40:raise Done
        for n in (1,2):N.health.record(n,cfg['nodes'][str(n)],True)
        if now[0]==15:cfg['clientEntries']={one:'example.org:55555'}
        return False
    with patch.multiple(N,_broken_bridges=set(),_applied={},health=N.ExitHealth(lambda:now[0]),
                        settings=lambda:copy.deepcopy(cfg),namespace=lambda:(1,[],[],51820),
                        nft=lambda *a,**k:None,cmd=lambda *a,**k:'ok',guard_legacy=lambda *a:None,
                        read_peers=lambda:client,panel_address=lambda:None,panel_link=lambda *a:None,
                        domain_wan=lambda:root/'wan',attach=attach,sync_xray=sync,xray_ready=lambda s:len(xray)>1), \
         patch.multiple(C,ROOT=root,cmd=lambda *a,**k:'ok',start_missing=lambda s:None), \
         patch.object(T,'journal',return_value=root/'journal'),patch.object(N.recheck,'wait',side_effect=wait), \
         patch.object(N.time,'monotonic',side_effect=lambda:now[0]):
        for n in (1,2):N.health.record(n,cfg['nodes'][str(n)],True)
        try:C.monitor()
        except Done:pass
        assert bridges==[0,30] and xray==[(0,2),(5,2),(30,2)],(bridges,xray)
        assert decisions==[2]*9 and not N._broken_bridges,decisions
    print('PASS после сбоя Xray повтор через 5 с, ремонт моста через 30 с, без лишних применений')

def startup(root):
    # A successful test from a previous process is only history. A failed
    # startup probe cannot cause a recovery delay for the first real reply.
    config=copy.deepcopy(st)
    row=config['nodes']['2']
    row.update(imported='awg',uid='first')
    now=[0]
    tracker=N.ExitHealth(lambda:now[0])
    with patch.object(N,'ROOT',root),patch.object(N,'settings',return_value=config),\
            patch.object(N,'health',tracker),patch.object(N,'_applied',{}):
        old=N.ExitHealth()
        old.record(2,row,row['ip'])
        old.flush_history()
        tracker.load_history()
        assert tracker.history(2,row)['lastOk'] and not tracker.rows
        def sample(t,ok):
            now[0]=t
            tracker.record(2,row,row['ip'] if ok else None)
            other=config['nodes']['3']
            tracker.record(3,other,other['ip'])
        def expect(status,want):
            assert tracker.read(2,row)[0]==status,(now[0],tracker.read(2,row))
            snap=N.snapshot(config)
            for target,dest in zip(('chain:2,3,1','chain:2,3,1@120','chain:2,3,1@300'),want):
                assert N.route_node(snap,target,1)==dest,(now[0],target)
                N._applied[target]=dest
            single=N.route_node(snap,'node:2',1)
            assert single==(2 if status in ('up','checking','recovering') else None)
            N._applied['node:2']=single
            N._applied.update(N.routing_health(snap))
        expect('pending',[None]*3)
        sample(0,False)
        expect('pending',[3]*3)
        sample(6,True)
        expect('up',[2]*3)
        # A real failure of a working route still observes the per-rule
        # thresholds. A surviving rule must not wait for the other two.
        sample(30,False)
        expect('checking',[2]*3)
        sample(90,False)
        expect('down',[3,2,2])
        sample(120,True)
        expect('recovering',[3,2,2])
        sample(180,True)
        sample(239,True)
        expect('recovering',[3,2,2])
        sample(240,True)
        expect('up',[2]*3)
        # New profile on the same slot, multiple failed checks at startup.
        row.update(imported='xray',uid='second')
        sample(250,False)
        expect('pending',[3]*3)
        sample(281,False)
        expect('down',[3]*3)
        sample(300,True)
        expect('up',[2]*3)
        tracker.forget(2)
        sample(305,False)
        sample(310,True)
        expect('up',[2]*3)
    print('PASS первый ответ после запуска, сохранённая история, резерв, замена, повторное включение и реальный обрыв')

def background():
    row=dict(ip='8.8.4.1')
    state=dict(nodes={'0':row})
    class Done(Exception):pass
    def run(tracker,probe,tick):
        with patch.object(N,'health',tracker),patch.object(N,'settings',return_value=state),\
             patch.object(N.time,'sleep',side_effect=tick),patch.object(N.time,'monotonic',tracker.clock):
            try:N._watch(tracker,N.checked_exits,probe)
            except Done:pass
    now=[0]
    tracker=N.ExitHealth(lambda:now[0])
    attempts=[]
    def probe(n,server):
        attempts.append(now[0])
        return server['ip'] if len(attempts)>1 else None
    def tick(seconds):
        now[0]+=seconds
        if now[0]>6:raise Done
    run(tracker,probe,tick)
    assert attempts==[0,6] and tracker.read(0,row)==('up',row['ip'])
    def once(seconds):raise Done
    # Ответ прошлой попытки приходит после выключения и повторного включения.
    tracker.forget(0)
    def late_success(n,server):
        tracker.forget(n)
        return server['ip']
    run(tracker,late_success,once)
    assert tracker.read(0,row)==('pending',None)
    # Ручная проверка уже успела подтвердить выход.
    def late_failure(n,server):
        tracker.record(n,server,server['ip'])
        return None
    run(tracker,late_failure,once)
    assert tracker.read(0,row)==('up',row['ip'])
    # Успешный ответ не ждёт завершения проверки медленного соседа.
    fast=N.threading.Event()
    state['nodes']['1']=dict(ip='8.8.4.2')
    tracker.forget(0)
    results=[]
    def delayed(n,server):
        if n==0:return server['ip']
        results.append(fast.wait(3))
        return None
    def notified():
        if tracker.read(0,row)[0]=='up' and tracker.read(1,state['nodes']['1'])[0]=='pending':
            fast.set()
    with patch.object(Path,'exists',return_value=True),patch.object(N.recheck,'set',side_effect=notified):
        run(tracker,delayed,once)
    assert results==[True]
    assert tracker.read(0,row)==('up',row['ip'])
    # Измерение одного сервера всё ещё в работе, а остальные места
    # могут принять следующую очередь, не дожидаясь конца первой.
    tracker=N.ExitHealth(lambda:now[0])
    queued=N.threading.Event()
    state['nodes']={str(n):dict(ip='192.0.2.'+str(n+1)) for n in range(18)}
    results=[]
    def slow(n,server):
        if n==1:results.append(queued.wait(4))
        if n==17:queued.set()
        return server['ip']
    with patch.object(Path,'exists',return_value=True),patch.object(N,'health',tracker), \
         patch.object(N,'settings',return_value=state),patch.object(N.time,'sleep',side_effect=once):
        try:N._watch(tracker,N.checked_exits,slow)
        except Done:pass
    assert results==[True] and len(tracker.rows)==18,(results,len(tracker.rows))
    print('PASS повтор через 6 секунд, защита от запоздалых проверок и независимость быстрых выходов')


def health_waves():
    # Real worker pool, deterministic time and simulated namespace/PID changes.
    class Done(Exception):pass
    now=[0]
    tracker=N.ExitHealth(lambda:now[0])
    nodes={str(n):dict(ip='8.8.4.'+str(n)) for n in range(1,11)}
    nodes['11']=dict(ip='8.8.4.11',disabled=True)
    inspections=[]
    visits={n:[] for n in range(1,11)}
    def tick(seconds):
        now[0]+=seconds
        if now[0]>90:raise Done
    def namespace(*,timeout=3):
        assert timeout==3
        inspections.append(now[0])
        pid=500+now[0]
        return pid,['nsenter','-t',str(pid),'-n'],[],12345
    def run(*args,**opts):
        assert args[:4]==('nsenter','-t',str(500+now[0]),'-n')
        if args[4]=='ip':
            n=int(args[-1].split('.')[2])
            assert args[-2:]==('from',N.stub(n))
            visits[n].append((now[0],'route'))
            return json.dumps([dict(dev=N.b(n))])
        assert args[4]=='curl'
        src=args[args.index('--interface')+1]
        n=int(src.split('.')[2])
        assert src==N.stub(n)
        visits[n].append((now[0],'curl'))
        return 'ip='+nodes[str(n)]['ip']
    with patch.object(N,'settings',return_value=dict(nodes=nodes)),patch.object(N,'health',tracker),\
         patch.object(Path,'exists',return_value=True),patch.object(N.time,'monotonic',tracker.clock),\
         patch.object(N.time,'sleep',side_effect=tick),patch.object(N,'cmd',side_effect=run),\
         patch.object(N,'namespace',side_effect=namespace):
        try:N.watch_exits()
        except Done:pass
    assert 11 not in tracker.rows
    assert inspections==[0,30,60,90],inspections
    for n,events in visits.items():
        assert tracker.read(n,nodes[str(n)])==('up',nodes[str(n)]['ip'])
        times=[at for at,kind in events if kind=='curl']
        assert times==inspections
        assert events==[(at,kind) for at in times for kind in ('route','curl')]
    # A failed lookup is shared only in this group. The next one rechecks.
    probe=N._exit_batch()
    with patch.object(N,'namespace',side_effect=[RuntimeError('stopped'),namespace(),namespace()]) as inspect,\
         patch.object(N,'cmd',return_value='[{"dev":"other"}]') as cmd:
        for n in (1,2):
            try:probe(n,nodes[str(n)])
            except N._LookupFailed:pass
            else:raise AssertionError('expected lookup failure')
        assert inspect.call_count==1 and not cmd.called
        try:N._exit_batch()(2,nodes['2'])
        except RuntimeError:pass
        else:raise AssertionError('route check skipped')
        assert inspect.call_count==3 and cmd.call_count==2 and all('ip' in c.args for c in cmd.call_args_list)
    # A container replaced between inspect and the path check must be
    # rediscovered. Never run curl on the old PID or an unchecked path.
    with patch.object(N,'namespace',side_effect=[(0,['old']),(1,['new'])]) as inspect,\
         patch.object(N,'cmd',side_effect=[RuntimeError('gone'),json.dumps([dict(dev=N.b(1))]),'ip=8.8.4.1']) as cmd:
        assert N._exit_batch()(1,nodes['1'])=='8.8.4.1'
        assert [c.args[:2] for c in cmd.call_args_list]==[('old','ip'),('new','ip'),('new','curl')]
        assert inspect.call_count==2
    with patch.object(N,'namespace') as inspect,patch.object(N,'cmd',return_value='ip=8.8.4.1'):
        assert N._exit_batch()(0,nodes['1'])=='8.8.4.1'
        inspect.assert_not_called()
    print('PASS per-exit route and IP checks, unchanged cadence, fresh namespace per round and bounded retry')

def health_errors():
    class Done(Exception):pass
    nodes={str(n):dict(ip='8.8.4.'+str(n)) for n in range(1,4)}
    # A slow Docker lookup leaves the native exit independent.
    from concurrent.futures import ThreadPoolExecutor
    entered=N.threading.Event()
    release=N.threading.Event()
    def blocked(*,timeout):
        if not entered.is_set():
            entered.set()
            assert release.wait(4)
        return 123,['ns'],[],12345
    probe=N._exit_batch()
    with patch.object(N,'namespace',side_effect=blocked),\
         patch.object(N,'external_ip',side_effect=lambda n,want,**kw:want),ThreadPoolExecutor(2) as pool:
        first=pool.submit(probe,1,nodes['1'])
        try:
            assert entered.wait(2)
            assert pool.submit(probe,0,nodes['2']).result(timeout=2)==nodes['2']['ip']
        finally:release.set()
        assert first.result(timeout=2)==nodes['1']['ip']
    # A broken local inspector must not confirm an outage. Stale samples
    # keep their original timestamp until a real check succeeds.
    for local in (True,False):
        now=[0]
        tracker=N.ExitHealth(lambda:now[0])
        checks=[]
        lookups=[]
        observations={}
        def lookup(*,timeout):
            assert timeout==3
            lookups.append(now[0])
            if local and 0<now[0]<102:raise N.subprocess.TimeoutExpired('inspect',timeout)
            return 123,['ns'],[],12345
        def external(n,want,**kw):
            checks.append((now[0],n))
            if not local and now[0] and n<=2:raise N.DomainError('exit offline')
            return want
        def tick(seconds):
            observations[now[0]]=[(tracker.read(n,nodes[str(n)])[0],tracker.rows[n]['at']) for n in (1,2,3)]
            now[0]+=seconds
            if now[0]>102:raise Done
        with patch.object(N,'settings',return_value=dict(nodes=nodes)),patch.object(N,'health',tracker),\
             patch.object(N.time,'monotonic',tracker.clock),patch.object(N.time,'sleep',side_effect=tick),\
             patch.object(Path,'exists',return_value=True),patch.object(N,'namespace',side_effect=lookup),\
             patch.object(N,'external_ip',side_effect=external):
            try:N.watch_exits()
            except Done:pass
        if local:
            assert lookups==[0,*range(30,103,6)],lookups
            assert observations[90]==[('up',0)]*3 and observations[96]==[('stale',0)]*3
            assert observations[102]==[('up',102)]*3
            assert sorted(checks)==[(t,n) for t in (0,102) for n in (1,2,3)]
        else:
            assert lookups==[0,30,60,90]
            assert observations[60]==[('checking',60)]*2+[('up',60)]
            assert observations[90]==[('down',90)]*2+[('up',90)]
            assert sorted(checks)==[(t,n) for t in (0,30,60,90) for n in (1,2,3)]
    print('PASS slow inspector, missing local measurements, retry, stale status and simultaneous real outages')

def counters():
    node=st['nodes']['1']
    meter=N.ExitUsage()
    when=int(datetime.datetime(2026,1,31,23,59,59).timestamp())
    for sample,at in [(('boot:a',77,85),when-1),(('boot:a',90,100),when),
                      (('boot:b',4,7),when+1),(('boot:b',2,1),when+2)]:
        meter.count(1,node,sample,at)
    with patch.object(N.time,'strftime',return_value='2026-02-01'):
        r=meter.describe(1,node)
        assert r['today']==r['month']==dict(rx=6,tx=8)
        assert r['total']==dict(rx=19,tx=23)
    assert not meter.describe(1,dict(node,ip='8.8.8.8'))
    print('PASS change of day/month, meter and interface restarts, replacement')

def tunnel_status(root):
    sample=copy.deepcopy(st)
    row=sample['nodes']['3']
    row.update(transport='reverse4')
    tick=[0]
    tracker=N.ExitHealth(lambda:tick[0])
    with patch.object(N,'ROOT',root),patch.object(N,'health',tracker),patch.object(N,'status',return_value=None),\
         patch.object(N,'external_ip',side_effect=N.DomainError) as check,patch.object(N,'cmd',return_value='active') as cmd,\
         patch.object(N.subprocess,'run') as ping:
        def status():return C.server_status(sample,only=3)['nodes']['3']
        ping.return_value.returncode=0
        assert N.probe_exit(3,row) is None
        tracker.record(3,row,None)
        tick[0]=N.CHECK_SECONDS+1
        assert status()['health']=='down' and not status()['tunnelDown']
        ping.assert_called_once()
        ping.return_value.returncode=1
        assert N.probe_exit(3,row) is N._TUNNEL_DOWN
        tracker.record(3,row,None,tunnel_down=True)
        assert status()['tunnelDown']
        tick[0]+=100
        assert not status()['tunnelDown']
        cmd.return_value='inactive'
        assert N.probe_exit(3,row) is None
        check.side_effect=None
        check.return_value=row['ip']
        assert N.probe_exit(3,row)==row['ip']
        tracker.record(3,row,row['ip'])
        assert not status()['tunnelDown']
        assert ping.call_count==2
    print('PASS tunnel failure distinguished from external IP loss, inactive service and stale status')

def server_status(root):
    sample=copy.deepcopy(st)
    node=sample['nodes']['1']
    node.update(code='CZ',imported='awg',outboundBox='private-config',sshAccess=dict(secret='private-ssh'))
    sample['nodes']['2']['disabled']=True
    sample['nodes']['4']=dict(ip='8.8.4.4',code='CZ')
    tick=[0]
    tracker=N.ExitHealth(lambda:tick[0])
    now=1700000000
    with patch.object(N,'ROOT',root),patch.object(N,'settings',return_value=sample),\
            patch.object(N,'health',tracker),patch.object(N,'external_ip') as check,\
            patch.object(N,'status',return_value=30) as link,patch.object(N.time,'time',return_value=now) as wall,\
            patch.object(N,'client_rows') as clients,patch.object(N,'apply') as apply:
        def read():
            return C.run(dict(op='server_status',rev=sample['rev']))
        tracker.record(1,node,node['ip'])
        previous=copy.deepcopy(tracker.rows)
        reply=read()
        assert [c.args[0] for c in link.call_args_list]==[3,4]
        assert reply['nodes']['4']['health']=='pending'
        assert reply['rev']==5 and reply['observedAt']==now
        assert set(reply)=={'nodes','observedAt','rev','gatewayExits','byPrefix','dnsByPrefix','gatewayDns','reloadOnSwitch'}
        assert 'private-' not in json.dumps(reply) and reply['byPrefix']=={'CZ':'1','IL':'2'}
        with patch.object(N,'_broken_bridges',{1}),patch.object(N,'_applied',{('resolver','CZ'):3}):
            routes={}
            C.gateway_status(routes,sample)
            assert routes['byPrefix']['CZ'] is None and routes['dnsByPrefix']['CZ']==3
        first=reply['nodes']['1']
        assert first['health']=='up' and first['lastOk']==now and first['lastHandshake'] is None
        assert reply['nodes']['2']['health'] is None and reply['nodes']['2']['age'] is None
        assert reply['nodes']['4']['lastOk'] is None and reply['nodes']['4']['lastHandshake']==now-30
        assert read()==reply and tracker.rows==previous
        link.return_value=None
        tick[0]=30
        wall.return_value=now+30
        tracker.record(1,node,None)
        assert read()['nodes']['1']['health']=='checking' and read()['nodes']['1']['downSeconds']==0
        tick[0]=100
        tracker.record(1,node,None)
        assert read()['nodes']['1']['health']=='down'
        tick[0]=240
        wall.return_value=now+240
        tracker.record(1,node,None)
        assert read()['nodes']['1']['lastOk']==now
        assert read()['nodes']['4']['lastHandshake']==now-30 and read()['nodes']['4']['age'] is None
        assert not check.called and not clients.called and not apply.called
        tracker.flush_history()
        disk=(root/'exit-history.json').read_text()
        assert 'private-' not in disk and node['ip'] not in disk
        N.health=N.ExitHealth()
        N.health.load_history()
        assert read()['nodes']['1']['lastOk']==now and read()['nodes']['1']['health']=='pending'
        assert not N.health.rows
        node['outboundBox']='replaced'
        assert read()['nodes']['1']['lastOk'] is None
        with patch.object(N,'start_import'),patch.object(N,'namespace',return_value=(0,[],None,None)),patch.object(N,'attach'):
            check.return_value=node['ip']
            result=C.run(dict(op='probe',rev=5,id=1))
            assert result['ip']==node['ip'] and result['status']['lastOk']==now+240
        sample['nodes'].pop('1')
        N.health.flush_history()
        assert N.health.history(1,node)['lastOk'] is None
    print('PASS статусы без активных проб, времена ответа и связи, перезапуск, замена и удаление выхода')

def switches(root):
    state=copy.deepcopy(st)
    state['domainRouting']=dict(d,rules=[dict(rules[1],target='chain:1,2,3@300')],dns=dict(servers=[2,3],delay=300))
    for key,node in state['nodes'].items():
        node.update(code='CZ' if key=='1' else 'IL',transport='ssh6')
    state['nodes']['3'].update(imported='awg',transport='import')
    state['default']='1'
    N.ROOT=root;N.CONF=root/'routes.json'
    N.health=N.ExitHealth()
    N.dns_health=N.ExitHealth()
    N.save(state)
    for n in (1,2,3):
        row=state['nodes'][str(n)]
        N.health.record(n,row,row['ip'])
        N.dns_health.record(n,row,True)
    log=[]
    def service(*args,**kw):
        assert args[0]=='systemctl' and args[2]=='--now'
        log.append((args[1],args[-1]))
    def apply(config,**kwargs):
        snap=N.snapshot(config)
        log.append((N.route_node(snap,'chain:1,2,3@300',1),N.dns_node(snap,1)))
    def switch(n,enabled):
        saved=N.settings()
        result=C.run(dict(op='server_switch',id=n,rev=saved['rev'],enabled=enabled))
        after=N.settings()
        assert result['enabled']==enabled and result['rev']==after['rev']==saved['rev']+1
        assert N.exit_off(after,n)==(not enabled)
        assert all(after[k]==state[k] for k in ('rules','routingVersion','default','domainRouting'))
        return after
    def check(config,want):
        with patch.object(N,'read_peers',return_value=client):
            req=dict(op='domain_preview',ref=one,host='example.org',rev=config['rev'],config=config['domainRouting'])
            assert C.domains(req)['target']==want
        assert N.assignments(dict(config,domainRouting=dict(d,enabled=False)),client)['10.8.1.1'] is None
        assert N.route_node(config,'node:1',2) is N.route_node(config,'client',1) is None
    with patch.object(N,'apply',side_effect=apply),patch.object(C,'cmd',side_effect=service),\
            patch.object(N,'namespace',return_value=(123,[],None,None)),patch.object(N,'attach'),\
            patch.object(N,'external_ip',return_value='8.8.4.1'),patch.object(N,'dns_probe',return_value=True),\
            patch.object(N,'start_import') as start:
        stale=dict(op='server_switch',id=1,enabled=False,rev=state['rev'])
        for invalid in (dict(stale,id=True),dict(stale,id=9),dict(stale,enabled=1),dict(stale,enabled=True)):
            reject(C.run,invalid)
        assert log==[]
        snapshot=N.snapshot(state)
        after=switch(1,False)
        assert log==[(2,2),('disable','mp-tunnel@1.service')]
        assert N.route_node(dict(after,_healthy=snapshot['_healthy']),'chain:1,2,3@300',1)==2
        check(after,'node:2')
        reject(C.run,stale)
        reject(C.probe,1,after)
        check(switch(2,False),'node:3')
        all_off=switch(3,False)
        check(all_off,'block')
        assert not N.monitored(all_off) and not N.dns_nodes(all_off) and log[-1]==(None,None)
        assert not C.subscriptions(dict(nodes={'3':dict(all_off['nodes']['3'],subscription=True)}))
        with patch.object(N,'stop_import') as stop,patch.dict(N._imports,{3:object()},clear=True):
            N.sync_imports(all_off)
            stop.assert_called_once_with(3)
            start.assert_not_called()
        config,bindings=N.xray_config(dict(all_off,domainRouting=dict(d,enabled=False)),
            {'a':dict(client=one,uuid=str(uuid.uuid4()),paused=False)},client)
        assert bindings=={} and json.loads(config)['dns']['servers'][0]['tag']=='dns-closed'
        # A transport failure must never reject, revert, or delay a switch.
        def admit(n):
            cfg=N.settings()
            row=cfg['nodes'][str(n)]
            N.health.record(n,row,row['ip'])
            N.dns_health.record(n,row,True)
            apply(cfg)
        old_log=list(log)
        with patch.object(N,'external_ip',side_effect=AssertionError) as probe,patch.object(N,'dns_probe') as dns:
            N.recheck.clear()
            pending=switch(3,True)
            assert N.recheck.is_set()
            assert log==old_log and not probe.called and not dns.called and not start.called
            check(pending,'block')
        with patch.object(N,'start_import',side_effect=RuntimeError):
            N.sync_imports(pending)
        assert not N.exit_off(N.settings(),3)
        check(pending,'block')
        N.sync_imports(pending)
        start.assert_not_called()
        with patch.object(N.time,'monotonic',return_value=N._retry_import[3][1]):
            N.sync_imports(pending)
        start.assert_called_once()
        admit(3)
        assert log[-1]==(3,3)
        N.recheck.clear()
        pending=switch(1,True)
        assert N.recheck.is_set() and log[-1]==(3,3)
        with patch.object(C,'cmd',side_effect=RuntimeError) as broken,patch.object(Path,'exists',return_value=False):
            C.start_missing(pending)
            C.start_missing(pending)
            assert broken.call_count==1
        assert not N.exit_off(N.settings(),1)
        apply(N.settings())
        assert log[-1]==(3,3)
        C._start_due.clear()
        with patch.object(Path,'exists',return_value=False):C.start_missing(pending)
        assert log[-1]==('enable','mp-tunnel@1.service')
        admit(1)
        assert log[-1]==(1,1)
        switch(2,True)
        admit(2)
        assert dict(N.settings(),rev=state['rev'])==state
        before=N.settings()
        with patch.object(N,'save',side_effect=OSError):
            reject(switch,1,False)
        assert N.settings()==before and log[-1]==(1,1)
        with patch.object(C,'LEG',root/'legacy'):
            C.LEG.touch()
            (root/'.owner').write_text(C.R.OWNER)
            other=copy.deepcopy(state)
            other['nodes']['0']=dict(name='Old',builtIn=True,code='CZ',ip='8.8.8.8')
            N.save(other)
            switch(0,False)
            assert log[-1]==('disable','awg-link.service')
            cfg=switch(0,True)
            with patch.object(Path,'exists',return_value=False):C.start_missing(cfg)
            assert ('enable','awg-link.service') in log
        print('PASS включение сохраняется без ожидания сети, ошибка запуска, повтор и возврат после первой проверки')
    print('PASS independent switches, no delay or direct fallback, Amnezia, Xray, DNS, rollback, stale requests, original exit')


def import_api(tmp,region):
    N.ROOT=Path(tmp);N.CONF=N.ROOT/'routes.json'
    N.save(dict(active={},nodes={},rev=1,rules={},default=None,next=1))
    url='https://example.org/subscription/test'
    def uri(key,name):return 'vless://'+key+'@example.org:443?security=tls#'+name
    secret=str(uuid.uuid4());other=str(uuid.uuid4())
    source=[uri(secret,'North'),uri(other,'West')]
    def request(op,**kwargs):
        return C.run(dict(op='outbound_'+op,rev=N.settings()['rev'],**kwargs))
    with patch.object(C.P,'candidates',return_value=[1,2,3]),patch.object(C.P,'check_slot'),\
         patch.object(N,'start_import'),patch.object(N,'attach'),patch.object(N,'detach'),\
         patch.object(N,'namespace',return_value=(1,[],[],0)),patch.object(N,'domain_binary'),\
         patch.object(E,'subscription_text',side_effect=lambda _: '\n'.join(source)),\
         patch.object(E,'resolve_outbound',return_value='8.8.8.8'),patch.object(N,'external_ip',return_value='1.1.1.1'):
        info=request('preview',source=url)
        assert url not in json.dumps(info) and secret not in json.dumps(info)
        items=[dict(uid=r['uid'],name=r['label'],code='CZ') for r in info['items']]
        items[0]['code']=region
        assert request('add',token=info['token'],items=items)['added']==[1,2]
        saved=N.settings()
        assert saved['nodes']['1']['code']==region and saved['nodes']['2']['code']=='CZ'
        assert 'active' not in saved and not saved['rules'] and secret not in N.CONF.read_text()
        assert all(i['already'] for i in request('preview',source=url)['items'])
        reject(request_token,request,info,items)
        source.reverse()
        request('refresh',id=1)
        assert N.settings()==saved
        source.pop()
        reject(request_id,request)
        assert N.settings()==saved
        # Фоновое обновление не должно раскрывать ссылку или ошибку
        # поставщика. Панель снимает предупреждение после успешной проверки.
        class Done(BaseException):pass
        due=Path(tmp)/'subscription-checks.json'
        due.write_text(json.dumps({C.hashlib.sha256(url.encode()).hexdigest():1}))
        with patch.object(C,'ROOT',Path(tmp)),patch.object(C.time,'sleep',side_effect=[None,Done()]):
            try:C.refresh_subscriptions()
            except Done:pass
        reply=C.server_status(saved)
        assert all(v['subscriptionIssue'] for v in reply['nodes'].values())
        assert url not in json.dumps(reply) and secret not in json.dumps(reply)
        newkey=str(uuid.uuid4())
        source.append(uri(newkey,'North'))
        with patch.object(N,'external_ip',side_effect=RuntimeError),patch.object(N,'start_import') as start:
            reject(request_id,request)
            assert start.call_count==1 and start.call_args.args[0]==3 and not N._trials
        assert N.settings()==saved
        request('refresh',id=2)
        fresh=N.settings()
        assert not any(v['subscriptionIssue'] for v in C.server_status(fresh)['nodes'].values())
        assert newkey in json.dumps(T.open_outbound(fresh['nodes']['1'])[0])
        assert fresh['nodes']['2']==saved['nodes']['2']
        assert fresh['rev']==saved['rev']+1
        source[-1]=uri(newkey,'Updated')
        request('refresh',id=1)
        renamed=N.settings()
        assert T.open_outbound(renamed['nodes']['1'])[0]['label']=='Updated'
        assert renamed['nodes']['1']['name']==fresh['nodes']['1']['name']
        source[-1]=uri(newkey,'Copy A')
        source.append(uri(newkey,'Copy B'))
        reject(request_id,request)
        assert N.settings()==renamed
        assert fresh['nodes']['1']['code']==region
    with W.app.test_client() as web,patch.object(W,'authorized',return_value=True),\
         patch.object(W,'send_control',side_effect=lambda q:(q,200)):
        headers={'X-MP':'1','Origin':'https://192.0.2.1'}
        def post(payload):return web.post('/api/transfer',base_url='https://192.0.2.1',json=payload,headers=headers).status_code
        params=dict(op='outbound_preview',source='test',rev=2)
        assert post(params)==200 and post(dict(params,other=True))==400
    print('PASS preview, one-time use, standby, subscription reordering, missing nodes, rollback, rotation, API')
def request_id(request):request('refresh',id=1)
def request_token(request,info,items):request('add',token=info['token'],items=items)
if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:server_routes(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:ordinary_gateways(Path(tmp))
    recovery_cases()
    interrupted_observations()
    port_conflict()
    isolated_failures()
    with tempfile.TemporaryDirectory() as tmp:monitor_recovery(Path(tmp))
    direct_reserve()
    priority();counters();background();health_waves();health_errors()
    with tempfile.TemporaryDirectory() as tmp:startup(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:tunnel_status(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:server_status(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:switches(Path(tmp))
    for region in ('CZ','RU'):
        with tempfile.TemporaryDirectory() as directory:import_api(directory,region)
