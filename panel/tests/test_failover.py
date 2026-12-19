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
        with patch.object(N,'health',N.ExitHealth(lambda:tick[0])):
            def result():return N.route_node(cfg,target,1)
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
            tick[0]+=96
            assert result() is None
            assert sample(tick[0],True)==2
    cfg=copy.deepcopy(st)
    cfg['domainRouting']=policy
    cfg['nodes']['2']['disabled']=True
    assert N.route_node(cfg,t,1)==N.DIRECT
    assert N.route_node(cfg,'node:2',1) is None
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
    reject(N.check_targets,dict(st,domainRouting=dict(d,default='node:4')))
    reject(C.remove_node,dict(confirm='N3'),st,3)
    def expect(*want):
        snap=N.snapshot(st)
        assert [N.route_node(snap,'chain:2,3,1'+s,1) for s in ('','@120','@300')]==list(want),tick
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
    sample(182,[2]);expect(3,2,2)
    sample(240,[2]);expect(3,2,2)
    sample(241,[2]);expect(3,3,2)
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
            route=next(r for r in json.loads(config)['route']['rules'] if 'domain_suffix' in r)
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
            assert N.route_node(snap,'node:2',1)==(2 if want[0]==2 else None)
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
    print('PASS повтор через 6 секунд, защита от запоздалых проверок и независимость быстрых выходов')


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
        assert set(reply)=={'nodes','observedAt','rev'} and 'private-' not in json.dumps(reply)
        first=reply['nodes']['1']
        assert first['health']=='up' and first['lastOk']==now and first['lastHandshake'] is None
        assert reply['nodes']['2']['health'] is None and reply['nodes']['2']['age'] is None
        assert reply['nodes']['4']['lastOk'] is None and reply['nodes']['4']['lastHandshake']==now-30
        assert read()==reply and tracker.rows==previous
        link.return_value=None
        tick[0]=30
        wall.return_value=now+30
        tracker.record(1,node,None)
        assert read()['nodes']['1']['health']=='checking'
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
        newkey=str(uuid.uuid4())
        source.append(uri(newkey,'North'))
        with patch.object(N,'external_ip',side_effect=RuntimeError),patch.object(N,'start_import') as start:
            reject(request_id,request)
            assert start.call_count==1 and start.call_args.args[0]==3 and not N._trials
        assert N.settings()==saved
        request('refresh',id=2)
        fresh=N.settings()
        assert newkey in json.dumps(T.open_outbound(fresh['nodes']['1'])[0])
        assert fresh['nodes']['2']==saved['nodes']['2']
        assert fresh['rev']==saved['rev']+1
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
    direct_reserve()
    priority();counters();background()
    with tempfile.TemporaryDirectory() as tmp:startup(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:server_status(Path(tmp))
    with tempfile.TemporaryDirectory() as tmp:switches(Path(tmp))
    for region in ('CZ','RU'):
        with tempfile.TemporaryDirectory() as directory:import_api(directory,region)
