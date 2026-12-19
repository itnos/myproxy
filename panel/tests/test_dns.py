"""Offline tests for per-owner DNS decisions, synthetic time, no live network."""
import copy,json,os,subprocess,sys,uuid
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='192.0.2.1'
import network as N,control as C

clients={'10.8.1.1':('CZ-One','a'*24),'10.8.1.2':('IL-Two','b'*24),
         '10.8.1.3':('CZ-Paused','c'*24),'10.8.1.4':('ZZ-Unknown','d'*24)}
links={str(i)*24:dict(client=k*24,uuid=str(uuid.uuid4()),paused=False)
       for i,k in enumerate('aabcd',1)}
d=dict(enabled=True,default='direct',unknown='direct',lists=[],rules=[],dns=dict(servers=[2,1,3],delay=60))
st=dict(routingVersion=2,rules={'CZ':'1','IL':'2'},default=None,paused=['c'*24],
        nodes={str(i):dict(name='N'+str(i),ip='8.8.4.'+str(i)) for i in (1,2,3)},domainRouting=d)
def reject(fn,*args):
    try:fn(*args)
    except (N.DomainError,C.Reject):return
    raise AssertionError('Invalid DNS setting accepted')
def validation():
    for bad in (None,False,{},[],dict(servers=[1]),dict(servers=[1],delay=60,target='direct')):
        reject(N.domain_settings,dict(d,dns=bad))
    for bad in ([1,1],[None],['1'],[False],[2.0],[3,'direct'],[-1],[221],list(range(33)),'direct'):
        reject(N.domain_settings,dict(d,dns=dict(servers=bad,delay=60)))
    for bad in (0,True,60.,'60',30,59,61,1799,1801,1860,None):
        reject(N.domain_settings,dict(d,dns=dict(servers=[1],delay=bad)))
    N.domain_settings(dict(d,dns=dict(servers=[0,220],delay=300)))
    reject(N.check_targets,dict(st,nodes={'1':{},'2':{}}))
    off=dict(st,domainRouting=dict(d,enabled=False))
    assert not N.dns_nodes(off) and N.dns_node(off,1)==1
    assert N.referenced_nodes(off)=={1,2,3}
    reject(C.remove_node,dict(confirm='N3'),off,3)
    old=copy.deepcopy(st)
    del old['domainRouting']['dns']
    assert N.dns_nodes(old)=={1,2,3} and N.dns_node(old,2) is None
    assert N.dns_node(old,0) is None and N.dns_node(st,None) is None
    assert N.dns_node(st,N.DIRECT) is None
    assert N.dns_nodes(st)=={1,2,3} and not N.monitored(st)
    assert 'th dport 53 counter drop' in N.direct_guard('wan','8.8.4.4')
    assert 'th dport 53 counter drop' in N.xray_guard({221:('wan','8.8.4.4',int(N.mark(221)))})
def check(snapshot,want):
    assert [N.dns_node(snapshot,i) for i in [1,2]]==want
    raw,permitted,direct=N.domain_config(snapshot,clients)
    assert direct and permitted=={'10.8.1.1':1,'10.8.1.2':2}
    rules=json.loads(raw)['route']['rules']
    for i,n in enumerate(want,1):
        item=next(r for r in rules if '10.8.1.%s/32'%i in r.get('source_ip_cidr',[]))
        assert item['port']==53 and set(item['network'])=={'udp','tcp'}
        assert item.get('outbound')==('exit'+str(n) if n is not None else None)
        assert item['action']==('route' if n is not None else 'reject')
    with patch.object(N.R,'route',return_value=('wan','8.8.4.4')):
        raw,_=N.xray_config(snapshot,links,clients)
    model=json.loads(raw)
    assert model['route']['default_domain_resolver']=='dns-closed'
    assert {u['name'] for u in model['inbounds'][0]['users']}=={str(i)*24 for i in (1,2,3)}
    for r in model['dns']['servers']:
        if r['tag']=='dns-closed':assert r['type']=='hosts' and r['path']==['/dev/null']
        else:assert r['detour'] in {'exit'+str(n) for n in want if n is not None}
    for i,n in enumerate([want[0],*want],1):
        rows=[r for r in model['route']['rules'] if str(i)*24 in r.get('auth_user',[])]
        if n is None:assert rows[0]['action']=='reject' and rows[1]['action']=='reject'
        else:assert rows[0]['server']=='resolver'+str(n) and rows[1]['outbound']=='exit'+str(n)
        assert rows[1]['port']==53
    if sys.platform=='linux' and os.environ.get('MYPROXY_TEST_SING_BOX'):
        subprocess.run([os.environ['MYPROXY_TEST_SING_BOX'],'check','-c','stdin'],input=raw,text=True,check=True)
def startup():
    for policy in ({'mode':'auto'},dict(servers=[2,3],delay=300)):
        config=dict(st,domainRouting=dict(d,dns=policy))
        now=[0]
        N._applied.clear()
        N.dns_health=N.ExitHealth(lambda:now[0])
        for n in (1,2,3):N.dns_health.record(n,st['nodes'][str(n)],False)
        assert N.dns_node(config,1) is None
        N.dns_health.record(2,st['nodes']['2'],True)
        assert N.dns_node(config,1)==2
        N._applied[N.dns_key(1,N.dns_policy(config))]=2
        now[0]+=6
        N.dns_health.record(1,st['nodes']['1'],True)
        assert N.dns_node(config,1)==1
    print('PASS первый успешный ответ DNS после запуска сразу разрешает приоритетный сервер')

def timing(delay):
    now=[0]
    N.dns_health=N.ExitHealth(lambda:now[0])
    N._applied.clear()
    d['dns']['delay']=delay
    def tick(good,expected):
        for n in (1,2,3):
            row=st['nodes'][str(n)]
            N.health.record(n,row,'8.8.8.8')
            N.dns_health.record(n,row,n in good)
        snap=N.snapshot(st)
        actual=[N.dns_node(snap,n) for n in (1,2)]
        assert actual==expected,(now,actual,expected)
        N._applied.update(N.routing_health(snap))
        for n,out in enumerate(expected,1):N._applied[N.dns_key(n,d['dns'])]=out
        assert [N.applied_dns(st,n) for n in (1,2)]==expected
        now[0]+=30
        return snap
    check(N.snapshot(st),[None,None])
    before=tick([1,2,3],[1,2])
    for _ in range(delay//30):tick([2,3],[1,2])
    check(tick([2,3],[2,2]),[2,2])
    check(before,[1,2])
    for _ in range(delay//30):tick([3],[2,2])
    check(tick([3],[3,3]),[3,3])
    for _ in range(delay//30):tick([],[3,3])
    check(tick([],[None,None]),[None,None])
    for _ in range(4):tick([1,2,3],[1,2])
    check(tick([1,2,3],[1,2]),[1,2])
    # A freshly replaced server cannot inherit the old DNS result.
    swapped=copy.deepcopy(st)
    swapped['nodes']['1']['uid']='replacement'
    assert N.dns_node(swapped,1)==2
    now[0]+=96
    assert N.dns_node(st,1)==1
    assert N.dns_node(N.snapshot(st,previous={}),1) is None
    assert N.dns_node(swapped,1) is None
def automatic():
    # Updating an enabled installation without saved reserves uses all exits.
    orig=copy.deepcopy(st)
    del orig['domainRouting']['dns']
    assert N.dns_order(orig)==[1,2,3] and N.dns_nodes(orig)=={1,2,3}
    assert N.referenced_nodes(orig)==set()
    policy=orig['domainRouting']
    explicit=dict(orig,domainRouting=dict(policy,dns={'mode':'auto'}))
    assert N.dns_policy(explicit)==N.dns_policy(orig)
    assert N.domain_settings(explicit['domainRouting'])==explicit['domainRouting']
    for bad in [dict(mode='disabled'),dict(mode='auto',servers=[2]),dict(mode='auto',delay=60),
                dict(mode='auto',target='direct'),dict(mode='direct'),dict(servers=[],delay=300)]:
        reject(N.domain_settings,dict(policy,dns=bad))
    off=dict(orig,domainRouting=dict(policy,enabled=False))
    main=dict(orig,domainRouting=dict(policy,dns=dict(servers=[],delay=60)))
    N.domain_settings(main['domainRouting'])
    for item in (main,off):
        assert not N.dns_nodes(item) and N.dns_node(item,2)==2
        assert N.referenced_nodes(item)==set()
        with patch.object(N.R,'route',return_value=('wan','8.8.4.4')):
            model=json.loads(N.xray_config(item,links,clients)[0])
        assert {r['tag'] for r in model['dns']['servers']}=={'resolver1','resolver2'}
    now=[0]
    N._applied.clear()
    N.dns_health=N.ExitHealth(lambda:now[0])
    check(N.snapshot(orig),[None,None])
    for n in [1,2,3]:N.dns_health.record(n,orig['nodes'][str(n)],True)
    check(N.snapshot(orig),[1,2])
    N._applied=N.routing_health(N.snapshot(orig))
    for i in (1,2):N._applied[N.dns_key(i,N.dns_policy(orig))]=i
    for t in [30,60,90]:
        now[0]=t
        for n in [1,2,3]:N.dns_health.record(n,orig['nodes'][str(n)],n!=1)
        check(N.snapshot(orig),[1 if t<90 else 2,2])
    orig['dnsOrder']=[3,1,2]
    check(N.snapshot(orig),[3,2])
    assert N.dns_order(dict(orig,dnsOrder=[221,'2',3,3,False,0]))==[3,1,2]
    sample=copy.deepcopy(orig)
    sample['rev']=5
    sample['nodes']['3'].update(code='FR',imported='xray')
    def check_before_detach(cfg):
        assert not detach.called
        assert N.dns_node(cfg,1)==2
    with patch.object(N,'namespace',return_value=(0,[],[],0)),patch.object(N,'detach') as detach,patch.object(N,'save') as save, \
         patch.object(N,'settings',return_value=orig),patch.object(N,'apply',side_effect=check_before_detach) as applied:
        assert C.remove_node(dict(confirm='N3'),sample,3)['ok']
        assert applied.called and detach.called and save.called and sample['dnsOrder']==[1,2]
    check(N.snapshot(sample),[2,2])
    # Reusing a low number must not move the new arrival ahead of older exits.
    sample['nodes'].pop('1')
    N.register_exit(sample,12,dict(uid='x'))
    N.register_exit(sample,1,dict(uid='y'))
    assert N.dns_order(sample)==[2,12,1]
    N.register_exit(sample,12,dict(uid='replaced'))
    assert N.dns_order(sample)==[2,12,1]
    assert N.dns_nodes(sample)=={1,2,12}
    assert N.dns_node(sample,1)==2
    sample['domainRouting']=dict(policy,dns=dict(servers=[12],delay=120))
    N.register_exit(sample,4,dict(uid='z'))
    assert 4 not in N.dns_nodes(sample) and N.referenced_nodes(sample)=={12}
    assert N.dns_node(sample,1) is None
    print('PASS automatic DNS, legacy defaults, explicit manual, removal and slot reuse')


validation()
startup()
automatic()
for wait in N.DELAYS:timing(wait)
print('PASS DNS validation, references, owner priority, fail-closed, Xray, delays and recovery')
