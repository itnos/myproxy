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
    assert N.classify('cZ-Алекс',before)=='3' and N.classify('Unknown-Router',before)=='1'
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
    N.save(old)
    args=dict(format='json') if plain else dict(phrase=secrets.token_urlsafe(24))
    args['archive']=request('export',theme='dark',**args)['archive']
    data=T.read_archive(args)
    assert data['routes']==old and data['theme']=='dark'
    if plain:assert '30 мин' in json.loads(args['archive'])['overview']['Выходы']['Дом']
    # Фильтр переноса оставляет назначения только выбранного владельца.
    with patch.object(P,'candidates',return_value=range(1,221)):
        moved,_=T.route_plan(data,old,C,local=False)
    moved.pop('clientExits',None)
    selected=T.with_client_state(moved,data,[one['ref']])
    assert selected['clientExits']=={one['ref']:key}
    for bad in [dict(clientExits={one['ref']:'missing'}),dict(exitProfiles={}),dict(clientExits={'x':'IL'})]:
        refused(T.route_plan,dict(data,routes=dict(old,**bad)),old,C,local=True)
    def restore(sel):
        token=request('settings_plan',**args,selection=sel)['token']
        return request('settings_restore',**args,selection=sel,token=token,confirm=True)
    request('settings_reset',confirm='ОЧИСТИТЬ')
    info=request('settings_preview',**args)
    assert info['exitProfiles']==old['exitProfiles'] and set(info['assignments'])=={one['ref'],two['ref']}
    refused(restore,dict(choice(),assignments=[one['ref']]))
    sel=dict(choice(list(old['nodes']),list(old['rules']),True),assignments=[one['ref']],theme=True)
    assert restore(sel)['theme']=='dark'
    restored=N.settings()
    assert restored['clientExits']=={one['ref']:key}
    assert restored['nodes']['4']['disabled']
    for field in ('default','rules','exitProfiles'):assert restored[field]==old[field]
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
    for fn in [ordinary,lifecycle,policies,failover,lambda root:backup(root,True),lambda root:backup(root,False)]:
        with tempfile.TemporaryDirectory() as tmp,patch.object(N,'health',N.ExitHealth()),patch.object(N,'dns_health',N.ExitHealth()),patch.object(N,'_applied',{}):
            fn(Path(tmp))
