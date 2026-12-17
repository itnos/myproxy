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
st=dict(rev=5,active={'CZ':1,'IL':2},nodes={str(i):dict(name='N'+str(i),ip='8.8.4.'+str(i)) for i in (1,2,3)},
        rules={'CZ':'CZ','IL':'IL'},default=None,domainRouting=d)
def reject(fn,*args):
    try:fn(*args)
    except (N.DomainError,C.Reject):return
    raise AssertionError('Accepted unsafe value')
def priority():
    tick=[0]
    N.health=N.ExitHealth(lambda:tick[0])
    for bad in ('node:-1','node:221','node:1@120','chain:1,1','chain:1,02','chain:2,direct',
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
        draft=dict(d,rules=[dict(rules[1],target='country:CZ')],unknown='client',confirmed='client')
        q=dict(op='domain_preview',host='example.org',ref=one,rev=5,config=draft)
        result=C.domains(q)
        assert result['target']=='country:CZ' and result['saved']['target']=='node:2'
        assert result['saved']['chain']=='chain:2,3,1'
        st['paused']=[one]
        assert C.domains(q)['blocked']
        del st['paused']
    tick[0]+=96
    expect(None,None,None)
    print('PASS 60/120/300s delays, short failure, 120s stable return, stale probes, same AWG/Xray owner, no fallback')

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

def import_api(tmp):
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
        assert request('add',token=info['token'],items=items)['added']==[1,2]
        saved=N.settings()
        assert not saved['active'] and not saved['rules'] and secret not in N.CONF.read_text()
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
    priority();counters()
    with tempfile.TemporaryDirectory() as directory:import_api(directory)
