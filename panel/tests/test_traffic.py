"""No router, root daemon or external services. Exercise the graph from counters to API."""
import io,json,os,sqlite3,sys,tempfile,time,threading
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='192.0.2.1'
import control as C,network as N,web as W

a,b='a'*24,'b'*24
st=dict(nodes={'1':dict(uid='one'),'2':dict(uid='two')},rev=4)
keys=N.traffic_keys(st)
one,two=keys['exit1'],keys['exit2']

def message(*items):
    def number(v):
        return bytes([128|v&127])+number(v>>7) if v>=128 else bytes([v])
    def field(k,v):
        return number(k*8)+number(v) if isinstance(v,int) else number(k*8+2)+number(len(v))+v
    return b''.join(field(k,v) for k,v in items)

def frame(cid,tag,up,down,*,kind=0,source=b'10.8.1.2:9999',user=b'',closed=0):
    data=message((2,b'xray' if user else b'clients'),(6,source),(7,b'198.51.100.1'),
                 (8,b'private.example.org'),(10,user),(12,123000),(13,closed),
                 (16,up),(17,down),(19,tag),(21,tag),(21,b'path0'))
    return message((1,message((1,kind),(2,cid),(3,data))))

def delta(cid,up,down):
    return message((1,message((1,1),(2,cid),(4,up),(5,down))))

def read(client='',server='',period='day'):
    return C.run(dict(op='traffic',client=client,server=server,period=period,rev=4))['chart']

def result(*args):
    rows=read(*args)['bins']
    return [sum(r[i] for r in rows if r) for i in (0,1)]

def client_periods(path):
    # Use local midnight, including on a server configured outside UTC.
    start=int(time.mktime((2026,12,30,23,59,55,0,0,-1)))
    legacy=dict(a=[1000,2000,start-30],x=[30,50,start-20],raw=[400,600])
    path.write_text(json.dumps(dict(version=1,boot=N.ClientUsage.boot(),clients={a:legacy})))
    def amounts(row):
        return row['uploadBytes'],row['downloadBytes']
    def check(ref,total,today,month):
        data=meter.describe(ref,True,start,True)
        assert amounts(data)==total,data
        for key,expected in [('today',today),('month',month)]:
            part=data['periods'][key]
            assert amounts(part)==expected,part
            assert tuple(map(sum,zip(amounts(part['amnezia']),amounts(part['xray']))))==expected
        return data
    with patch.object(time,'time',return_value=start) as now:
        meter=N.ClientUsage(path)
        meter.amnezia(a,None,start)
        meter.amnezia(a,(450,670),start)
        check(a,(1080,2120),(0,0),(0,0))
        meter.amnezia(a,(460,700),start)
        meter.amnezia(a,(460,700),start)
        meter.xray(a,5,6,start)
        data=check(a,(1095,2156),(15,36),(15,36))
        assert amounts(data['periods']['today']['amnezia'])==(10,30)
        assert amounts(data['periods']['today']['xray'])==(5,6)
        meter.flush()
        meter=N.ClientUsage(path)
        assert meter.describe(a,True,start,True)==data
        now.return_value=start+10
        check(a,(1095,2156),(0,0),(15,36))
        meter.xray(a,4,9,start)
        meter.amnezia(a,(2,3),start)
        check(a,(1101,2168),(6,12),(21,48))
        missing=meter.describe(a,False,None,False)
        assert missing['incomplete'] and amounts(missing['periods']['today'])==(6,12)
        assert amounts(missing['periods']['today']['amnezia'])==(None,None)
        meter.amnezia(b,(0,0),0)
        meter.amnezia(b,(1,7),0)
        check(b,(1,7),(1,7),(1,7))
        meter.rekey(a,b)
        meter=N.ClientUsage(path)
        assert a not in meter.periods and a not in meter.records
        assert check(b,(1102,2175),(7,19),(22,55))['periods']['since']==start
        now.return_value=start+86410
        check(b,(1102,2175),(0,0),(0,0))
        meter.amnezia(b,(4,9),0)
        check(b,(1105,2177),(3,2),(3,2))
        meter.flush()
        with patch.object(N.ClientUsage,'boot',return_value='next-boot'):
            meter=N.ClientUsage(path)
            meter.amnezia(b,(7,12),0)
            check(b,(1112,2189),(10,14),(10,14))
            meter.flush()
            raw=json.loads(path.read_text())
            raw['periods'][b]['today'][0]=-1
            path.write_text(json.dumps(raw))
            meter=N.ClientUsage(path)
            meter.amnezia(b,(7,12),0)
            check(b,(1112,2189),(0,0),(0,0))
            meter.rekey(b,None)
            assert not N.ClientUsage(path).periods and not meter.records
    print('PASS client counters, migration, both protocols, rollover, restart, rekey, damaged period and deletion')

def events(path):
    h=N.history=N.TrafficHistory(path)
    plan=N.SwitchPlan()
    plan.port=5555;plan.secret='test'
    # All events here are local fixtures. No listening socket is needed.
    with patch('socket.socket') as socket:
        socket.return_value.__enter__.return_value.getsockname.return_value=('127.0.0.1',5556)
        x=N.XrayMeter({'profile':b},keys)
    t=N.XrayMeter({'10.8.1.2':a},keys,(1,plan))
    t.events(frame(b'flow1',b'exit1',5,30))
    t.events(delta(b'flow1',10,20))
    t.events(frame(b'flow2',b'exit2',100,350)+frame(b'flow3',b'exit221',70,40))
    t.events(frame(b'flow4',b'exit2',600,60,source=b'10.8.1.77:777'))
    t.events(frame(b'blocked',b'closed',4000,6000)+frame(b'panel',b'panel',999,999))
    t.events(frame(b'flow1',b'exit1',30,70,kind=2))
    t.events(frame(b'flow1',b'exit1',30,70,closed=1)+message((2,1)),initial=True)
    t.events(delta(b'flow1',30,70))
    x.events(frame(b'id',b'exit2',30,100,user=b'profile'))
    x.events(delta(b'id',3,7))
    h.flush()
    assert not h.error and path.stat().st_mode&0o777==0o600
    assert result(a,'1')==[70,30] and result(a,'2')==[350,100]
    assert result(b,'1')==[0,0] and result(b,'2')==[107,33]
    assert result('','2')==[457,133] and result(a,'direct')==[40,70]
    assert result()==[567,233]
    with patch.multiple(N,_domain_plan=plan,_domain_meter=t):
        N.observe_amnezia(st,{'10.8.1.2':('A',a),'10.8.1.3':('B',b)},1,None)
        assert t is N._domain_meter
        t.events(frame(b'flow1',b'exit1',30,70,closed=1),initial=True)
        h.flush()
        assert result()==[567,233]
    assert N.usage.row(a)['x']==[0,0,0] and N.usage.row(b)['x']==[33,107,123]
    assert all(s not in path.read_bytes() for s in [b'private.example',b'10.8.1.2',b'198.51',b'profile',b'flow1'])
    with patch.object(N,'settings',return_value=dict(st,nodes={'1':dict(uid='replacement')})):
        assert result(a,'1')==[0,0]
    h.replace_client(a,'c'*24)
    h.flush()
    assert result('c'*24,'2')==[350,100] and result(a,'2')==[0,0]
    assert result()==[567,233]
    print('PASS TUN and Xray, reconnect, fallback, simultaneous filters, rekey, isolation, no browsing history')

def clock(path):
    h=N.history=N.TrafficHistory(path)
    base=1800000000
    with patch.object(time,'time',return_value=base) as now:
        assert read() is None
        h.flush()
        assert read()['bins']==[None]*23+[[0,0]]
        assert read()['since']==base and read()['partial']==[]
        assert read('','','hour')['bins']==[None]*59+[[0,0]]
        for i in range(1440):
            now.return_value=base+i*60
            h.add(a,one,1,i+1)
            h.flush()
        hourly=read(a,'1')
        assert hourly['start']==base and hourly['partial']==[] and hourly['step']==3600
        assert hourly['bins']==[[sum(range(1+i*60,61+i*60)),60] for i in range(24)]
        assert read(a,'1','hour')['bins']==[[i+1,1] for i in range(1380,1440)]
        now.return_value+=60
        N.history=N.TrafficHistory(path)
        N.history.flush()
        assert result()==[sum(range(2,1441)),1439]
        with sqlite3.connect(path) as db:
            assert db.execute('SELECT min(m) FROM bytes').fetchone()[0]==base//60+1
            assert db.execute('SELECT count(*) FROM minutes').fetchone()[0]==1440
        now.return_value+=86400
        N.history.flush()
        assert result()==[0,0] and read()['bins'][:-1]==[None]*23
        assert path.stat().st_size<2*1024*1024
    print('PASS rolling 60 minutes, 24 hourly sums, measured zero, gaps, restart, deletion after 24 hours')

def counter(path):
    h=N.history=N.TrafficHistory(path)
    h.ordinary({a:one})
    for pair in [(500,1000),(540,1100),(1,2),(21,32)]:h.native({a:pair})
    prior=h.plain
    h.ordinary({a:two})
    h.native({a:(45,54)},prior)
    assert a not in h.raw
    h.native({a:(111,222)})
    h.native({a:(121,242)})
    h.ordinary({})
    h.native({a:(901,992)})
    with patch.object(sqlite3,'connect',side_effect=sqlite3.OperationalError('no space')):
        h.flush()
        assert read() is None
    h.flush()
    assert result(a,'1')==[130,60] and result(a,'2')==[20,10]
    assert read()['partial']==[23]
    with patch.object(N,'apply',side_effect=AssertionError),patch.object(N,'cmd',side_effect=AssertionError):
        with C.busy:
            assert result()==[150,70]
            for bad in [dict(client='*'),dict(client=[]),dict(server='5'),dict(server='direct OR 1'),dict(server={}),
                        dict(period='week'),dict(rev=3),dict(extra=True)]:
                try:C.run({**dict(op='traffic',client='',server='',period='hour',rev=4),**bad})
                except C.Reject:continue
                raise AssertionError(bad)
    print('PASS peer resets, switch boundaries, disk failure and recovery, read-only API without writer lock')

def handoff(path):
    h=N.history=N.TrafficHistory(path)
    plan=N.SwitchPlan(True)
    plan.port=5555;plan.secret='test'
    meter=N.XrayMeter({'10.8.1.2':a},keys,(1,plan))
    for i,tag in enumerate(('ech-','ech-unknown-','http-ip-')):
        meter.events(frame(str(i).encode(),(tag+a+'-221-1').encode(),555,888))
    N.read_guard_usage(io.BytesIO(b'5 0 500\n0 -2 23\n1 40 15\n0 102 51\n'),[(a,one),(b,two)],h)
    h.flush()
    assert result(a,'1')==[51,102] and result(b,'2')==[15,40] and result()==[66,142]
    with patch.multiple(N,_domain_plan=None,_domain_meter=None):
        N.observe_amnezia(st,{'10.8.1.2':('A',a)},1,None)
        h.native({a:(8,9)})
        h.native({a:(18,29)})
        h.flush()
        assert result(a,'other')==[20,10] and result(a,'1')==[51,102] and read()['partial']==[23]
    print('PASS worker hand-off, account only once, unavailable meter never guesses the server')

def http():
    web=W.app.test_client()
    q=dict(op='traffic',client=a,server='2',period='hour',rev=4)
    def post(data,origin=W.ORIGIN):
        return web.post('/api/manage',json=data,base_url=W.ORIGIN,headers={'X-MP':'1','Origin':origin}).status_code
    with patch.object(W,'send_control',return_value={}) as api:
        assert post(q)==401 and not api.called
        with patch.object(W,'authorized',return_value=True) as auth:
            assert post(q,'https://other.example')==403 and post(dict(q,extra=True))>=400 and not api.called
            auth.reset_mock()
            assert post(q)==200 and api.call_args.args[0]==q
            auth.assert_called_once_with(touch=False)
        api.reset_mock()
        q=dict(op='resources',period='now',rev=4)
        assert post(q)==401 and not api.called
        with patch.object(W,'authorized',return_value=True) as auth:
            assert post(q,'https://other.example')==403
            assert post(dict(q,server='1'))>=400 and post(dict(q,period='month'))>=400 and not api.called
            auth.reset_mock()
            assert post(q)==200 and api.call_args.args[0]==q
            auth.assert_called_once_with(touch=False)
    print('PASS graph is admin-only and background updates do not extend a session')

def client_snapshot():
    # A large status poll still fits the dashboard reply limit, but not
    # the limit for small control messages.
    meter=N.ClientUsage()
    meter.amnezia(a,(0,0),100)
    meter.amnezia(a,(500000000,100000000),101)
    meter.xray(a,1100000000,9000000000,102)
    row=meter.describe(a,True,101,True)
    peers={f'{i:024x}':dict(name=f'Client {i}',address=f'10.8.{i//250}.{i%250+1}',**row) for i in range(800)}
    payload=json.dumps(dict(clientStats=peers)).encode()+b'\n'
    assert len(payload)>500000
    with patch.object(W,'authorized',return_value=True),patch('socket.socket') as sock:
        sock.return_value.__enter__.return_value.makefile.return_value=io.BytesIO(payload)
        reply=W.app.test_client().post('/api/manage',base_url=W.ORIGIN,headers={'X-MP':'1','Origin':W.ORIGIN},
                                       json=dict(op='server_status',rev=4,includeClients=True))
        assert reply.status_code==200 and reply.get_json()['clientStats']==peers
    print('PASS large client snapshot returned intact')

def resource_history(path):
    h=C.ResourceHistory(path)
    with patch('builtins.open',return_value=io.StringIO('cpu  10 20 30 40 50 60 70 80 90 100\ncpu0 123\n')):
        assert h.cpu()==(10,20,30,40,50,60,70,80)
    with patch('builtins.open',return_value=io.StringIO('MemTotal: 1024 kB\nMemFree: 5 kB\nMemAvailable: 400 kB\n')):
        assert h.memory()==(400*1024,1024**2)
    with patch.object(os,'statvfs') as fs:
        fs.return_value.f_blocks=110
        fs.return_value.f_bfree=40
        fs.return_value.f_bavail=30
        fs.return_value.f_frsize=4096
        assert h.disk()==(30*4096,100*4096)
        fs.assert_called_once_with('/')
    base=1800000000
    def sample(i,used,idle,cores=4,ram=(25,100),disk=(10,100)):
        h.sample(base+i,i,(used,0,0,idle,0,0,0,0),cores,ram,disk)
    def report(i,period='hour'):
        with patch.object(time,'time',return_value=base+i),patch.object(C,'resources',h):
            return C.run(dict(op='resources',rev=1,period=period))
    sample(0,0,0)
    assert report(0,'now')['current']['cpu'] is None and not report(0)['chart']['overall']
    for i in range(1,61):
        sample(i,20*min(50,i)+100*max(0,i-50),80*min(50,i),ram=(25 if i<=30 else 50,100))
    with C.busy,patch.object(N,'apply',side_effect=AssertionError),patch.object(N,'settings',side_effect=AssertionError):
        first=report(60)
        assert first['current']['cpu']==100 and first['current']['ram']['used']==50
        assert first['chart']['bins'][-1]==dict(cpu=[33.33,100],ram=[62.5,75],disk=[90,90],high=10)
        assert len(first['chart']['bins'])==60 and first['chart']['partial']==[]
        assert report(61)['chart']['partial']==[] and 'chart' not in report(61,'now')
    for change in (dict(rev=True),dict(period='week'),dict(extra=1)):
        try:
            with patch.object(C,'resources',h):C.run({**dict(op='resources',period='hour',rev=1),**change})
            raise AssertionError('invalid query accepted')
        except C.Reject:pass
    # Give the second minute more ticks. Averaging the two percentages
    # would produce 66.67%, but the CPU was busy for 14000/18000 ticks.
    for i in range(61,121):sample(i,2000+(i-60)*200,4000)
    day=report(120,'day')['chart']
    assert len(day['bins'])==24 and day['overall']==day['bins'][-1] and day['partial']==[]
    assert day['overall']['cpu']==[77.78,100] and day['overall']['high']==70
    assert report(125,'now')['current'] is None
    h.persist(base+120)
    assert not h.error and path.stat().st_mode&0o777==0o600
    h=C.ResourceHistory(path)
    h.persist(base+120,load=True)
    assert report(120,'day')['chart']==day
    print('PASS 20/100% trace, weighted CPU, peaks, RAM, filesystem reserve, restart and lock-free reads')
    sample(180,0,0)
    sample(181,2,98,ram=None)
    sample(182,1,0,ram=None)
    assert report(182,'now')['current']['cpu'] is None
    sample(183,20,200,cores=2,ram=None)
    assert report(183,'now')['current']['cpu'] is None
    tail=report(183)['chart']
    assert tail['bins'][-2] is None and tail['partial']==[58,59]
    assert tail['bins'][-1]['cpu']==[2,2] and tail['bins'][-1]['ram'] is None
    h.sample(base+184,184,(21,2,3,201,2,4,5,7),2,None,(0,0))
    live=report(184,'now')['current']
    assert live['cpu']==60 and live['ram'] is None and live['disk'] is None
    # Loss of storage does not stop sampling or block other operations.
    with patch.object(sqlite3,'connect',side_effect=sqlite3.OperationalError('full')):
        h.persist(base+184)
        assert report(184)['temporary'] and h.dirty
    h.persist(base+184)
    assert not report(184)['temporary'] and not h.dirty
    sample(86461,0,0)
    h.persist(base+86461)
    assert set(h.rows)=={base//60+3,base//60+1441}
    with sqlite3.connect(path) as db:
        assert {i for i, in db.execute('select m from samples')}==set(h.rows)
    print('PASS gaps, tick resets, changed core count, full disk, retry and 24-hour eviction')

def policies():
    peers={'10.8.1.1':('CZ-Phone',a),'10.8.1.2':('CZ-Tablet',b),'10.8.1.3':('IL-Home','c'*24)}
    common=dict(list='site',target='direct',client='')
    own=dict(list='site',target='node:2',client=a)
    d=dict(enabled=True,default='direct',unknown='client',confirmed='direct',
           lists=[dict(id='site',name='Example',domains=['example.org'],subdomains=True)],rules=[common,own])
    state=dict(st,domainRouting=d,default='1',routingVersion=2,rules=dict(CZ='1',IL='2'))
    def decisions(metered):
        plan=N.SwitchPlan(metered)
        raw,allowed,direct=N.domain_config(state,peers,plan)
        per_client={ref:[] for _,ref in peers.values()}
        for r in json.loads(raw)['route']['rules']:
            tag=r.pop('outbound',None)
            value=plan.selected.get(tag,tag)
            sources=r.pop('source_ip_cidr',None)
            for addr,(_,ref) in peers.items():
                if sources and addr+'/32' not in sources:continue
                matched=value and N._GUARD_METER.fullmatch(value)
                if matched:assert matched[1]==ref
                per_client[ref].append((r,value.replace(ref+'-','') if value else value))
        return per_client,allowed,direct
    with patch.object(N,'health',N.ExitHealth(lambda:0)):
        for n in (1,2):N.health.record(n,state['nodes'][str(n)],True)
        for paused in ([],[b]):
            state['paused']=paused
            for target in ('direct','block','client','node:2','chain:1,2'):
                common['target']=target
                for off in ((),('1',),('1','2')):
                    state['nodes']={k:dict(v,disabled=k in off) for k,v in st['nodes'].items()}
                    assert decisions(True)==decisions(False),(paused,target,off)
        # List contents no longer consume the per-client label budget.
        common['target']='direct'
        state.update(nodes=st['nodes'],paused=[])
        peers={f'10.8.1.{n}':('CZ-Phone',f'{n:024x}') for n in range(1,151)}
        d['lists'][0]['domains']=[f'long-domain-{n}.example.org' for n in range(500)]
        plan=N.SwitchPlan(True)
        expanded=N.domain_config(state,peers,plan)
        assert plan.metered and expanded[0].count('long-domain-499.example.org')==1
        assert decisions(True)==decisions(False)
        # Still fall back if the labels themselves exceed the guard.
        d['lists']=[dict(id=str(i),name=str(i),domains=[f's{i}.test'],subdomains=True) for i in range(64)]
        d['rules']=[dict(common,list=g['id']) for g in d['lists']]
        plan=N.SwitchPlan(True)
        expanded=N.domain_config(state,peers,plan)
        assert not plan.metered and expanded==N.domain_config(state,peers,N.SwitchPlan())
    print('PASS metering preserves routing order and stays enabled on large shared lists')

def concurrent(path):
    h=N.history=N.TrafficHistory(path)
    h.flush()
    def produce():
        for _ in range(5000):h.add(a,two,3,7)
    threads=[threading.Thread(target=produce) for _ in range(6)]
    for t in threads:t.start()
    while any(t.is_alive() for t in threads):
        h.flush()
        assert len(read()['bins'])==24
    for t in threads:t.join()
    h.flush()
    assert result(a,'2')==[210000,90000]
    print('PASS 30000 concurrent events, exact aggregate after flush')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp,patch.object(N,'settings',return_value=st),patch.object(N,'usage',N.ClientUsage()):
        client_periods(Path(tmp)/'usage.json')
        with patch.object(time,'time',return_value=1800000000):
            for fn in (events,clock,counter,handoff,concurrent):fn(Path(tmp)/(fn.__name__+'.sqlite3'))
        http()
        client_snapshot()
        resource_history(Path(tmp)/'resources.sqlite3')
        policies()
