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
    P.check_slot=lambda st,n:None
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
    N.save(st)
    return st,events,clients,files

def main(root):
    original,events,clients,files=fixture(root)
    phrase=secrets.token_urlsafe(24)
    raw=T.serial(original)
    archive=C.run(dict(op='export',phrase=phrase,rev=7))['archive']
    clients['10.8.1.5']=('CZ-New','test')
    live=copy.deepcopy(clients)
    T.live_files=lambda:(_ for _ in ()).throw(AssertionError('Do not read client profiles'))
    def call(op='settings_preview',**kwargs):
        q=dict(op=op,archive=archive,phrase=phrase,rev=N.settings()['rev'])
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
    assert N.settings()==dict(nodes={},rules={},default=None,active={},next=1,rev=8)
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
    refused(call,'settings_restore',selection=first,token=review['token'])
    refused(restore,choice(['3'],['WORK']),review)
    refused(call,'settings_restore',selection=first,confirm=True,token=review['token'],archive=T.seal(raw,phrase))
    assert not events
    with patch.object(P,'start',side_effect=RuntimeError('offline')):refused(restore,first,review)
    assert not T.journal().exists() and not N.path(3).exists() and N.settings()['rev']==8
    restore(first,review)
    state=N.settings()
    assert state['rules']=={'CZ':'CZ'} and state['active']=={'CZ':3} and state['default'] is None
    assert set(state['nodes'])=={'3'} and 'Endpoint' not in (N.path(3)/'link.conf').read_text()
    assert N.assignments(state,clients)['10.8.1.5']==3
    state['rules'].update(IL='CZ',KEEPME='CZ');N.save(state)
    before=(N.path(3)/'link.conf').read_bytes()
    events.clear()
    apply(choice(['1']))
    assert N.settings()['rules']['IL']=='CZ' and ('detach',3) not in events
    assert before==(N.path(3)/'link.conf').read_bytes()
    events.clear()
    with patch.object(P,'ingress',side_effect=AssertionError('Unselected exit')):
        review=apply(choice(rules=['IL'],default=True))
    assert len(review['routes'])==2 and N.settings()['rules']=={'KEEPME':'CZ','IL':'IL','CZ':'CZ'}
    assert N.settings()['default']=='IL' and not any(e[0] in ('start','detach') for e in events)
    print('PASS selective merge, missing dependency, plan binding, partial startup failure, independent default and prefix')
    state=N.settings();state['nodes']['1']['name']='Another';N.save(state)
    previous=(N.path(1)/'link.conf').read_bytes()
    assert next(v for v in call()['servers'] if v['key']=='1')['action']=='replace'
    replace=choice(['1']);review=plan(replace)
    assert review['servers'][0]['replaced']==['Another (1.1.1.1)']
    assert 'IL-' in review['affected'][0]['rules'] and 'без префикса' in review['affected'][0]['rules']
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
    state=N.settings();state['active']['IL']=4;N.save(state)
    switch=apply(choice(['1']))
    assert switch['affected'][0]['before'].startswith('IL-04') and N.settings()['active']['IL']==1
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
    call('restore',confirm=P.gateway(),clients=[v['id'] for v in migration['profiles']],token=migration['token'])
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

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')):
        main(Path(d))
