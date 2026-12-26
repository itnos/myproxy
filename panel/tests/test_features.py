"""Offline pairing, deletion and restore. Run with unshare -n."""
import os,sys,time,json,secrets,base64,copy,tempfile
from unittest.mock import patch
from pathlib import Path
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base))
import control as C, network as N, reverse as P, transfer as T
R=N.R
assert __debug__ and os.readlink('/proc/self/ns/net')!=os.readlink('/proc/1/ns/net')
# Ядро Linux может добавлять выключенные туннели в новое пространство имён.
assert all(v['ifname']=='lo' or v['operstate']=='DOWN' for v in json.loads(R.cmd('ip','-j','link')))
assert not R.cmd('ip','route','show','default') and not R.cmd('ip','-6','route','show','default')
def denied(fn,*args):
    try:fn(*args)
    except (P.PairError,C.Reject):return
    raise AssertionError('expected rejection')
def fresh():
    return dict(nodes={},active={},rules={},next=1,rev=1,default=None)
def fake_amnezia(port):
    key,pub=P.keypair();other,client=P.keypair();psk=P.shared().splitlines()[0]
    return dict(zip(T.FILES,[
      f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = {port}\nPrivateKey = {key.strip()}\n[Peer]\nPublicKey = {client}\nPresharedKey = {psk}\nAllowedIPs = 10.8.1.2/32\n',
      json.dumps([dict(clientId=client,userData=dict(clientName='TEST'))]),key,pub+'\n',psk+'\n']))
def main(d):
    N.BASE=base;N.B=N.BASE/'bin';N.ROOT=d;N.CONF=d/'routes.json';N.LEG=d/'legacy'
    N.save(fresh());R.put(d/'gateway','8.8.8.8')
    C.netparse=lambda v,s:v
    P.route4=lambda addr:('eth0',P.gateway())
    P.start=lambda n:None
    N.detach=lambda n,ns:None
    N.apply=lambda *args:None
    N.namespace=lambda:(0,[],[],47777)
    N.nft=lambda *args:None
    C.probe=lambda n,s:True
    request=dict(op='invite',host='9.9.9.9',name='CZ-01',code='CZ',prefix='CZ',rev=1)
    result=C.run(request)
    meta=json.loads((base/'repository.json').read_text())
    assert 'https://github.com/itnos/myproxy/releases/download/'+meta['ref']+'/install-exit.sh' in result['command']
    assert 'bash "$f" 8.8.8.8 join 9.9.9.9 ' in result['command']
    assert 'sha256sum' in result['command'] and meta['sha256'] in result['command']
    denied(C.run,request)
    assert result['token'] not in result['command']+(d/'pending.json').read_text()+str(P.view())
    C.run(dict(op='revoke',id=result['pending']['id'],rev=1))
    assert not P.view()
    C.run(request)
    with patch('time.time',return_value=time.time()+610):assert not P.view()
    out=C.run(request)
    sk,pk=P.keypair()
    claim={'id':out['pending']['id'],'token':out['token'],'op':'enroll','used':[1],'pub':pk,'from':request['host']}
    denied(C.run,dict(claim,token='0'*32))
    denied(C.run,dict(claim,**{'from':'1.1.1.1'}))
    denied(C.run,dict(claim,id='expired'))
    denied(C.run,claim)
    with patch.object(P.E,'PortOffer') as ports:
        ports.return_value.params.return_value=dict(slots=[2],probe='0'*64)
        assert C.run(dict(claim,stage='ports'))['slots']==[2]
        res=C.run(dict(claim,stage='join',slot=2,proof='b'*64))
        ports.return_value.confirmed.assert_called_once_with(2,'b'*64)
        ports.return_value.close.assert_called_once()
    denied(C.run,claim)
    assert res['node']==2 and not N.gateways(N.settings()) and not P.pending()
    assert 'Endpoint' not in (N.path(2)/'link.conf').read_text()
    assign=dict(op='rule',rev=2,id=2,prefix='CZ')
    denied(C.run,assign)
    C.run(dict(assign,confirm=P.fingerprint(pk)))
    assert N.settings()['rules']=={'CZ':'2'}
    print('PASS IP binding, expiry, revoke, wrong code, replay, collision, reserve and fingerprint')
    original=N.settings()
    state=copy.deepcopy(original);state['default']='2'
    denied(C.retire,state,2,None)
    assert state['rules']=={'CZ':'2'} and state['default']=='2'
    state['rules'].clear()
    C.retire(state,2,None)
    assert state['default'] is None and not N.gateways(state) and not state['rules']
    state=copy.deepcopy(original)
    state['nodes']['0']=dict(code='IL',name='IL-01')
    state['default']='0';state['rules']['IL']='0'
    across=copy.deepcopy(state)
    C.retire(across,0,2)
    assert across['default']==across['rules']['IL']=='2' and across['nodes']['2']['code']=='CZ'
    state['nodes']['3']=dict(code='IL',name='IL-02')
    C.retire(state,0,3)
    assert state['default']==state['rules']['IL']=='3' and N.gateways(state)=={2,3}
    print('PASS manual replacement regardless of label, closed default')
    current=[fake_amnezia(48888)]
    T.live_files=lambda:copy.deepcopy(current[0])
    T.write_files=lambda files:current.__setitem__(0,copy.deepcopy(files))
    phrase=secrets.token_urlsafe(24)
    out=C.run(dict(op='export',rev=3,phrase=phrase))
    blob=out['archive'];assert out['clients']==1 and pk not in blob
    denied(T.unseal,blob,'wrong'+phrase)
    buf=bytearray(base64.b64decode(blob));buf[-1]^=1
    denied(T.unseal,base64.b64encode(buf).decode(),phrase)
    data=T.unseal(blob,phrase)
    bad=dict(current[0]);bad[T.FILES[0]]+='PostUp = no\n'
    denied(T.conf_info,bad)
    denied(T.plan,data,N.settings(),C)
    remove=dict(op='remove',id=2,rev=3)
    denied(C.run,remove)
    denied(C.run,dict(remove,confirm='CZ-01'))
    with patch.object(N,'read_peers',return_value={}):
        C.run(dict(op='exit_delete',rev=3,exitId='CZ',confirm=N.exit_profiles(original)['CZ']['name'],affected=[]))
    C.run(dict(remove,rev=N.settings()['rev'],confirm='CZ-01'))
    assert not N.settings()['nodes'] and not N.path(2).exists()
    current[0]=fake_amnezia(47777)
    snapshot=copy.deepcopy(current[0])
    R.put(d/'gateway','1.1.1.1')
    q=dict(op='preview',archive=blob,phrase=phrase,rev=N.settings()['rev'])
    plan=C.run(q)
    assert plan['port']==47777 and plan['oldport']==48888 and plan['clients']==1
    denied(C.run,dict(q,op='restore',confirm='8.8.8.8'))
    restore=dict(q,op='restore',confirm=P.gateway(),token=plan['token'],clients=[p['id'] for p in plan['profiles']])
    with patch.object(C,'update',side_effect=RuntimeError('simulated failure')):
        denied(C.run,restore)
    assert snapshot==current[0] and not N.path(2).exists()
    C.run(restore)
    assert N.gateways(N.settings())==N.gateways(original) and N.settings()['rules']==original['rules']
    assert N.settings()['nodes']['2']['relocated'] and T.conf_info(current[0])[1]==47777
    assert data['amnezia']['clientsTable']==current[0]['clientsTable']
    assert T.serial(N.settings())['peers']==data['peers']
    print('PASS archive round-trip, tampering, wrong password, safe preview, deletion, rollback and restore with test keys')
with tempfile.TemporaryDirectory() as tmp,patch.object(P,'installer_status',return_value={'installer':'ok'}):
    main(Path(tmp))
