"""Offline restore of imported exits, binding checks and failure recovery."""
import copy,json,secrets,tempfile
from pathlib import Path
from unittest.mock import patch
from test_settings import C,N,P,T,fixture,key,public,choice,refused

def scenario(root):
    current,events,clients,files=fixture(root)
    testid='3e53197c-72c4-401c-b6f5-56a329b27f37'
    secret=secrets.token_urlsafe(20)
    url='https://vpn.example.org/path/'+secret
    xray=T.E.parse_outbounds('vless://'+testid+'@vpn.example.org:443?security=tls#Label')[0]
    private=key()
    awg=T.E.parse_outbounds(f'''[Interface]
Address = 10.77.2.6/32
PrivateKey = {private}
[Peer]
PublicKey = {public(key())}
AllowedIPs = 0.0.0.0/0
Endpoint = 1.0.0.1:5500
''')[0]
    for i,rec,source,addr in [(5,xray,url,'1.0.0.1'),(6,awg,'','1.0.0.1')]:
        node=dict(name='VPN-'+str(i),code='CZ',ip=addr,v6=None,builtIn=False,suggest=None,
                  transport='import',imported=rec['kind'],subscription=bool(source),uid=rec['uid'])
        T.store_outbound(node,rec,source)
        assert T.open_outbound(node)==(rec,source)
        current['nodes'][str(i)]=node
    current['next']=7
    d=dict(enabled=True,default='chain:5,1,6',unknown='chain:1,5@300',confirmed='node:6',
           lists=[dict(id='a',name='Сайты',subdomains=True,domains=['example.org'])],
           rules=[dict(list='a',client='',target='chain:6,3,5@120')])
    current['domainRouting']=d
    N.save(current)
    vault=root/'outbound-vault.key'
    original=vault.read_bytes()
    assert vault.stat().st_mode&0o777==0o600
    assert all(s not in N.CONF.read_text() for s in (private,secret,testid))
    with patch.object(N,'status',return_value=1),patch.object(P,'command',return_value='ok'), \
            patch.object(C.I,'endpoint',return_value=None),patch.object(C.U,'status',return_value={}):
        public_state=C.run(dict(op='state'))
    assert all(s not in json.dumps(public_state) for s in (private,secret,testid,'outboundBox'))
    assert public_state['nodes']['5']['sshHosts']==[]
    refused(T.open_outbound,dict(node,outboundBox=current['nodes']['5']['outboundBox']))
    data=T.serial(current)
    assert set(data['peers'])=={'1','3','4'} and set(data['outbounds'])=={'5','6'}
    plain=T.plain_copy(data)
    assert all(x in plain for x in (private,secret,testid)) and 'outboundBox' not in plain
    overview=json.loads(plain)['overview']
    assert overview['Правила'][0]['Выход']=='VPN-6 → CZ-03 → VPN-5 · резерв через 2 мин'
    assert overview['Если правило не подошло']['Домен виден'].endswith('через 1 мин')
    assert overview['Если правило не подошло']['HTTPS по IP и остальные случаи'].endswith('через 5 мин')
    assert overview['Если правило не подошло']['HTTP по IP']=='VPN-6'
    phrase=secrets.token_urlsafe(24)
    locked=T.seal(data,phrase)
    assert not any(x in locked for x in (private,secret,testid))
    assert data==T.unpack(plain)==T.unseal(locked,phrase)
    def run(op,**kw):
        req=dict(op=op,format='json',archive=plain,rev=N.settings()['rev'])
        return C.run(dict(req,**kw))
    def plan(sel):return run('settings_plan',selection=sel)
    def restore(sel):
        review=plan(sel)
        assert all(x not in json.dumps(review) for x in (private,secret,testid))
        return run('settings_restore',selection=sel,token=review['token'],confirm=True)
    def reset():return run('settings_reset',confirm='ОЧИСТИТЬ')
    out=run('settings_preview')
    assert all(x not in json.dumps(out) for x in (private,secret,testid))
    assert all(o['action']=='same' for o in out['servers'])
    by_id={o['key']:o for o in out['servers']}
    assert by_id['5']['imported']=='xray' and by_id['5']['subscription'] and not by_id['6']['subscription']
    for field,value in [('uid','e'*32),('subscription',False),('imported','awg'),
                        ('ip',P.gateway()),('ip','::ffff:127.0.0.1'),('ip','192.168.1.1')]:
        bad=copy.deepcopy(data)
        bad['routes']['nodes']['5'][field]=value
        refused(T.route_plan,bad,current,C,local=True)
    for target in ('node:5@120','chain:5,1@0','chain:5,1@121','chain:5,1@120@300','chain:1,1@300'):
        bad=copy.deepcopy(data)
        bad['routes']['domainRouting']['rules'][0]['target']=target
        try:T.route_plan(bad,current,C,local=True)
        except (N.DomainError,P.PairError):pass
        else:raise AssertionError('Invalid priority accepted')
    for mutate in (lambda bad:bad['outbounds'].pop('6'),
                   lambda bad:bad['outbounds']['5'].update(url='file:///etc/passwd'),
                   lambda bad:bad['outbounds']['6']['profile']['config'].update(PostUp='unsafe'),
                   lambda bad:bad['routes']['domainRouting'].update(default='chain:5,7'),
                   lambda bad:bad['peers'].update({'5':bad['peers']['1']})):
        bad=copy.deepcopy(data)
        mutate(bad)
        refused(T.route_plan,bad,current,C,local=True)
    # A stale slot can name a different exit. Both a current and an incoming
    # rule referring to it require explicit selection during replacement.
    changed=copy.deepcopy(current)
    T.store_outbound(changed['nodes']['5'],xray,url+'other')
    N.save(changed)
    assert 'VPN-5' in refused(plan,dict(choice(),domains=True))
    assert 'правил' in refused(plan,choice(['5']))
    assert not events
    with patch.object(N,'apply',side_effect=[RuntimeError('offline'),None]):
        refused(restore,dict(choice(['5']),domains=True))
    assert N.settings()==changed and not T.journal().exists()
    with patch.object(N,'apply'):
        restore(dict(choice(['5']),domains=True,resumeRouting=True))
    assert T.open_outbound(N.settings()['nodes']['5'])==(xray,url)
    reset()
    assert N.settings()['nodes']=={} and not T.journal().exists()
    vault.unlink()
    assert 'сервер' in refused(plan,dict(choice(['1','3','5']),domains=True))
    assert not vault.exists()
    sel=dict(choice(['1','3','5','6'],['CZ']),domains=True)
    with patch.object(N,'apply'):restore(sel)
    restored=N.settings()
    assert restored['domainRouting']==dict(d,enabled=False)
    assert vault.read_bytes()!=original and T.open_outbound(restored['nodes']['5'])==(xray,url)
    assert T.open_outbound(restored['nodes']['6'])==(awg,'')
    assert not N.path(5).exists() and not N.path(6).exists()
    assert not any(e in events for e in [('start',5),('start',6)])
    print('PASS shared endpoint, both archive formats, restored profiles, priority, identity and rollback checks')
    reset()
    vault.unlink()
    N.put(root/'gateway','8.8.4.9')
    fresh=key()
    first=[dict(zip(T.FILES,[f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {fresh}\n',
                             '[]',fresh,public(fresh),key()]))]
    T.live_files=lambda:copy.deepcopy(first[0])
    T.write_files=lambda value:first.__setitem__(0,copy.deepcopy(value))
    P.candidates=lambda st:list(range(1,221))
    preview=run('preview')
    assert not vault.exists() and all(x not in json.dumps(preview) for x in (private,secret,testid))
    with patch.object(N,'apply'):
        run('restore',confirm=P.gateway(),clients=[v['id'] for v in preview['profiles']],token=preview['token'])
    migrated=N.settings()
    assert migrated['domainRouting']==dict(d,enabled=False)
    assert T.open_outbound(migrated['nodes']['5'])==(xray,url)
    assert T.open_outbound(migrated['nodes']['6'])==(awg,'')
    assert not any(migrated['nodes'][k].get(field) for k in ('5','6') for field in ('ownerKey','relocated','sshAccess'))
    legacy=copy.deepcopy(data)
    source=legacy['routes']
    source['nodes']['0']=source['nodes'].pop('1')
    legacy['peers']['0']=dict(legacy['peers'].pop('1'),oldport=51822)
    source['active']['IL']=0
    source['domainRouting'].update(default='chain:5,0,6@300',unknown='node:0')
    source['domainRouting']['rules'][0]['target']='chain:0,6,5@120'
    P.candidates=lambda st:list(range(2,221))
    moved,links=T.route_plan(legacy,dict(rev=1),C,local=False)
    assert moved['active']['IL']==2 and not {'5','6'}&{str(pair[0]) for pair in links}
    restored=moved['domainRouting']
    assert restored['default']=='chain:5,2,6@300' and restored['unknown']=='node:2'
    assert restored['rules'][0]['target']=='chain:2,6,5@120'
    print('PASS migration to a new ingress, fresh local key, no network fetch during preview or restore')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')), \
            patch.object(N,'domain_binary'),patch('socket.getaddrinfo',side_effect=AssertionError('Network lookup')):
        scenario(Path(d))
