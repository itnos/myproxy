"""Offline restore of imported exits, binding checks and failure recovery."""
import copy,json,secrets,tempfile
from pathlib import Path
from unittest.mock import patch
from test_settings import C,N,P,T,fixture,key,public,choice,refused

def scenario(root,ech):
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
        node=dict(name='VPN-'+str(i),code='RU' if i==6 else 'CZ',ip=addr,v6=None,builtIn=False,suggest=None,
                  transport='import',imported=rec['kind'],subscription=bool(source),uid=rec['uid'])
        T.store_outbound(node,rec,source)
        assert T.open_outbound(node)==(rec,source)
        current['nodes'][str(i)]=node
    for i in ('3','6'):current['nodes'][i]['disabled']=True
    current['next']=7
    current['dnsOrder']=[6,4,3,5,1]
    auto=dict(mode='auto')
    only=dict(servers=[],delay=60)
    label='Защита HTTPS при скрытом домене (ECH)'
    assert T.routing_info(current)['dns']==auto and 'ech' not in T.routing_info(current)
    assert label not in T.overview(T.serial(current))
    d=dict(enabled=True,default='chain:5,1,6',unknown='chain:1,5@300',confirmed='node:6',
           dns=dict(servers=[4,5],delay=120),ech=ech,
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
    assert data['routes']['dnsOrder']==current['dnsOrder']
    assert T.serial(dict(current,dnsOrder=[6,4,9]))['routes']['dnsOrder']==[6,4,1,3,5]
    plain=T.plain_copy(data)
    assert all(x in plain for x in (private,secret,testid)) and 'outboundBox' not in plain
    overview=json.loads(plain)['overview']
    assert json.loads(plain)['routes']['domainRouting']['ech'] is ech
    if ech:assert 'основной шлюз клиента' in overview[label]
    else:assert overview[label]=='Выключена'
    assert overview['Правила'][0]['Выход']=='VPN-6 → CZ-03 → VPN-5 · резерв через 2 мин'
    assert overview['Если правило не подошло']['Домен виден'].endswith('через 1 мин')
    assert overview['Если правило не подошло']['HTTPS по IP и остальные случаи'].endswith('через 5 мин')
    assert overview['Если правило не подошло']['HTTP по IP']=='VPN-6'
    assert overview['Резерв DNS']=='Шлюз клиента → IL-04 → VPN-5 · резерв через 2 мин'
    phrase=secrets.token_urlsafe(24)
    locked=T.seal(data,phrase)
    assert not any(x in locked for x in (private,secret,testid))
    assert data==T.unpack(plain)==T.unseal(locked,phrase)
    assert T.unseal(locked,phrase)['routes']['domainRouting']['ech'] is ech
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
    assert out['routing']['dns']==d['dns'] and out['routing']['ech'] is ech
    assert all(x not in json.dumps(out) for x in (private,secret,testid))
    assert all(o['action']=='same' for o in out['servers'])
    by_id={o['key']:o for o in out['servers']}
    assert by_id['3']['disabled'] and by_id['6']['disabled']
    assert by_id['5']['imported']=='xray' and by_id['5']['subscription'] and not by_id['6']['subscription']
    # Missing DNS is automatic. It does not expand into fixed target IDs.
    old=copy.deepcopy(data)
    del old['routes']['domainRouting']['dns']
    del old['routes']['domainRouting']['ech']
    del old['routes']['dnsOrder']
    legacy_doc=json.loads(T.plain_copy(old))
    assert legacy_doc['overview'].pop(label).startswith('Включена')
    auto_label=legacy_doc['overview'].pop('Резерв DNS')
    assert 'Автоматически' in auto_label and '1 мин' in auto_label and 'VPN-5' not in auto_label
    del legacy_doc['sha256']
    legacy_doc['sha256']=T.snapshot_hash(legacy_doc)
    plain_old=json.dumps(legacy_doc)
    before=run('settings_preview',archive=plain_old)['routing']
    assert before['dns']==auto and before['ech'] is True
    assert T.unpack(plain_old)==old
    assert T.unseal(T.seal(old,phrase),phrase)==old
    old_review=run('settings_plan',archive=plain_old,selection=dict(choice(),domains=True))
    assert ['Резерв DNS',overview['Резерв DNS'],auto_label] in old_review['routes']
    with patch.object(N,'apply'):
        run('settings_restore',archive=plain_old,selection=dict(choice(),domains=True),confirm=True,token=old_review['token'])
        assert N.settings()['domainRouting']==dict(old['routes']['domainRouting'],enabled=False)
        assert T.routing_info(N.settings())['ech'] is True
        encrypted=dict(archive=locked,phrase=phrase,format='encrypted',selection=dict(choice(),domains=True,resumeRouting=True))
        review=run('settings_plan',**encrypted)
        assert review['routes'][-2][0]==label and review['routes'][-2][-1]==('Включена' if ech else 'Выключена')
        assert review['routes'][-1]==['Резерв DNS',auto_label,overview['Резерв DNS']]
        run('settings_restore',**encrypted,confirm=True,token=review['token'])
        assert N.settings()['domainRouting']==d
    changed=copy.deepcopy(current)
    changed['rules'].pop('WORK')
    N.save(changed)
    old_sel=choice(rules=['WORK'])
    token=run('settings_plan',archive=plain_old,selection=old_sel)['token']
    with patch.object(N,'apply'):
        run('settings_restore',archive=plain_old,selection=old_sel,token=token,confirm=True)
    assert N.settings()['domainRouting']['dns']==d['dns']
    assert N.settings()['domainRouting']['ech'] is ech
    assert N.settings()['dnsOrder']==current['dnsOrder']
    for order in (None,'bad',[1,False],[6,6],[221],[-1],['4']):
        bad=copy.deepcopy(data)
        bad['routes']['dnsOrder']=order
        refused(T.route_plan,bad,current,C,local=True)
    for malformed in [None,0,1,'false','true',[],{}]:
        bad=copy.deepcopy(data)
        bad['routes']['domainRouting']['ech']=malformed
        try:T.route_plan(bad,current,C,local=True)
        except (N.DomainError,P.PairError):pass
        else:raise AssertionError('Invalid ECH setting accepted')
    # Slot 4 is only referenced as a DNS backup. A different server in the
    # same slot is not a match even if every ordinary destination is present.
    changed=copy.deepcopy(current)
    changed['nodes']['4']['name']='Other'
    N.save(changed)
    assert 'резерва DNS' in refused(plan,dict(choice(),domains=True))
    assert 'резерва DNS' in refused(plan,choice(['4']))
    review=plan(dict(choice(['4']),domains=True))
    assert review['routes'][-1]==['Резерв DNS','Шлюз клиента → Other → VPN-5 · резерв через 2 мин',overview['Резерв DNS']]
    N.save(current)
    for servers,seconds in [([],60),([4],60),([6,4,1],300)]:
        saved=copy.deepcopy(data)
        saved['routes']['domainRouting']['dns']=dict(servers=servers,delay=seconds)
        checked,_=T.route_plan(T.unpack(T.plain_copy(saved)),current,C,local=True)
        assert checked['domainRouting']['dns']==dict(servers=servers,delay=seconds)
    for servers,seconds in [([],120),(None,60),([4,4],60),([4,7],60),([True],60),(['5'],300),([1],90),([6],False)]:
        bad=copy.deepcopy(data)
        bad['routes']['domainRouting']['dns']=dict(servers=servers,delay=seconds)
        try:T.route_plan(bad,current,C,local=True)
        except (N.DomainError,P.PairError):pass
        else:raise AssertionError('Invalid DNS backup accepted')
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
                   lambda bad:bad['routes']['nodes']['6'].update(disabled='false'),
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
    assert N.settings()['domainRouting']==d
    reset()
    assert N.settings()['nodes']=={} and not T.journal().exists()
    automatic=copy.deepcopy(data)
    automatic['routes']['domainRouting']=dict(enabled=True,default='client',unknown='block',confirmed='client',
                                             dns=auto,lists=[],rules=[])
    automatic_raw=T.plain_copy(automatic)
    assert run('settings_preview',archive=automatic_raw)['routing']['dns']==auto
    assert T.unseal(T.seal(automatic,phrase),phrase)==automatic
    assert not N.referenced_nodes(automatic['routes'])
    def restore_auto(selection,archive=automatic_raw):
        token=run('settings_plan',archive=archive,selection=selection)['token']
        with patch.object(N,'apply'):
            run('settings_restore',archive=archive,selection=selection,token=token,confirm=True)
    # The source starts with 6,4,3,5,1. Missing servers must neither prevent
    # restore nor be copied into the effective list of available backups.
    restore_auto(dict(choice(['5','6']),domains=True,resumeRouting=True))
    assert N.settings()['dnsOrder']==[6,5] and N.settings()['domainRouting']['dns']==auto
    assert N.dns_policy(N.settings())==dict(mode='auto',servers=[6,5],delay=60)
    restore_auto(choice(['1','4']))
    assert N.settings()['dnsOrder']==[6,5,4,1] and N.settings()['domainRouting']['dns']==auto
    assert N.dns_policy(N.settings())==dict(mode='auto',servers=[6,5,4,1],delay=60)
    automatic['routes']['domainRouting']['dns']=only
    disabled_raw=T.plain_copy(automatic)
    assert run('settings_preview',archive=disabled_raw)['routing']['dns']==only
    assert json.loads(disabled_raw)['overview']['Резерв DNS']=='Только шлюз клиента'
    restore_auto(dict(choice(),domains=True,resumeRouting=True),disabled_raw)
    assert N.settings()['dnsOrder']==[6,5,4,1] and N.settings()['domainRouting']['dns']==only
    assert N.dns_policy(N.settings()) is None
    reset()
    vault.unlink()
    assert 'сервер' in refused(plan,dict(choice(['1','3','5']),domains=True))
    assert not vault.exists()
    assert 'резерва DNS' in refused(plan,dict(choice(['1','3','5','6'],['CZ']),domains=True))
    sel=dict(choice(['1','3','4','5','6'],['CZ']),domains=True)
    with patch.object(N,'apply'):restore(sel)
    restored=N.settings()
    assert N.exit_off(restored,3) and N.exit_off(restored,6) and not N.exit_off(restored,5)
    assert restored['domainRouting']==dict(d,enabled=False)
    assert T.routing_info(restored)['ech'] is ech
    if ech:assert T.overview(T.serial(restored))[label].startswith('Включится вместе')
    assert restored['dnsOrder']==current['dnsOrder']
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
    blank=copy.deepcopy(first[0])
    T.live_files=lambda:copy.deepcopy(first[0])
    T.write_files=lambda value:first.__setitem__(0,copy.deepcopy(value))
    P.candidates=lambda st:list(range(1,221))
    move_request=dict(format='encrypted',archive=locked,phrase=phrase) if ech else {}
    preview=run('preview',**move_request)
    assert preview['routing']['dns']==d['dns'] and preview['routing']['ech'] is ech
    assert not vault.exists() and all(x not in json.dumps(preview) for x in (private,secret,testid))
    with patch.object(N,'apply'):
        run('restore',confirm=P.gateway(),clients=[v['id'] for v in preview['profiles']],token=preview['token'],**move_request)
    migrated=N.settings()
    assert N.exit_off(migrated,3) and N.exit_off(migrated,6) and not N.exit_off(migrated,5)
    assert migrated['domainRouting']==dict(d,enabled=False)
    assert migrated['dnsOrder']==current['dnsOrder']
    assert T.open_outbound(migrated['nodes']['5'])==(xray,url)
    assert T.open_outbound(migrated['nodes']['6'])==(awg,'')
    assert migrated['nodes']['6']['code']=='RU' and migrated['nodes']['5']['code']=='CZ'
    assert not any(migrated['nodes'][k].get(field) for k in ('5','6') for field in ('ownerKey','relocated','sshAccess'))
    legacy=copy.deepcopy(data)
    source=legacy['routes']
    source['nodes']['0']=source['nodes'].pop('1')
    source['dnsOrder']=[6,4,3,5,0]
    legacy['peers']['0']=dict(legacy['peers'].pop('1'),oldport=51822)
    source['active']['IL']=0
    source['domainRouting'].update(default='chain:5,0,6@300',unknown='node:0')
    source['domainRouting']['dns']=dict(servers=[4,0,5],delay=300)
    source['domainRouting']['rules'][0]['target']='chain:0,6,5@120'
    P.candidates=lambda st:list(range(2,221))
    T.live_files=lambda:copy.deepcopy(blank)
    empty=dict(rev=1,nodes={},active={},rules={},default=None,next=1)
    summary,links,_,_,moved=T.plan(legacy,empty,C)
    assert moved['active']['IL']==2 and not {'5','6'}&{str(pair[0]) for pair in links}
    restored=moved['domainRouting']
    assert restored['default']=='chain:5,2,6@300' and restored['unknown']=='node:2'
    assert restored['rules'][0]['target']=='chain:2,6,5@120'
    assert restored['dns']==dict(servers=[4,2,5],delay=300)
    assert summary['routing']['dns']==restored['dns'] and summary['routing']['enabled'] and not restored['enabled']
    assert source['domainRouting']['dns']['servers']==[4,0,5]
    assert moved['dnsOrder']==[6,4,3,5,2]
    assert summary['routing']['ech'] is restored['ech'] is ech
    for mode in (auto,only):
        source['domainRouting']['dns']=mode
        summary,_,_,_,moved=T.plan(legacy,empty,C)
        assert summary['routing']['dns']==moved['domainRouting']['dns']==mode
        assert moved['dnsOrder']==[6,4,3,5,2]
    del source['dnsOrder']
    del source['domainRouting']['dns']
    del source['domainRouting']['ech']
    summary,_,_,_,moved=T.plan(legacy,empty,C)
    assert summary['routing']['dns']==auto and N.dns_order(moved)==[2,3,4,5,6]
    assert summary['routing']['ech'] is True and 'ech' not in moved['domainRouting']
    print('PASS HTTPS protection, both archive formats, legacy default and migration',ech)
    print('PASS automatic DNS, old defaults, explicit primary only, partial append order, stale slots and remap')
    print('PASS DNS backup order and delay, old archives, missing/conflicting exits, full transfer and slot zero migration')
    print('PASS migration to a new ingress, fresh local key, no network fetch during preview or restore')

if __name__=='__main__':
    for enabled in (False,True):
        with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('External command')), \
                patch.object(N,'domain_binary'),patch('socket.getaddrinfo',side_effect=AssertionError('Network lookup')):
            scenario(Path(d),enabled)
