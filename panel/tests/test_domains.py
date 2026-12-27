"""Offline domain rule, session, lifecycle and restore tests. No download or system changes."""
import io,json,os,secrets,sys,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='192.0.2.10'
import network as N, control as C, transfer as T, web as W

def reject(fn,*args):
    try:fn(*args)
    except (N.DomainError,C.Reject):return
    raise AssertionError('Expected rejection')

def draft_checks():
    names=['пример.рф','xn--e1afmkfd.xn--p1ai','*.ПРИМЕР.РФ.','faß.de','fass.de',
           '1.1.1.1/32','1.1.1.1','1.0.0.0/24']
    expected=['xn--e1afmkfd.xn--p1ai']*3+['fass.de']*2+['1.1.1.1']*2+['1.0.0.0/24']
    q=dict(op='domain_normalize',rev=1,subdomains=True,domains=names)
    with C.busy,patch.object(N,'settings',side_effect=AssertionError('draft accessed state')), \
            patch.object(N,'save',side_effect=AssertionError('draft saved')):
        assert C.run(q)==dict(domains=expected)
        reject(C.run,dict(q,subdomains=False))
        reject(C.run,dict(q,subdomains=1))
        reject(C.run,dict(q,domains='site.test'))
        reject(C.run,dict(q,domains=[None]))
        reject(C.run,dict(q,domains=['example.org']*10_001))
        reject(C.run,dict(q,domains=['*.1.1.1.1']))
        reject(C.run,dict(q,apply=True))
        reject(C.run,dict(q,skipInvalidIPs=1))
        invalid=['0.0.0.0','10.1.2.3','100.64.0.0/10','127.0.0.1','169.254.1.2','172.16.0.0/12',
                 '192.168.1.1','198.18.0.0/15','192.0.2.10','198.51.100.0/24','203.0.113.2','192.88.99.1',
                 '224.0.0.1','255.255.255.255','8.0.0.0/6','0.0.0.0/0','2001:db8::1','::1','::ffff:8.8.8.8',
                 '1.2.3.400','1.2.3.4/33','1.2.3.4/24','1.2.3.4/xyz','8.8.8.8:53','010.0.0.1',
                 '192.0.0.8','192.0.0.11','192.0.0.123','192.0.0.170','192.0.0.0/24','192.0.0.8/30']
        public=['8.0.0.0/8','100.63.255.255','100.128.0.0','172.15.255.255','172.32.0.0','1.1.1.0/31',
                '192.0.0.9','192.0.0.10','192.0.1.0/24']
        filtered=dict(q,skipInvalidIPs=True,domains=names+invalid+public)
        result=C.run(filtered)
        assert result['domains']==expected+[None]*len(invalid)+public
        assert set(result['skipped'])=={str(len(names)+i) for i in range(len(invalid))}
        assert all(result['skipped'].values())
        reject(C.run,dict(filtered,skipInvalidIPs=False))
        for bad in ('https://site.test:8443','site.test:443','site.test/path','*.8.8.8.8','broken..test'):
            reject(C.run,dict(filtered,domains=['192.168.0.4',bad]))
        assert C.run(dict(filtered,domains=invalid))['domains']==[None]*len(invalid)
        bulk=[f'10.0.{i//256}.{i%256}' for i in range(9999)]+['8.8.8.0/24']
        result=C.run(dict(filtered,domains=bulk))
        assert len(result['skipped'])==9999 and result['domains'][-1]=='8.8.8.0/24'
        assert C.run(dict(q,domains=['*.example.org']))['domains']==['example.org']
        reject(C.run,dict(q,domains=['*.example.org'],subdomains=False))
        for sub in (True,False):
            for wildcard in ('＊.example.org','*。example.org','＊。example.org'):
                reject(C.run,dict(q,domains=[wildcard],subdomains=sub))
    first=dict(id='a',name='Alias',subdomains=True,domains=names[:3])
    second=dict(id='b',name='Other',subdomains=True,domains=[f's{i}.test' for i in range(9999)])
    config=dict(lists=[first,second],enabled=False,default='block',unknown='block',rules=[])
    for value in invalid:
        reject(N.domain_settings,dict(config,lists=[dict(first,domains=['site.test',value])]))
    mixed=N.domain_settings(dict(config,lists=[dict(first,domains=names)]))
    assert mixed['lists'][0]['domains']==list(dict.fromkeys(expected))
    assert [len(g['domains']) for g in N.domain_settings(config)['lists']]==[1,9999]
    second['domains'].append('extra.test')
    reject(N.domain_settings,config)
    client=W.app.test_client()
    for path in ('/api/manage','/api/transfer'):
        def post(data,origin=W.ORIGIN):
            return client.post(path,base_url=W.ORIGIN,headers={'Origin':origin,'X-MP':'1'},json=data)
        assert post(q).status_code==401
        with patch.object(W,'authorized',return_value=True),patch.object(W,'send_control',side_effect=C.run) as call:
            assert post(q,'https://example.org').status_code==403
            assert post(dict(q,config={})).status_code==400
            assert post(dict(q,subdomains=1)).status_code==400
            assert post(dict(q,domains='invalid')).status_code==400
            assert post(dict(q,skipInvalidIPs='true')).status_code==400
            assert not call.called
            assert post(q).get_json()==dict(domains=expected)
            assert post(filtered).get_json()==C.run(filtered)
            call.reset_mock()
            over=post(dict(q,domains=['a'*(12*1024*1024 if path.endswith('transfer') else 12288)]))
            assert over.status_code==413 and not call.called
            assert ('12 МиБ' in over.get_json()['error'])==path.endswith('transfer')
    print('PASS draft IDNA, wildcard and IP normalisation, aggregate limit, authorization, 413')

def large_lists(st):
    # Repeating the list for each recipient would exceed the old JSON budget.
    suffix='.'+'a'*42+'.'+'b'*38+'.example.org'
    names=[f's{i:05d}'+suffix for i in range(9_998)]
    values=[*names,'1.1.1.1','1.0.0.0/24']
    group=dict(id='big',name='Large',subdomains=True,domains=values)
    peers={f'10.8.1.{i}':('CZ-Client',f'{i:024x}') for i in range(1,22)}
    rules=[dict(list='big',target='node:1',client='')]
    rules.extend(dict(list='big',target='node:2',client=f'{i:024x}') for i in range(1,21))
    policy=dict(enabled=True,default='block',unknown='block',lists=[group],rules=rules)
    assert N.domain_settings(dict(policy,lists=[dict(group,domains=[
        *values,'*.'+names[-1].upper()+'.','1.1.1.1/32'])]))==policy
    extra=dict(group,id='more',name='More',domains=[names[-1]])
    over=dict(policy,lists=[group,extra])
    reject(N.domain_settings,over)
    reject(N.domain_settings,dict(policy,lists=[dict(group,domains=[*values,'extra.test'])]))
    state=dict(st,domainRouting=policy)
    plan=N.SwitchPlan(True)
    raw,allowed,_=N.domain_config(state,peers,plan)
    assert plan.metered and len(allowed)==21
    model=json.loads(plan.compile(raw))
    assert N.panel_routes(model,'8.8.4.4',plan=plan)
    assert json.dumps(model).count(names[-1])==1
    raw=N.domain_config(state,peers)[0]
    route=json.loads(raw)['route']
    assert route['rule_set']==[dict(tag='mp-list-big',type='inline',rules=[dict(domain_suffix=names)]),
                               dict(tag='mp-ip-big',type='inline',rules=[dict(ip_cidr=['1.1.1.1/32','1.0.0.0/24'])])]
    refs=[r for r in route['rules'] if 'rule_set' in r]
    assert [r['rule_set'] for r in refs]==['mp-list-big']*20+['mp-ip-big']*20+['mp-list-big','mp-ip-big']
    assert [r['outbound'] for r in refs]==['exit2']*40+['exit1']*2
    assert raw.count(names[-1])==1 and len(raw)<len(json.dumps(values))+20_000
    assert 'rule_set' not in json.loads(N.domain_config(dict(state,domainRouting=dict(policy,
        rules=[dict(r,enabled=False) for r in rules])),peers)[0])['route']
    binary=os.environ.get('MYPROXY_TEST_SING_BOX')
    if binary:
        import subprocess
        exe=Path(binary).resolve()
        subprocess.run([str(exe),'check','-c','stdin'],input=raw.encode(),check=True,timeout=20)
        for i,host,address,want in [(1,'sub.'+names[-1],'8.8.8.8','exit2'),
                                   (21,names[0],'8.8.8.8','exit1'),
                                   (1,'other.test','1.0.0.9','exit2'),
                                   (21,'other.test','1.1.1.1','exit1'),
                                   (1,'other.test','1.0.1.0','block'),
                                   (1,'not'+names[-1],'8.8.8.8','block')]:
            first=('HEAD / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode()
            assert N.probe_selection(exe,route['rules'],f'10.8.1.{i}/32',address,80,first,route['rule_set'])==want
        exact=dict(policy,lists=[dict(group,subdomains=False)])
        route=json.loads(N.domain_config(dict(st,domainRouting=exact),peers)[0])['route']
        for host,want in [(names[0],'exit2'),('sub.'+names[0],'block')]:
            first=('HEAD / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode()
            assert N.probe_selection(exe,route['rules'],'10.8.1.1/32','8.8.8.8',80,first,route['rule_set'])==want
    print('PASS 10 000 mixed records, 21 recipients, single copy per entry, panel and metering',len(raw),'bytes')
    return policy

def rule_recipients(st,peers,one,two):
    shared=dict(list='site',client='',target='node:2')
    personal=dict(list='site',client=one,target='node:1')
    other=dict(list='site',client=two,target='block')
    config=dict(enabled=True,default='block',confirmed='block',unknown='block',
                lists=[dict(id='site',name='Example',domains=['example.org'],subdomains=True)])
    for rules in ([shared,personal],[personal,shared]):
        d=N.domain_settings(dict(config,rules=rules))
        assert N.domain_decision(d,one,'www.example.org')==('node:1','Example')
        assert N.domain_decision(d,two,'www.example.org')==('node:2','Example')
        raw=N.domain_config(dict(st,domainRouting=d),peers)[0]
        route=json.loads(raw)['route']
        assert route['rule_set']==[dict(type='inline',tag='mp-list-site',rules=[dict(domain_suffix=['example.org'])])]
        routed=[v for v in route['rules'] if v.get('rule_set')=='mp-list-site']
        assert routed[0]['source_ip_cidr']==['10.8.1.1/32']
        assert [v['outbound'] for v in routed]==['exit1','exit2']
        for duplicate in (shared,personal):
            reject(N.domain_settings,dict(d,rules=[*rules,dict(duplicate,target='direct')]))
            # Выключенное правило сохраняет своё назначение до удаления.
            reject(N.domain_settings,dict(d,rules=[dict(duplicate,enabled=False),dict(duplicate,target='block')]))
            assert N.domain_settings(dict(d,rules=[dict(duplicate,enabled=False)]))['rules'][0]['enabled'] is False
        both=N.domain_settings(dict(d,rules=[*rules,other]))
        assert N.domain_decision(both,two,'www.example.org')==('block','Example')
        assert N.domain_decision(both,one,'www.example.org')==('node:1','Example')
    other_list=dict(id='other',name='Other',domains=['www.example.org'],subdomains=False)
    overlap=dict(shared,list='other',target='block')
    d=N.domain_settings(dict(config,lists=[*config['lists'],other_list],rules=[overlap,shared,personal]))
    assert N.domain_decision(d,one,'www.example.org')==('node:1','Example')
    assert N.domain_decision(d,two,'www.example.org')==('block','Other')
    assert N.domain_decision(dict(d,rules=[shared,overlap,personal]),two,'www.example.org')==('node:2','Example')
    print('PASS one shared rule plus individual overrides, duplicate rejection and actual routing order')

def mixed_priority(st,peers,one,two):
    # The first address range covers the second service. One client has a
    # personal IP override, another sees only shared rules.
    groups=[dict(id='a',name='A',subdomains=True,domains=['a.example','11.4.6.0/24']),
            dict(id='b',name='B',subdomains=False,domains=['b.example','11.4.6.15'])]
    rules=[dict(list='a',client='',target='node:1'),dict(list='b',client='',target='node:2'),
           dict(list='a',client=one,target='node:1')]
    d=N.domain_settings(dict(enabled=True,default='block',confirmed='block',unknown='block',
                             lists=groups,rules=rules))
    state=dict(st,domainRouting=d)
    ip='11.4.6.15'
    assert N.domain_decision(d,one,'b.example',ip)==('node:1','A')
    assert N.domain_decision(d,two,'b.example',ip)==('node:2','B')
    assert N.domain_decision(d,two,'sub.b.example',ip)==('node:1','A')
    assert N.domain_decision(d,two,'',ip)==('node:1','A')
    assert N.domain_decision(d,two,'sub.a.example','11.4.7.1')==('node:1','A')
    assert N.domain_decision(d,two,'b.example',ip,skip_shared=True)==('client',None)
    assert N.domain_decision(d,one,'b.example',ip,skip_shared=True)==('node:1','A')
    both=dict(d,rules=rules+[dict(list='b',client=one,target='block')])
    assert N.domain_decision(both,one,'b.example',ip)==('block','B')
    off=dict(d,rules=[rules[0],dict(rules[1],enabled=False)])
    assert N.domain_decision(off,two,'b.example',ip)==('node:1','A')
    plan=N.SwitchPlan(True)
    route=json.loads(plan.compile(N.domain_config(state,peers,plan)[0]))['route']
    parts=[r for r in route['rules'] if r.get('rule_set')]
    assert [r['rule_set'] for r in parts]==['mp-list-a','mp-ip-a','mp-list-a','mp-list-b','mp-ip-a','mp-ip-b']
    for i,j in ((0,1),(2,4),(3,5)):
        assert parts[i]['outbound']==parts[j]['outbound']
        assert parts[i]['source_ip_cidr']==parts[j]['source_ip_cidr']
    assert [s['domains'] for s in C.ks_sources(state,one)]==[g['domains'] for g in groups]
    isolated=json.loads(N.domain_config(dict(state,skipCommonRules=['CZ']),peers)[0])['route']
    assert [r['rule_set'] for r in isolated['rules'] if 'rule_set' in r]==['mp-list-a','mp-ip-a']
    binary=os.environ.get('MYPROXY_TEST_SING_BOX')
    if binary:
        route=json.loads(N.domain_config(state,peers)[0])['route']
        for i,host,want in [(1,'b.example','exit1'),(2,'b.example','exit2'),(2,'sub.b.example','exit1')]:
            first=('HEAD / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode()
            assert N.probe_selection(Path(binary).resolve(),route['rules'],f'10.8.1.{i}/32',ip,80,first,route['rule_set'])==want
    print('PASS mixed groups, personal IP vs shared names, selectors, isolated exits and Keenetic sources')

def ip_lists(d,one,two,st,peers):
    common=N.domain_settings(dict(d,default='direct',unknown='node:2',lists=[],rules=[]))
    assert N.domain_decision(common,one,'1.1.1.1')==('node:2',None)
    assert N.domain_decision(common,two,'')==('node:2',None)
    assert N.domain_decision(common,two,'other.org','1.1.1.1')==('direct',None)
    assert N.domain_decision(dict(common,default='node:1'),one,'other.org')==('node:1',None)
    assert N.domain_direct(dict(common,default='client',unknown='direct'))
    for value in [None,1,{},'country:il','country:IL1','country:', 'all']:
        reject(N.domain_settings,dict(common,unknown=value))
        reject(N.domain_settings,dict(common,default=value))
    missing=dict(st,nodes={'1':{}},domainRouting=common)
    routes=json.loads(N.domain_config(missing,peers)[0])['route']['rules']
    assert routes[-2]['action']=='reject' and routes[-2]['source_ip_cidr']==['10.8.1.1/32','10.8.1.2/32']
    mixed=dict(d['lists'][0],domains='Microsoft.com 1.1.1.1,1.1.1.1/32; 1.0.0.0/24')
    specific=dict(id='ip',name='Explicit IP',domains=['1.0.0.10'],subdomains=False)
    first=dict(list='ip',client='',target='direct')
    config=dict(d,default='direct',unknown='block',lists=[mixed,specific,d['lists'][1]],rules=[first,*d['rules']])
    config=N.domain_settings(config)
    assert N.domain_settings(config)==config
    assert config['lists'][0]['domains']==['microsoft.com','1.1.1.1','1.0.0.0/24']
    for addr in ['1.1.1.1','1.0.0.0','1.0.0.255','1.0.0.10']:
        assert N.domain_decision(config,one,addr)==('node:2','Microsoft')
    assert N.domain_decision(config,two,'1.0.0.10')==('direct','Explicit IP')
    assert N.domain_decision(config,two,'1.1.1.1')==('client','Microsoft')
    assert N.domain_decision(config,two,'1.1.1.2')==('block',None)
    assert N.domain_decision(config,two,'1.0.1.0')==('block',None)
    assert N.domain_decision(config,one,'other.org')==('direct',None)
    assert N.domain_decision(config,one,'other.org','1.1.1.1')==('node:2','Microsoft')
    assert N.domain_decision(config,one,'a.microsoft.com','1.1.1.2')==('node:2','Microsoft')
    reject(N.domain_decision,config,one,'1.1.1.1','1.0.0.10')
    reject(N.domain_decision,config,one,'1.0.0.0/24')
    reject(N.domain_decision,config,one,'other.org','127.0.0.1')
    reject(N.domain_decision,config,one,'other.org',{})
    for value in ['*.1.1.1.1','1.1.1.1/24','1.2.3.4/33','1.0.0.0/08','1.1.1.1/255.255.255.255',
                  '123.0.0.256','01.1.1.1','1.1.1','1.1.1.1:443','https://1.1.1.1/x',
                  'example.com/23','1.1.1.1/','1.1.1.1/-2','1.1.1.1/abc','2001:4860:4860::8888',
                  '::ffff:1.1.1.1','0.0.0.0/0','127.0.0.1','10.0.0.0/8','169.254.169.254',
                  '192.168.0.0/24','8.0.0.0/6','100.64.0.1','224.0.0.1','192.0.2.2']:
        reject(N.domain_settings,dict(config,lists=[dict(mixed,domains=[value]),*config['lists'][1:]]))
    raw,_,_=N.domain_config(dict(st,domainRouting=config),peers)
    rules=json.loads(raw)['route']['rules']
    assert rules[0]['port']==53
    sets={v['tag']:v['rules'] for v in json.loads(raw)['route']['rule_set']}
    r=next(r for r in rules if r.get('rule_set')=='mp-list-a')
    assert r['source_ip_cidr']==['10.8.1.1/32'] and r['outbound']=='exit2'
    assert sets['mp-list-a']==[dict(domain_suffix=['microsoft.com'])]
    assert sets['mp-ip-a']==[dict(ip_cidr=['1.1.1.1/32','1.0.0.0/24'])]
    assert sets['mp-list-ip']==[dict(ip_cidr=['1.0.0.10/32'])]
    assert sets['mp-list-b']==[dict(domain=['only.example'])]
    return dict(config,unknown='node:2')

def http_policy(mixed,st,peers,one,two):
    mode=dict(confirmed='direct',uncertain='client')
    d=N.domain_settings(dict(mixed,ipPolicy=mode,default='direct',unknown='direct'))
    assert N.domain_direct(d)
    assert N.domain_decision(d,two,'1.0.0.10')==('client','Microsoft')
    for name in ('','1.1.1.2','only.example','cover.example'):
        assert N.domain_decision(d,two,name)==('client',None)
    assert N.domain_decision(d,one,'microsoft.com')==('node:2','Microsoft')
    for bad in (None,[],{},dict(mode,uncertain='direct'),dict(mode,uncertain='country:IL2'),
                dict(mode,confirmed='guess'),dict(mode,confirmed=1),dict(mode,extra=1)):
        reject(N.domain_settings,dict(d,ipPolicy=bad))
    for yes,no in [('direct','client'),('direct','block'),('node:2','client'),
                   ('node:10','block'),('client','client'),('block','node:2')]:
        candidate=N.domain_settings(dict(d,ipPolicy=dict(confirmed=yes,uncertain=no)))
        raw,allowed,direct=N.domain_config(dict(st,domainRouting=candidate),peers)
        cfg=json.loads(raw)
        assert set(allowed)=={'10.8.1.1','10.8.1.2'}
        assert direct==N.domain_direct(candidate)==(yes=='direct')
        assert 'exit221' not in raw
        checks=[r for r in cfg['route']['rules'] if r.get('outbound','').startswith('http-ip-')]
        assert all(r['protocol']=='http' and r['network']=='tcp' for r in checks)
        state=dict(st,domainRouting=candidate)
        assert bool(checks)==(N.route_node(state,yes,1)!=N.route_node(state,no,1))
        assert cfg['route']['rules'][-1]['action']=='reject'
        assert all(o['server']=='127.0.0.1' for o in cfg['outbounds'] if o['type']=='socks')
    check=N.verified_http
    valid=b'GET /x?q=test HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: keep-alive\r\n\r\n'
    assert check(valid,'1.1.1.1',80)==valid.replace(b'keep-alive',b'close')
    assert check(b'HEAD / HTTP/1.1\r\nhOsT: 1.1.1.1:8080\r\n\r\n','1.1.1.1',8080)
    assert check(valid,'1.1.1.2',80) is None
    assert check(valid,'1.1.1.1',8080) is None
    assert check(valid.replace(b'1.1.1.1',b'127.0.0.1'),'127.0.0.1',80) is None
    for bad in [b'',b'example.com',b'1.1.1.1:443',b'01.1.1.1',b'1.1.1.1.',b'1.1.1.1:080',
                b'1.1.1.1\r\nHOST: 1.1.1.1',b'1.1.1.1\r\nHost: test.org',b'1.1.1.1\nHost:test.org']:
        assert check(valid.replace(b'1.1.1.1',bad),'1.1.1.1',80) is None
    for extra in [b'Content-Length: 1',b'Transfer-Encoding: chunked',b'Upgrade: websocket',
                  b'Proxy-Connection: keep-alive',b'X-Forwarded-Host: site.example',b' Host: 1.1.1.1',
                  b'Connection: Upgrade',b'X-Test: '+b'x'*17000]:
        assert check(valid[:-2]+extra+b'\r\n\r\n','1.1.1.1',80) is None
    for req in [b'GET //site.example HTTP/1.1',b'GET http://site.example/x HTTP/1.1',
                b'POST / HTTP/1.1',b'CONNECT 1.1.1.1:80 HTTP/1.1',b'GET / HTTP/1.0']:
        assert check(req+valid[valid.index(b'\r\n'):],'1.1.1.1',80) is None
    assert check(valid+valid,'1.1.1.1',80) is None
    assert check(b'GET / HTTP/1.1\r\n\r\n','1.1.1.1',80) is None
    print('PASS strict IP, direct rule isolation, conservative HTTP parsing and protected fallback')
    return d

def independent(d,strict,st,peers,one,two):
    values=['block','client','node:2','node:10','direct']
    for visible in values:
        for other in values:
            old=dict(d,enabled=True,default=visible,unknown=other)
            updated=N.separate_routes(old)
            assert updated==dict(old,confirmed=other)
            assert N.domain_settings(updated)==updated
            assert N.domain_config(dict(st,domainRouting=old),peers)==N.domain_config(dict(st,domainRouting=updated),peers)
            assert N.domain_direct(old)==N.domain_direct(updated)
    for yes in values:
        for no in values[:-1]:
            old=dict(strict,enabled=True,ipPolicy=dict(confirmed=yes,uncertain=no))
            updated=N.separate_routes(old)
            assert N.domain_settings(updated)==updated and 'ipPolicy' not in updated
            assert updated['default']==updated['unknown']==no and updated['confirmed']==yes
            assert N.domain_direct(old)==N.domain_direct(updated)
            assert all(r['target']!='direct' for r in updated['rules'])
            assert any(r['target']=='paused' for r in updated['rules'])
            assert any(r['target']=='direct' for r in old['rules'])
            assert N.domain_config(dict(st,domainRouting=updated),peers)==N.domain_config(dict(st,domainRouting=old),peers)
            assert N.domain_decision(updated,two,'only.example')==(no,None)
    new=dict(updated,confirmed='direct',unknown='node:2',default='node:1')
    assert N.domain_decision(new,one,'example.org')==('node:1',None)
    assert N.domain_decision(new,one,'1.1.1.2')==('node:2',None)
    assert N.domain_decision(new,two,'only.example')==('node:1',None)
    assert N.domain_decision(new,one,'microsoft.com')==('node:2','Microsoft')
    reject(N.domain_settings,dict(new,ipPolicy=strict['ipPolicy']))
    reject(N.domain_settings,dict(new,confirmed='bad'))
    for confirmed in values:
        out=N.domain_settings(dict(new,lists=[],rules=[],unknown='direct',confirmed=confirmed,ech=False))
        assert N.domain_direct(out) and N.domain_decision(out,one,'1.1.1.1')==('direct',None)
        raw,allowed,direct=N.domain_config(dict(st,domainRouting=out),peers)
        assert direct and len(allowed)==2
        assert all('ip_cidr' not in r for r in json.loads(raw)['route']['rules'])
        assert json.loads(raw)['route']['rules'][-2]['outbound']=='exit'+str(N.DIRECT)
        if confirmed!='direct':
            with patch.object(N.subprocess,'Popen',side_effect=AssertionError('worker must not start')):
                try:N.http_start([],raw)
                except RuntimeError as error:assert str(error)=='HTTP policy'
                else:raise AssertionError('Missing explicit permission for unverified HTTP')
    print('PASS independent choices, 45 legacy combinations and paused rules')
    return new

def panel_access(st,peers,one,two):
    address='9.9.9.1'
    with tempfile.TemporaryDirectory() as td,patch.object(N,'ROOT',Path(td)),patch.object(N,'PANEL_SITE',Path(td)/'nginx.conf'):
        gateway=N.ROOT/'gateway'
        text='# myproxy-ip '+address+'\nserver {\n    listen 443 ssl default_server;\n}\n'
        N.PANEL_SITE.write_text(text)
        with patch.object(N,'cmd',return_value='[{"type":"local"}]') as lookup:
            for invalid in ('127.0.0.1','10.0.0.1','9.9.9.1/32','8.8.8.8','panel.example',''):
                gateway.write_text(invalid)
                assert N.panel_address() is None
            gateway.write_text(address)
            N.PANEL_SITE.write_text(text.replace('443','444'))
            assert N.panel_address() is None and not lookup.called
            N.PANEL_SITE.write_text(text)
            assert N.panel_address()==address
            lookup.return_value='[{"type":"unicast"}]'
            assert N.panel_address() is None
            lookup.side_effect=RuntimeError('route')
            assert N.panel_address() is None
    choices=N.assignments(dict(st,paused=[one]),peers)
    raw=N.classifier(choices,address)
    assert '10.8.1.1' not in raw and '10.8.1.3' not in raw
    assert '10.8.1.2' in raw and 'tcp dport 443' in raw
    assert N.classifier({},address)==N.classifier({})
    d=dict(enabled=True,default='client',unknown='block',ech=True,dns=dict(servers=[],delay=60),
           lists=[dict(id='site',name='Example',domains=['example.org'],subdomains=True)],
           rules=[dict(list='site',client=one,target='block'),dict(list='site',client='',target='direct')])
    model=json.loads(N.domain_config(dict(st,domainRouting=d),peers)[0])
    old=model['route']['rules']
    assert not N.panel_routes(model,None)
    assert N.panel_routes(model,address)
    rules=model['route']['rules']
    assert [r for r in rules if r.get('outbound')!='panel']==old
    for i,r in enumerate(rules):
        if r.get('outbound')!='panel':continue
        assert r['mode']=='and' and r['override_address']==address and r['override_port']==443
        exact,match=r['rules']
        assert exact==dict(network='tcp',port=443,ip_cidr=[address+'/32'])
        assert match=={k:v for k,v in rules[i+1].items() if k not in ('action','outbound')}
        assert rules[i+1]['action']=='route' and 'port' not in match
    assert next(i for i,r in enumerate(rules) if r.get('rule_set')=='mp-list-site' and r['action']=='reject')<next(
        i for i,r in enumerate(rules) if r.get('outbound')=='panel')
    for disabled in (dict(st,paused=[one,two]),dict(st,nodes={'1':dict(disabled=True),'2':{}})):
        assert all(v is None for v in N.assignments(disabled,peers).values())
        base=json.loads(N.domain_config(dict(disabled,domainRouting=d),peers)[0])
        assert not N.panel_routes(base,address)
    print('PASS локальный адрес панели, приоритет запретов, пауза, выключенные выходы, DNS и другие маршруты')


def probe_redirects():
    host='shop.example.org'
    url=b'https://shop.example.org'
    def same(value,port=443):
        head=b'HTTP/1.1 302 Found\r\nLoCaTiOn: '+value+b'\r\n\r\n'
        return N.probe_self_redirect(host,port,head)
    for value in (url,url+b'/',url.upper()+b':443/',b'/',b'//shop.example.org/',b'/#top'):
        assert same(value)
    for value in (b'',b'/next',b'/?code=private',b'http://shop.example.org',url+b'.elsewhere/',
                  url+b':8443/',b'//different.example/',b'/\r\nLocation: /other'):
        assert not same(value)
    assert not same(url,80) and same(b'http://shop.example.org:80',80)
    # Exercise actual HEAD handling with split headers. No Location data goes back to the UI.
    q=dict(host=host,port=80,identity='fixture',exe='unused',rules=[],address='8.8.8.8',
           expected='node:1',bindings={'1':('dummy','1.1.1.1',1)})
    with patch.object(N,'probe_selection',return_value='exit1') as select,patch.object(N,'probe_socket') as dial:
        sock=dial.return_value.__enter__.return_value
        for code,location,loop in [(302,b'/',True),(308,b'http://shop.example.org',True),
                                   (302,b'/next?secret=test',False),(200,b'/',False),(403,b'/',False)]:
            sock.recv.side_effect=[b'HTTP/1.1 '+str(code).encode()+b' Status\r\nLoc',b'ation: '+location+b'\r\n\r\n']
            reply=N.probe_exchange(q)
            assert reply['status']==code and bool(reply.get('selfRedirect'))==loop
            assert 'secret' not in str(reply)
        assert dial.call_count==5 and sock.sendall.call_count==5
        select.return_value='exit2'
        assert N.probe_exchange(q)==dict(outcome='different',actual='node:2') and dial.call_count==5
    print('PASS redirects to the original URL, split headers, no following or exposing Location')

def route_checks(st,peers,one,two):
    """Тестируем потерю связи, доступ, смену правил и отсутствие записи в конфигурацию."""
    from contextlib import ExitStack
    from unittest.mock import Mock
    q=dict(op='route_probe',rev=st['rev'],ref=one,host='www.example.org',scheme='https',via='amnezia')
    group=dict(id='example',name='Demo',subdomains=True,domains=['example.org'])
    d=dict(enabled=True,confirmed='direct',unknown='direct',default='block',dns=dict(servers=[],delay=60),
           lists=[group],rules=[dict(list='example',client='',target='node:1'),dict(list='example',client=one,target='node:2')])
    state=dict(st,domainRouting=d)
    for ref,expected in [(one,'node:2'),(two,'node:1')]:
        assert C.probe_expected(state,ref,1,q['host'],'8.8.8.8','https')['target']==expected
    for proto,want in [('http','direct'),('https','node:1')]:
        assert C.probe_expected(state,one,1,'8.8.8.8','8.8.8.8',proto)['target']==want
    offline=dict(state,nodes={'1':{},'2':dict(disabled=True)})
    assert C.probe_expected(offline,one,1,q['host'],'8.8.8.8','https')['unavailable']=='node:2'
    # Включается на стенде. Копия sing-box соединяется только с локальными приёмниками.
    binary=os.environ.get('MYPROXY_TEST_SING_BOX')
    if binary:
        route=json.loads(N.domain_config(state,peers)[0])['route']
        for source,host,expected in [('10.8.1.1',q['host'],2),('10.8.1.2',q['host'],1),
                                     ('10.8.1.1','other.org',None),('10.8.1.1','8.8.8.8',N.DIRECT)]:
            first=('HEAD / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode()
            tag=N.probe_selection(Path(binary).resolve(),route['rules'],source+'/32','8.8.8.8',80,first,route['rule_set'])
            assert N.probe_target(tag,'8.8.8.8',80,first)==expected
    web=W.app.test_client()
    def check(body,origin=W.ORIGIN):
        return web.post('/api/manage',json=body,base_url=W.ORIGIN,headers={'X-MP':'1','Origin':origin}).status_code
    assert check(q)==401
    with patch.object(W,'authorized',return_value=True),patch.object(W,'send_control',return_value={}) as api:
        assert check(q,'https://other.example')==403
        assert check(dict(q,config=d))==403 and not api.called
        assert check(q)==200 and api.call_args.args[0]==q
    with ExitStack() as stack:
        def mock(obj,name,value):
            return stack.enter_context(patch.object(obj,name,return_value=value))
        mock(C.U,'running',False)
        mock(C.T,'journal',Mock(exists=lambda:False))
        current=mock(N,'settings',state)
        mock(N,'read_peers',peers)
        mock(N,'domain_binary','/test/sing-box')
        mock(N,'xray_binding',('test','10.1.2.3',1))
        mock(C.E,'_local_ips',{N.ip.IPv4Address('9.9.9.9')})
        mock(N,'namespace',(123,[],[],53))
        mock(N,'panel_address',None)
        mock(N,'domain_ready',True)
        mock(C,'cmd','ok')
        raw,permitted,_=N.domain_config(state,peers)
        key=(123,N.R.hashof(raw.encode()),tuple(sorted((a,peers[a][1]) for a in permitted)))
        stack.enter_context(patch.object(N,'_domain_proc',object()))
        stack.enter_context(patch.object(N,'_domain_key',key))
        call=mock(N,'probe_run',None)
        save=mock(N,'save',None)
        apply=mock(N,'apply',None)
        for changes in [dict(rev=0),dict(scheme='ftp'),dict(via='custom'),dict(config=d),
                        dict(ref='f'*24),dict(host='127.0.0.1'),dict(host='169.254.169.254'),
                        dict(host='9.9.9.9'),dict(host='example.org/path'),dict(host='1.1.1.1',destination='8.8.8.8')]:
            reject(C.run,dict(q,**changes))
        current.return_value=dict(state,paused=[one])
        reject(C.run,q)
        current.return_value=state
        with patch.object(N,'_domain_key',None):reject(C.run,q)
        assert not call.called
        dns=dict(addresses=['8.8.8.8'])
        call.side_effect=[dns]
        reject(C.run,dict(q,destination='1.1.1.1'))
        call.side_effect=[dict(addresses=['8.8.8.8','10.1.2.3'])]
        reject(C.run,q)
        for payload,want in [
            (dict(outcome='response',actual='node:2',status=429),'match'),
            (dict(outcome='response',actual='node:2',status=None),'unconfirmed'),
            (dict(outcome='unconfirmed',issue='timeout'),'unconfirmed'),
            (dict(outcome='blocked',actual='block'),'different'),
            (dict(outcome='different',actual='node:1'),'different')]:
            call.side_effect=[dns,payload]
            result=C.run(q)
            assert result['outcome']==want and result['saved']['target']=='node:2'
            assert 'config' not in result and call.call_args.kwargs['identity']=='10.8.1.1/32'
            assert call.call_args.kwargs['rule_sets']==json.loads(raw)['route']['rule_set']
        call.side_effect=[{}]
        assert C.run(q)['issue']=='dns'
        call.side_effect=[dns,dict(outcome='blocked',actual='block')]
        assert C.run(dict(q,host='other.org'))['outcome']=='blocked'
        current.return_value=offline
        raw=N.domain_config(offline,peers)[0]
        with patch.object(N,'_domain_key',(123,N.R.hashof(raw.encode()),key[2])):
            call.side_effect=[dns,dict(outcome='blocked',actual='block')]
            answer=C.run(q)
            assert answer['outcome']=='unconfirmed' and answer['issue']=='unavailable'
        # A name and a CIDR can match different exits even without duplicate IP entries.
        extra=dict(id='ips',name='IP list',subdomains=False,domains=['8.8.4.0/24'])
        rule=dict(list='ips',client='',target='node:2')
        policy=dict(d,lists=[group,extra],rules=[rule,*d['rules']])
        current.return_value=dict(st,domainRouting=policy)
        if binary:
            import ssl
            # Local sing-box listeners only. Validate both visible and absent SNI.
            route=json.loads(N.domain_config(current.return_value,peers)[0])['route']
            for host,addr,want in [(q['host'],'8.8.8.8',1),(q['host'],'8.8.4.4',1),
                                   ('8.8.4.4','8.8.4.4',2),('8.8.8.8','8.8.8.8',1)]:
                outgoing=ssl.MemoryBIO()
                tls=ssl.create_default_context().wrap_bio(ssl.MemoryBIO(),outgoing,server_hostname=host)
                try:tls.do_handshake()
                except ssl.SSLWantReadError:pass
                first=outgoing.read()
                tag=N.probe_selection(Path(binary).resolve(),route['rules'],'10.8.1.2/32',addr,443,first,route['rule_set'])
                assert N.probe_target(tag,addr,443,first)==want
                assert C.probe_expected(current.return_value,two,1,host,addr,'https')['target']=='node:'+str(want)
            print('PASS TLS domain priority and IPv4 fallback without SNI in sing-box')
        ips=['8.8.8.8','8.8.8.8','8.8.8.9','8.8.8.10','8.8.8.11','8.8.4.4']
        checks=[]
        def worker(ns,stage,**args):
            assert args['host']==q['host']
            if stage=='dns':return dict(addresses=ips)
            checks.append(args['address'])
            if args['address']=='8.8.4.4':
                return dict(outcome='response',actual=args['expected'],status=302,selfRedirect=True)
            if args['address']=='8.8.8.9':return dict(outcome='unconfirmed',issue='timeout')
            return dict(outcome='response',actual=args['expected'],status=200)
        call.side_effect=worker
        with patch.object(C,'probe_plan',return_value=([],lambda:True,{})):
            for via in ('amnezia','xray'):
                checks.clear()
                query=dict(q,ref=two,via=via)
                answer=C.run(query)
                rows=answer['addresses']
                assert [v['address'] for v in rows]==list(dict.fromkeys(ips))
                assert len(checks)==4 and len(set(checks))==4
                assert answer['byName']['target']==rows[0]['saved']['target']=='node:1'
                assert rows[-1]['saved']['target']=='node:1' and rows[-1]['saved']['name']=='Demo'
                assert rows[-1]['byIp']['target']=='node:2' and rows[-1]['byIp']['name']=='IP list'
                assert rows[0]['status']==200 and rows[1]['issue']=='timeout' and rows[-1]['outcome']=='calculated'
                checks.clear()
                answer=C.run(dict(query,destination='8.8.4.4'))
                assert checks==['8.8.4.4'] and answer['status']==302 and answer['address']=='8.8.4.4'
                assert answer['selfRedirect'] and answer['saved']['target']=='node:1'
                assert all(v['outcome']=='calculated' for v in answer['addresses'][:-1])
                checks.clear()
                for invalid in ('127.0.0.1','10.0.0.1','9.9.9.9'):
                    ips.append(invalid)
                    reject(C.run,query)
                    ips.pop()
                assert not checks
            # Hidden name, personal priority and disabled shared rules use the same lookup.
            current.return_value=dict(st,domainRouting=dict(policy,rules=[*d['rules'],rule]))
            row=C.run(dict(q,ref=two,destination='8.8.4.4'))['addresses'][-1]
            assert row['saved']['target']=='node:1' and row['byIp']['target']=='node:2'
            current.return_value=dict(st,domainRouting=policy,skipCommonRules=['CZ'])
            row=C.run(dict(q,ref=two,destination='8.8.4.4'))['addresses'][-1]
            assert row['saved']['skipCommonRules'] and row['saved']['target']==row['byIp']['target']=='node:1'
            row=C.run(dict(q,destination='8.8.4.4'))['addresses'][-1]
            assert row['saved']['target']=='node:2' and row['byIp']['target']=='node:1'
            current.return_value=state
        # A slow batch must leave the remaining rows as calculation only.
        items=[dict(saved=dict(target=n),outcome='calculated') for n in (1,1,2,2)]
        with patch.object(C.time,'monotonic',side_effect=[0,3]):
            C.probe_sites(items,lambda item:dict(outcome='checked'),lambda:None)
        assert [v['outcome'] for v in items]==['checked','calculated','checked','calculated']
        print('PASS every DNS address, effective exits, hidden names, selective probes, time and safety limits')
        current.side_effect=[state,state,dict(state,rev=state['rev']+1)]
        call.side_effect=[dns,dict(outcome='response',actual='node:2',status=200)]
        reject(C.run,q)
        assert not save.called and not apply.called
    print('PASS сверка маршрута, права, DNS, блокировка, смена ревизии и отсутствие ложного подтверждения')

def main():
    draft_checks()
    probe_redirects()
    one,two,blocked='a'*24,'b'*24,'c'*24
    peers={'10.8.1.1':('CZ-Phone',one),'10.8.1.2':('CZ-Test',two),'10.8.1.3':('ZZ-New',blocked)}
    st=dict(nodes={'1':{},'2':{}},routingVersion=2,rules=dict(CZ='1',IL='2'),default='1',rev=9)
    for n in (1,2):N.health.record(n,st['nodes'][str(n)],True)
    assert not N.domain_enabled(st)
    # Без подходящего кода именно общий выход определяет доступ.
    assert N.assignments(st,peers)['10.8.1.3']==1
    st['default']=None
    assert N.assignments(st,peers)['10.8.1.3'] is None
    route_checks(st,peers,one,two)
    panel_access(st,peers,one,two)
    rule_recipients(st,peers,one,two)
    mixed_priority(st,peers,one,two)
    d=dict(enabled=False,default='client',unknown='block',lists=[
        dict(id='a',name='Microsoft',domains='Microsoft.COM. OFFICE.com,*.microsoft.com;live.com\nпример.рф',subdomains=True),
        dict(id='b',name='Other',domains=['only.example'],subdomains=False)],
        rules=[dict(list='a',target='client',client=''),dict(list='a',target='node:2',client=one),
               dict(list='b',target='direct',client='')])
    d=N.domain_settings(d)
    mixed=ip_lists(dict(d,enabled=True),one,two,st,peers)
    strict=http_policy(mixed,st,peers,one,two)
    split=independent(d,strict,st,peers,one,two)
    assert d['lists'][0]['domains']==['microsoft.com','office.com','live.com','xn--e1afmkfd.xn--p1ai']
    assert N.domain_settings(d)==d
    for v in ['microsoft.com','a.b.microsoft.com','LOGIN.OFFICE.COM.','пример.рф','live.com']:
        assert N.domain_decision(d,one,v)==('node:2','Microsoft')
        assert N.domain_decision(d,two,v)==('client','Microsoft')
    for v in ['notmicrosoft.com','microsoft.com.evil.test','a.only.example']:
        assert N.domain_decision(d,one,v)==('client',None)
    assert N.domain_decision(d,one,'only.example')==('direct','Other')
    assert N.domain_decision(d,one,'')==('block',None)
    for v in ['1.2.3.4','https://domain.test','/','x..test','abc.test:443','-a.example','x.*.test',
              'a\n.invalid','a'*64+'.test','*','a.test#','a.test/abc']:
        reject(N.domain_name,v)
    reject(N.domain_settings,dict(d,enabled=1))
    reject(N.domain_settings,dict(d,lists=[*d['lists'],dict(d['lists'][0],id='c')]))
    reject(N.domain_settings,dict(d,rules=d['rules']*2))
    reject(N.domain_settings,dict(d,rules=[dict(d['rules'][0],target='shell')]))
    reject(N.domain_settings,dict(d,rules=[dict(d['rules'][0],list='x')]))
    big=large_lists(st)
    on=dict(d,enabled=True)
    raw,allowed,direct=N.domain_config(dict(st,domainRouting=on),peers)
    assert direct and set(allowed)=={'10.8.1.1','10.8.1.2'}
    assert json.loads(raw)['log']['disabled']
    assert one not in raw and 'Phone' not in raw and '10.8.1.3/32' not in raw
    # Отсутствующий сервер закрывает выход даже при прямом маршруте по умолчанию.
    raw,allowed,direct=N.domain_config(dict(st,nodes={'1':{}},domainRouting=dict(on,default='direct'),paused=[two]),peers)
    assert list(allowed)==['10.8.1.1']
    rules=json.loads(raw)['route']['rules']
    assert next(r for r in rules if r.get('rule_set')=='mp-list-a')['action']=='reject'
    assert rules[-1]==dict(action='reject',method='drop')
    with tempfile.TemporaryDirectory() as root:
        N.ROOT=Path(root);N.CONF=N.ROOT/'routes.json'
        C.U.running=lambda:False
        N.save(st)
        with patch.object(N,'read_peers',return_value=peers),patch.object(N,'apply') as apply,patch.object(N,'domain_binary') as fetch:
            q=dict(op='domains',rev=9,config=d,allowDirect=False)
            assert C.run(q)['saved'] and apply.call_count==1 and not fetch.called
            assert N.settings()['domainRouting']==d
            reject(C.run,q)
            p=dict(op='domain_preview',rev=10,config=on,ref=one,host='a.microsoft.com')
            off=dict(target='node:1',off=True)
            assert C.run(p)==dict(saved=off,target='node:2',name='Microsoft')
            assert C.run(dict(p,config=mixed,host='1.1.1.1'))['target']=='node:2'
            assert C.run(dict(p,config=mixed,host='1.1.1.2'))['target']=='node:2'
            assert C.run(dict(p,config=dict(mixed,unknown='block'),host='1.1.1.2'))['target']=='block'
            assert C.run(dict(p,config=mixed,host='other.org',destination='1.0.0.2'))['target']=='node:2'
            with patch.object(N,'probe_run',side_effect=AssertionError('network request during calculation')):
                comparison=C.run(dict(p,config=mixed,ref=two,destination='1.0.0.10'))
                assert comparison['target']=='node:1' and comparison['name']=='Microsoft'
                assert comparison['byName']['target']=='node:1' and comparison['byName']['name']=='Microsoft'
                assert comparison['byIp']['target']=='node:1' and comparison['byHttp']['target']=='direct'
            assert C.run(dict(p,config=strict,host='1.1.1.2'))==dict(saved=off,confirmed='direct',target='node:1',name=None)
            assert C.run(dict(p,config=strict,host='1.1.1.1'))==dict(saved=off,target='node:2',name='Microsoft')
            assert C.run(dict(p,config=strict,host='1.1.1.2',ref=blocked))==dict(blocked=True,target='block')
            assert C.run(dict(p,config=split,host='1.1.1.2'))==dict(saved=off,target='node:2',confirmed='direct',name=None)
            assert C.run(dict(p,config=split,host='example.org'))==dict(saved=off,target='node:1',name=None)
            no_name=dict(split,confirmed='block',unknown='direct',lists=[],rules=[])
            reject(C.run,dict(q,rev=10,config=no_name))
            for ip in ('1.1.1.1','1.1.1.2'):
                assert C.run(dict(p,config=no_name,host=ip))==dict(saved=off,target='direct',confirmed='block',name=None)
            assert C.run(dict(p,config=no_name,ref=blocked,host='1.1.1.1'))['blocked']
            reject(C.run,dict(q,rev=10,config=split))
            reject(C.run,dict(q,rev=10,config=dict(strict,enabled=True)))
            assert C.run(dict(p,ref=blocked))['blocked']
            assert C.run(dict(p,ref=two,host='other.test'))['target']=='node:1'
            assert not fetch.called
            q.update(rev=10,config=on)
            reject(C.run,q)
            assert not fetch.called
            q['allowDirect']=True
            fetch.side_effect=N.DomainError('offline')
            reject(C.run,q)
            assert N.settings()['rev']==10
            fetch.side_effect=None
            apply.side_effect=[RuntimeError('TUN failed'),None]
            reject(C.run,q)
            assert N.settings()['rev']==10 and not N.domain_enabled(apply.call_args.args[0])
            apply.side_effect=None
            assert C.run(q)['saved'] and N.domain_enabled(N.settings())
            actual=dict(p,rev=11,host='1.1.1.1')
            assert C.run(actual)==dict(target='block',name=None,confirmed='block')
            revised=dict(on,confirmed='direct',unknown='client')
            view=C.run(dict(actual,config=revised))
            assert view==dict(target='node:1',name=None,confirmed='direct',saved=dict(target='block',name=None,confirmed='block'))
            assert N.settings()['domainRouting']==on
            assert C.run(dict(actual,config=dict(revised,unknown='direct')))['target']=='direct'
            before=N.CONF.read_bytes()
            apply.reset_mock();fetch.reset_mock()
            group=big['lists'][0]
            over=dict(big,lists=[dict(group,domains=[*group['domains'],'extra.test'])])
            reject(C.run,dict(q,rev=11,config=over))
            assert N.CONF.read_bytes()==before and not apply.called and not fetch.called
            print('PASS saved vs draft comparison, disabled status and unchanged files')
        with patch.object(N,'B',Path(root)),patch.object(N,'cmd') as fake,patch.object(N.os,'uname') as machine:
            machine.return_value.machine='x86_64'
            def corrupt(*args,**kw):Path(args[-2]).write_bytes(b'corrupt')
            fake.side_effect=corrupt
            reject(N.domain_binary,True)
            assert not (Path(root)/'sing-box').exists()
    client=W.app.test_client()
    def request(data,origin=W.ORIGIN):
        return client.post('/api/transfer',json=data,base_url=W.ORIGIN,headers={'Origin':origin,'X-MP':'1'})
    assert request(q).status_code==401
    with patch.object(W,'authorized',return_value=True),patch.object(W,'send_control',return_value={'saved':True}) as send:
        assert request(q,origin='https://example.org').status_code==403
        assert request(dict(q,cmd='invalid')).status_code==400
        assert not send.called
        assert request(dict(q,config=big)).status_code==200
        assert request(p).status_code==200
        assert request(dict(p,destination='1.1.1.1')).status_code==200
        assert request(dict(q,destination='1.1.1.1')).status_code==400
    # Exercise the response framing too. A truncated successful save made the
    # panel report a failure, and a truncated state prevented the next login.
    with patch.object(W,'authorized',return_value=True),patch.object(W.socket,'socket') as socket:
        conn=socket.return_value.__enter__.return_value
        for op,field in [('domains','config'),('state','domainRouting')]:
            reply=json.dumps({field:big}).encode()+b'\n'
            conn.makefile.return_value=io.BytesIO(reply)
            if op=='domains':response=request(dict(q,config=big))
            else:response=client.post('/api/manage',json=dict(op=op),base_url=W.ORIGIN,headers={'Origin':W.ORIGIN,'X-MP':'1'})
            assert response.status_code==200 and response.get_json()[field]==big
    import test_settings
    with tempfile.TemporaryDirectory() as root:
        original,events,_,_=test_settings.fixture(Path(root))
        # В тесте резервных копий номера выходов 1 и 3.
        strict=dict(strict,enabled=False,rules=[dict(r,target='node:3') if r['target']=='node:2' else r for r in strict['rules']])
        saved=dict(original,domainRouting=dict(strict,enabled=True))
        blob=T.seal(T.serial(saved),phrase:=secrets.token_urlsafe(22))
        def restore(op,**kw):return C.run(dict(op=op,rev=7,archive=blob,phrase=phrase,**kw))
        assert restore('settings_preview')['domains']==3
        sel=dict(servers=[],rules=[],default=False,domains=True)
        review=restore('settings_plan',selection=sel)
        restore('settings_restore',selection=sel,token=review['token'],confirm=True)
        assert N.settings()['domainRouting']==strict and N.settings()['nodes']==original['nodes']
        print('PASS IPv4, CIDR validation, overlapping personal rules, literal fallback, preview and backup')
        print('PASS bulk domain lists, privacy, rule order, preview, fail closed, rollback, session, independent restore')
if __name__=='__main__':main()
