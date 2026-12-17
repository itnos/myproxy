"""Offline domain rule, session, lifecycle and restore tests. No download or system changes."""
import json,os,secrets,sys,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='192.0.2.10'
import network as N, control as C, transfer as T, web as W

def reject(fn,*args):
    try:fn(*args)
    except (N.DomainError,C.Reject):return
    raise AssertionError('Expected rejection')

def main():
    one,two,blocked='a'*24,'b'*24,'c'*24
    peers={'10.8.1.1':('CZ-Alex',one),'10.8.1.2':('CZ-Test',two),'10.8.1.3':('ZZ-New',blocked)}
    st=dict(nodes={'1':{},'2':{}},active=dict(CZ=1,IL=2),rules=dict(CZ='CZ',IL='IL'),default='CZ',rev=9)
    assert not N.domain_enabled(st)
    d=dict(enabled=False,default='client',unknown='block',lists=[
        dict(id='a',name='Microsoft',domains='Microsoft.COM. OFFICE.com,*.microsoft.com;live.com\nпример.рф',subdomains=True),
        dict(id='b',name='Other',domains=['only.example'],subdomains=False)],
        rules=[dict(list='a',target='client',client=''),dict(list='a',target='country:IL',client=one),
               dict(list='b',target='direct',client='')])
    d=N.domain_settings(d)
    assert d['lists'][0]['domains']==['microsoft.com','office.com','live.com','xn--e1afmkfd.xn--p1ai']
    assert N.domain_settings(d)==d
    for v in ['microsoft.com','a.b.microsoft.com','LOGIN.OFFICE.COM.','пример.рф','live.com']:
        assert N.domain_decision(d,one,v)==('country:IL','Microsoft')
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
    big=dict(d,lists=[dict(d['lists'][0],domains=[str(i)+'.example.org' for i in range(2000)])],rules=d['rules'][:1])
    assert len(N.domain_settings(big)['lists'][0]['domains'])==2000
    on=dict(d,enabled=True)
    raw,allowed,direct=N.domain_config(dict(st,domainRouting=on),peers)
    assert direct and set(allowed)=={'10.8.1.1','10.8.1.2'}
    assert json.loads(raw)['log']['disabled']
    assert one not in raw and 'Alex' not in raw and '10.8.1.3/32' not in raw
    # A deleted country is an explicit reject, even with direct as default.
    raw,allowed,direct=N.domain_config(dict(st,active={'CZ':1},domainRouting=dict(on,default='direct'),paused=[two]),peers)
    assert list(allowed)==['10.8.1.1']
    rules=json.loads(raw)['route']['rules']
    assert next(r for r in rules if 'domain_suffix' in r)['action']=='reject'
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
            assert C.run(p)==dict(target='country:IL',name='Microsoft')
            assert C.run(dict(p,ref=blocked))['blocked']
            assert C.run(dict(p,ref=two,host='other.test'))['target']=='country:CZ'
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
    import test_settings
    with tempfile.TemporaryDirectory() as root:
        original,events,_,_=test_settings.fixture(Path(root))
        saved=dict(original,domainRouting=on)
        blob=T.seal(T.serial(saved),phrase:=secrets.token_urlsafe(22))
        def restore(op,**kw):return C.run(dict(op=op,rev=7,archive=blob,phrase=phrase,**kw))
        assert restore('settings_preview')['domains']==2
        sel=dict(servers=[],rules=[],default=False,domains=True)
        review=restore('settings_plan',selection=sel)
        restore('settings_restore',selection=sel,token=review['token'],confirm=True)
        assert N.settings()['domainRouting']==d and N.settings()['nodes']==original['nodes']
        print('PASS bulk domain lists, privacy, rule order, preview, fail closed, rollback, session, independent restore')
if __name__=='__main__':main()
