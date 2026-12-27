"""Offline Xray tests. No service, DNS request or real credential is used."""
import os,json,sys,tempfile,copy,socket
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='8.8.8.8'
import control as C,network as N,transfer as T,ingress as I,web as W
from test_settings import refused
from test_clients import load_lab

def profile(auto=False):
    outs=[dict(protocol='vless',tag='vpn',settings={}),dict(protocol='freedom',tag='direct'),
          dict(protocol='vless',tag='proxygpt'),dict(protocol='loopback',tag='proxygpt-loop')]
    cfg=dict(inbounds=[dict(tag='client',protocol='socks',listen='::',port=10808)],outbounds=outs,
             routing={'rules':[dict(network='tcp,udp',outboundTag='direct')]})
    if auto:
        cfg['routing'].update(balancers=[dict(tag='auto',selector=['vpn'],fallbackTag='vpn')])
        cfg['routing']['rules'].append(dict(balancerTag='auto'))
    return cfg

def rejected(fn,*args):
    try:fn(*args)
    except (ValueError,KeyError,I.Stop):return
    raise AssertionError('unsafe input accepted')

def transform():
    relay=dict(address='192.0.2.10',host='vpn.example.org',uuid='test')
    rows=W.xray_profiles([profile(),profile(True)],relay)
    for i,v in enumerate(rows):
        assert {o['tag'] for o in v['outbounds']}=={'mp-deny','vpn','mp-receiver','mp-loop'}
        assert v['outbounds'][0]['protocol']=='blackhole'
        assert v['inbounds'][0]['listen']=='127.0.0.1'
        hop,traffic=v['routing']['rules']
        assert hop['inboundTag']==['mp-hop']
        assert (hop['balancerTag']=='auto' if i else hop['outboundTag']=='vpn')
        assert traffic==dict(type='field',network='tcp,udp',outboundTag='mp-receiver')
        entry=v['outbounds'][-2]
        stream=entry['streamSettings']
        assert stream['security']=='tls' and not stream['tlsSettings'].get('allowInsecure')
        assert stream['sockopt']['dialerProxy']=='mp-loop'
        assert entry['settings']['vnext'][0]['users'][0]['id']=='test'
    bad=profile(True);bad['routing']['balancers'][0]['fallbackTag']='direct'
    rejected(W.xray_profiles,[profile(),bad],relay)
    rejected(W.xray_profiles,[dict(outbounds=[dict(protocol='freedom')])],relay)
    for url in ['file:///file','http://vpn.example.org','https://user@vpn.example.org','https://vpn.example.org:99','https://one.example/#token']:
        rejected(I.xray_url,url)
    for host in ['127.0.0.1','169.254.169.254','10.1.0.1','8.8.8.8','224.0.0.1']:
        addresses=[(socket.AF_INET,socket.SOCK_STREAM,6,'',(host,443))]
        with patch.object(socket,'getaddrinfo',return_value=addresses),patch.object(socket,'socket',side_effect=AssertionError('Network')):
            rejected(W.fetch_xray,'https://vpn.example.org/test')

def site(root):
    I.NGINX=root;folder=root/'conf.d';folder.mkdir()
    path=folder/'myproxy-ip.conf'
    path.write_text('# myproxy-ip 8.8.8.8\n'+(Path(__file__).resolve().parents[1]/'nginx-ip.in').read_text().replace('@IP@','8.8.8.8'))
    I.site_path().write_text(I.virtual_host('8.8.8.8','panel.example.org'))
    old=path.read_text()
    with patch.object(I,'reload_site',side_effect=[RuntimeError('test'),None]):
        try:I.configure_xray()
        except RuntimeError:pass
        assert path.read_text()==old and I.XRAY_LOCATIONS not in I.site_path().read_text()
    with patch.object(I,'reload_site') as check:
        I.configure_xray();I.configure_xray()
        assert check.call_count==1 and not I.xray_changes()
        assert I.XRAY_LOCATIONS in I.virtual_host('8.8.8.8','new.example.org')

def api(root):
    data,_,events=load_lab(root)
    st=N.settings()
    addr='10.8.1.2'
    cz=N.read_peers()[addr][1]
    il=N.read_peers()['10.8.1.1'][1]
    C.ROOT=root;N.BASE=Path(__file__).resolve().parents[1]
    I.ensure_xray=lambda:None
    I.site_name=lambda:'panel.example.org'
    N.domain_binary=lambda **kw:None
    N.check_xray_port=lambda:None
    N.sync_xray=lambda *args:None
    N.apply_domains=lambda *args:None
    def run(op,**kwargs):
        if op!='xray_sub':kwargs['rev']=N.settings()['rev']
        return C.run(dict(op=op,**kwargs))
    source='https://vpn.example.org/u/provider-secret'
    refused(run,'xray_save',url=source,name='CZ-A')
    refused(run,'xray_save',url=source,client='f'*24)
    a=run('xray_save',url=source,name='IL-Test',client=cz)['ref']
    b=run('xray_save',url=source,name='CZ-Phone',client=il)['ref']
    refused(run,'xray_save',url=source,name='IL-Test',client=cz)
    refused(run,'xray_save',url=source,client=a)
    rows=T.open_xray(N.settings());assert len(rows)==2
    link=lambda ref:run('xray_link',ref=ref)['link']
    old=link(a)
    assert old!=link(b) and old.endswith('/'+rows[a]['token']+'/sub') and source not in old
    assert rows[a]['uuid']!=rows[b]['uuid']
    for secret in [source,rows[a]['token'],rows[b]['uuid']]:
        assert secret not in N.CONF.read_text() and secret not in json.dumps(C.xray_public(N.settings()))
    with patch.object(C.U,'status',return_value={}),patch.object(N,'status',return_value=0):
        state=C.public(N.settings())
        assert state['xray']==C.xray_public(N.settings()) and 'provider-secret' not in json.dumps(state)
    def control(data):
        try:return W.jsonify(C.run(data)),200
        except C.Reject:return W.jsonify(error='Denied'),400
    with patch.object(W,'send_control',control),patch.object(W,'fetch_xray',return_value=([profile(),profile(True)],'')) as fetch:
        web=W.app.test_client()
        assert web.get(old+'?url=override').status_code==404
        assert web.get(old.replace(rows[a]['token'],'0'*64)).status_code==404 and not fetch.called
        assert web.post('/api/manage',base_url=W.ORIGIN,headers={'Origin':W.ORIGIN,'X-MP':'1'},json={'op':'xray_link','ref':a}).status_code==401
        original=dict(op='xray_original',ref=a,rev=N.settings()['rev'])
        def show(q):
            return web.post('/api/manage',base_url=W.ORIGIN,headers={'Origin':W.ORIGIN,'X-MP':'1'},json=q)
        assert show(original).status_code==401
        with patch.object(W,'authorized',return_value=True):
            assert show(dict(original,ref='f'*24)).status_code==400
            assert show(dict(original,rev=-1)).status_code==400
            assert show(dict(original,url='override')).status_code==400
            reply=show(original)
            assert reply.get_json()=={'url':source} and 'no-store' in reply.headers['Cache-Control']
            assert not fetch.called and original['rev']==N.settings()['rev']
        valid=web.get(old)
        assert valid.status_code==200 and 'no-store' in valid.headers['Cache-Control']
        assert rows[a]['uuid'] in valid.text and rows[b]['uuid'] not in valid.text and source not in valid.text
        run('xray_pause',ref=a);assert web.get(old).status_code==404
        assert run('xray_original',ref=a)==dict(url=source)
        run('xray_resume',ref=a);assert web.get(old).status_code==200
        run('xray_save',ref=a,client=cz,name='IL-Laptop',url='')
        assert link(a)==old
        run('xray_rotate',ref=a)
        assert web.get(old).status_code==404 and web.get(link(a)).status_code==200
        assert T.open_xray(N.settings())[a]['uuid']!=rows[a]['uuid']
        with patch.object(W,'fetch_xray',side_effect=ValueError(source)):
            failed=web.get(link(a))
            assert failed.status_code==502 and source not in failed.text
    st=N.settings()
    d=dict(enabled=True,default='client',confirmed='client',unknown='block',
           lists=[dict(id='test',name='Docs',domains=['example.org','1.1.1.1'],subdomains=True)],
           rules=[dict(list='test',client='',target='node:1'),dict(list='test',client=cz,target='node:3')])
    for n in (1,3):N.health.record(n,st['nodes'][str(n)],True)
    st['domainRouting']=d;N.save(st)
    rows=T.open_xray(st);saved=link(a)
    model=json.loads(N.xray_config(st,rows)[0])
    assert len(model['inbounds'][0]['users'])==2
    rules=[r for r in model['route']['rules'] if r.get('rule_set')=='mp-list-test']
    assert rules[0]['auth_user']==[a] and rules[0]['outbound']=='exit3'
    assert rules[1]['auth_user']==sorted(rows) and rules[1]['outbound']=='exit1'
    assert [r for r in model['route']['rules'] if r.get('rule_set')=='mp-ip-test']==[
        dict(r,rule_set='mp-ip-test') for r in rules]
    for ref,code in [(cz,'3'),(il,'1')]:
        assert run('domain_preview',config=d,ref=ref,host='www.example.org')['target']=='node:'+code
    # One selection in the editor produces one normal rule per owner. A
    # client's own gateway must still follow that client on both transports.
    multi=dict(d,rules=[dict(list='test',client='',target='block')]+[
        dict(list='test',client=ref,target='client') for ref in (cz,il)])
    for ref,code in [(cz,'3'),(il,'1')]:
        result=run('domain_preview',config=multi,ref=ref,host='www.example.org')
        assert result['target']=='node:'+code
    for server in (1,4):
        sample=dict(st,rules=dict(st['rules'],IL=str(server)),domainRouting=multi)
        for raw,field,left,right in [
            (N.domain_config(sample,N.read_peers())[0],'source_ip_cidr',addr+'/32','10.8.1.1/32'),
            (N.xray_config(sample,rows)[0],'auth_user',a,b)
        ]:
            matches=[r for r in json.loads(raw)['route']['rules'] if r.get('rule_set')=='mp-list-test']
            assert matches[0][field]==[left] and matches[0]['outbound']=='exit3'
            assert matches[1][field]==[right] and matches[1]['outbound']=='exit'+str(server)
            assert all(r['action']=='reject' for r in matches[2:]) and len(matches)>2
    for params in (dict(format='json'),dict(phrase='temporary-test-archive-password')):
        archive=run('export',**params)['archive']
        assert (source in archive)==('format' in params)
        data=T.read_archive(dict(archive=archive,**params))
        assert data['xray']==rows and 'xray' not in data['routes']
        run('xray_remove',ref=a)
        assert N.settings()['domainRouting']==d
        refused(run,'xray_link',ref=a)
        q=dict(archive=archive,**params)
        assert run('settings_preview',**q)['xrayCount']==2
        q['selection']=dict(xray=True,servers=[],rules=[],default=False,domains=True,resumeRouting=True)
        dig=run('settings_plan',**q)
        assert source not in json.dumps(dig)
        run('settings_restore',confirm=True,token=dig['token'],**q)
        assert link(a)==saved and T.open_xray(N.settings())==rows and N.settings()['domainRouting']==d

    # Two links can share an owner without duplicate routes or shared passwords.
    other=run('xray_save',url=source,client=cz)['ref']
    active=lambda:N.xray_access(N.settings(),T.open_xray(N.settings()),N.read_peers())
    def routed():
        now=N.settings()
        cfg=json.loads(N.xray_config(now,T.open_xray(now))[0])
        return [r for r in cfg['route']['rules'] if r.get('rule_set')=='mp-list-test']
    assert routed()[0]['auth_user']==sorted([a,other])
    assert len(N.settings()['domainRouting']['rules'])==2
    assert link(other)!=link(a)
    run('xray_pause',ref=other);assert set(active())=={a,b}
    run('xray_resume',ref=other)
    assert set(active())=={a,b,other}
    # v1.5.0 subscriptions must not authenticate by matching a display name.
    state=N.settings();legacy=T.open_xray(state)
    historic=legacy[other]
    del historic['client']
    historic['name']=N.read_peers()[addr][0]
    state['domainRouting']['rules'].append(dict(list='test',client=other,target='block'))
    T.save_xray(state,legacy);N.save(state)
    refused(run,'xray_sub',token=historic['token'])
    assert set(active())=={a,b}
    assert run('xray_original',ref=other)==dict(url=source)
    refused(run,'domain_preview',config=d,host='example.org',ref=other)
    refused(run,'domains',config=state['domainRouting'])
    refused(run,'xray_save',ref=other,client=cz)
    run('xray_save',ref=other,client=cz,confirmBinding=True)
    assert run('xray_sub',token=historic['token'])['uuid']==historic['uuid']
    assert N.settings()['domainRouting']==d
    assert routed()[0]['auth_user']==sorted([a,other])
    refused(run,'xray_save',ref=other,client=il)
    run('xray_save',ref=other,client=il,confirmBinding=True)
    refused(run,'xray_sub',token=historic['token'])
    assert T.open_xray(N.settings())[other]['uuid']!=historic['uuid']
    assert active()[other][1]==il and routed()[0]['auth_user']==[a]
    run('xray_remove',ref=other)
    assert N.settings()['domainRouting']==d
    # A relabel must not override the selected client's real prefix.
    assert active()[a]==('CZ-A',cz)
    who=dict(ref=cz,address=addr,previous='CZ-A')
    # Незарегистрированный префикс не меняет общий выход и личное правило.
    for label in ('Office-Router','Office Router'):
        run('client_rename',name=label,**who)
        who['previous']=label
        assert active()[a]==(label,cz) and link(a)==saved
        now=N.settings()
        peers=N.read_peers()
        assert N.assignments(now,peers)[addr]==1
        assert run('domain_preview',config=d,ref=cz,host='elsewhere.org')['target']=='node:1'
        assert run('domain_preview',config=d,ref=cz,host='example.org')['target']=='node:3'
        assert routed()[0]['outbound']=='exit3'
        for blocked in (dict(now,default=None),dict(now,paused=[cz])):
            assert N.assignments(blocked,peers)[addr] is None
            assert a not in N.xray_access(blocked,rows,peers)
    run('client_rename',name='IL-Tablet',**who)
    who['previous']='IL-Tablet'
    assert active()[a]==('IL-Tablet',cz) and link(a)==saved
    assert N.assignments(N.settings(),N.read_peers())[addr]==1
    assert run('domain_preview',config=d,ref=cz,host='elsewhere.org')['target']=='node:1'
    assert routed()[0]['outbound']=='exit3'
    run('client_pause',**who)
    assert set(active())=={b}
    refused(run,'xray_sub',token=rows[a]['token'])
    assert all(a not in r['auth_user'] for r in routed())
    assert run('domain_preview',config=d,ref=cz,host='example.org')['blocked']
    N.usage.xray(cz,31,47,100)
    N.usage.amnezia(cz,(11,19),105)
    replacement=run('client_prepare',**who)['replacement']
    run('client_rotate',confirm=who['previous'],**replacement,**who)
    who['ref']=N._ref(replacement['public'])
    assert cz not in N.usage.records
    assert N.usage.row(who['ref'])==dict(a=[11,19,105],raw=[0,0],x=[31,47,100])
    assert who['ref']!=cz and T.open_xray(N.settings())[a]['client']==who['ref']
    assert N.settings()['domainRouting']['rules'][1]['client']==who['ref']
    assert set(active())=={b}
    run('client_resume',**who)
    assert link(a)==saved and active()[a][1]==who['ref']
    assert routed()[0]['auth_user']==[a]
    run('client_delete',confirm=who['previous'],**who)
    assert who['ref'] not in N.usage.records
    assert set(active())=={b}
    refused(run,'xray_sub',token=rows[a]['token'])
    run('client_add',name='IL-Tablet')
    assert set(active())=={b}
    assert link(b).endswith(rows[b]['token']+'/sub')
    assert 'provider-secret' not in str(N.settings())


def statistics(root):
    # Synthetic sing-box frames use the same field numbers as the pinned
    # StartedService. Only authenticated users with an owner may contribute.
    def number(v):
        return bytes([v]) if v<128 else bytes([v%128+128])+number(v>>7)
    def message(fields):
        def field(k,v):
            if isinstance(v,int):return number(k<<3)+number(v)
            return number(k<<3|2)+number(len(v))+v
        return b''.join(field(k,v) for k,v in fields.items())
    def event(cid,link,at,up,down,kind=0):
        c=message({2:b'xray',7:b'192.0.2.99',8:b'test.example.org',10:link,12:at*1000,16:up,17:down})
        return message({1:message({1:kind,2:cid,3:c})})
    store=root/'usage.json'
    key='amnezia-key';other='second-key'
    ref=N._ref(key);second=N._ref(other)
    first,shared,foreign='a'*24,'b'*24,'c'*24
    with patch.object(socket,'socket') as mock:
        mock.return_value.__enter__.return_value.getsockname.return_value=('127.0.0.1',12345)
        meter=N.XrayMeter({first:ref,shared:ref,foreign:second})
    opts=json.loads(meter.configure('{}'))['services'][0]
    assert opts['listen']=='127.0.0.1' and opts['secret'] and not opts['dashboard']
    peers={'10.8.1.2':('CZ-Test',key),'10.8.1.3':('CZ-Test',other)}
    traffic={key:(30,200),other:(0,0)}
    handshake={key:(100,),other:(0,)}
    def stats():return traffic,handshake
    def clients():return N.client_rows(dict(rules={'CZ':'3'},default=None))
    with patch.object(N,'usage',N.ClientUsage(store)),patch.object(N,'_named_peers',return_value=peers),patch.object(N,'_peer_stats',stats):
        meter.events(event(b'1',first.encode(),90,3,7)+event(b'2',shared.encode(),112,5,10))
        meter.events(event(b'3',foreign.encode(),81,2,4)+event(b'4',b'unknown',999,999,999))
        meter.events(message({1:message({1:1,2:b'2',4:12,5:23})}))
        a,b=clients()
        assert (a['uploadBytes'],a['downloadBytes'],a['lastSeen'])==(50,240,112)
        assert (b['uploadBytes'],b['downloadBytes'],b['lastSeen'])==(2,4,81)
        assert a['amnezia']==dict(uploadBytes=30,downloadBytes=200,lastSeen=100)
        assert a['xray']==dict(uploadBytes=20,downloadBytes=40,lastSeen=112,available=True)
        assert clients()==[a,b]
        # Close reports lifetime totals, also replayed in the next snapshot.
        final=event(b'2',shared.encode(),112,18,35,2)
        meter.events(final)
        meter.events(final)
        handshake[key]=(130,)
        traffic[key]=(31,220)
        a=clients()[0]
        assert (a['uploadBytes'],a['downloadBytes'],a['lastSeen'])==(52,262,130)
        assert a['xray']['lastSeen']==112
        N.usage.flush()
        assert store.stat().st_mode&0o777==0o600
        assert all(v not in store.read_text() for v in (key,'test.example.org','192.0.2.99',first,meter.secret))
        N.usage=N.ClientUsage(store)
        assert clients()[0]==a
        # AWG restart, short outage, reassignment, then a different owner's
        # session with the same subscription. No history changes owners.
        traffic[key]=(4,6);handshake[key]=(0,)
        a=clients()[0]
        assert (a['uploadBytes'],a['downloadBytes'],a['lastSeen'])==(56,268,130)
        del traffic[key]
        assert clients()[0]['incomplete'] and clients()[0]['downloadBytes']==268
        traffic[key]=(4,6)
        assert clients()[0]==a
        meter.owners[first]=second
        meter.events(event(b'5',first.encode(),140,13,14))
        assert clients()[0]==a and clients()[1]['downloadBytes']==18
        with patch.object(N,'_xray_owners',{ref}):
            assert clients()[0]['incomplete'] and not clients()[1]['incomplete']
        with patch.object(N,'put',side_effect=OSError()):
            N.usage.flush()
            assert clients()[0]['incomplete']
        N.usage.flush()
        assert not clients()[0]['incomplete']
        store.write_text('broken')
        broken=N.ClientUsage(store)
        broken.xray(second,1,1,1)
        broken.flush()
        assert broken.error and store.read_text()=='broken'
    print('PASS combined and per-transport statistics, short/long connections, replays, resets, restart, isolation, storage failures')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as d:statistics(Path(d))
    transform()
    with tempfile.TemporaryDirectory() as d:site(Path(d))
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('Unexpected command')):
        api(Path(d))
    print('PASS Xray shared owners, access, priority, migration, link and client rotation, revocation, nginx and both backups')
