"""Offline Xray tests. No service, DNS request or real credential is used."""
import os,json,sys,tempfile,copy,socket
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='8.8.8.8'
import control as C,network as N,transfer as T,ingress as I,web as W
from test_settings import fixture,refused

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
    st,events,clients,files=fixture(root)
    C.ROOT=root;N.BASE=Path(__file__).resolve().parents[1]
    I.ensure_xray=lambda:None
    I.site_name=lambda:'panel.example.org'
    N.domain_binary=lambda **kw:None
    N.check_xray_port=lambda:None
    N.sync_xray=lambda st:None
    N.apply_domains=lambda *args:None
    def run(op,**kwargs):return C.run(dict(op=op,rev=N.settings()['rev'],**kwargs))
    source='https://vpn.example.org/u/provider-secret'
    a=run('xray_save',url=source,name='CZ-Alex')['ref']
    b=run('xray_save',url=source,name='IL-Phone')['ref']
    refused(run,'xray_save',url=source,name='CZ-Alex')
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
        valid=web.get(old)
        assert valid.status_code==200 and 'no-store' in valid.headers['Cache-Control']
        assert rows[a]['uuid'] in valid.text and rows[b]['uuid'] not in valid.text and source not in valid.text
        run('xray_pause',ref=a);assert web.get(old).status_code==404
        run('xray_resume',ref=a);assert web.get(old).status_code==200
        run('xray_save',ref=a,name='CZ-Laptop',url='')
        assert link(a)==old
        run('xray_rotate',ref=a)
        assert web.get(old).status_code==404 and web.get(link(a)).status_code==200
        assert T.open_xray(N.settings())[a]['uuid']!=rows[a]['uuid']
        with patch.object(W,'fetch_xray',side_effect=ValueError(source)):
            failed=web.get(link(a))
            assert failed.status_code==502 and source not in failed.text
    st=N.settings()
    d=dict(enabled=True,default='client',confirmed='client',unknown='block',
           lists=[dict(id='test',name='Docs',domains=['example.org'],subdomains=True)],
           rules=[dict(list='test',client='',target='country:IL'),dict(list='test',client=a,target='country:CZ')])
    st['domainRouting']=d;N.save(st)
    rows=T.open_xray(st);saved=link(a)
    model=json.loads(N.xray_config(st,rows)[0])
    assert len(model['inbounds'][0]['users'])==2
    rules=[r for r in model['route']['rules'] if r.get('domain_suffix')]
    assert rules[0]['auth_user']==[a] and rules[0]['outbound']=='exit3'
    assert rules[1]['auth_user']==sorted(rows) and rules[1]['outbound']=='exit1'
    for ref,code in [(a,'CZ'),(b,'IL')]:
        assert run('domain_preview',config=d,ref=ref,host='www.example.org')['target']=='country:'+code
    for params in (dict(format='json'),dict(phrase='temporary-test-archive-password')):
        archive=run('export',**params)['archive']
        assert (source in archive)==('format' in params)
        data=T.read_archive(dict(archive=archive,**params))
        assert data['xray']==rows and 'xray' not in data['routes']
        run('xray_remove',ref=a)
        assert len(N.settings()['domainRouting']['rules'])==1
        refused(run,'xray_link',ref=a)
        q=dict(archive=archive,**params)
        assert run('settings_preview',**q)['xrayCount']==2
        q['selection']=dict(xray=True,servers=[],rules=[],default=False,domains=True,resumeRouting=True)
        dig=run('settings_plan',**q)
        assert source not in json.dumps(dig)
        run('settings_restore',confirm=True,token=dig['token'],**q)
        assert link(a)==saved and T.open_xray(N.settings())==rows and N.settings()['domainRouting']==d

if __name__=='__main__':
    transform()
    with tempfile.TemporaryDirectory() as d:site(Path(d))
    with tempfile.TemporaryDirectory() as d,patch('subprocess.run',side_effect=AssertionError('Unexpected command')):
        api(Path(d))
    print('PASS Xray profiles, access, client priority, revocation, nginx and both backup formats')
