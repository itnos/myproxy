"""Fixture clients, temporary vaults, and a loopback HTTPS fixture. No real router."""
import contextlib, copy, http.client, http.server, io, json, os, secrets, socket, ssl, subprocess
import sys, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch
import test_clients as lab

C,N,T,P,I=lab.C,lab.N,lab.T,lab.P,lab.I
os.environ['MP_IP']='192.0.2.10'
import web as W
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
import check_keenetic as cli

URL='https://router.example.org:8443'
COUNTS=dict(lists=2,routes=1)
REPLY=[{'show':{'rc':{'object-group':{'fqdn':{'one':{},'two':{}}}}}},
       {'show':{'rc':{'dns-proxy':{'route':[{}]}}}}]

def owner(row):
    return dict(ref=row['ref'],address=row['address'],previous=row['name'])

class Access(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.files,_,self.events=lab.load_lab(self.root)
        self.first,self.second,*_=map(owner,N.client_rows(N.settings()))
        self.ref=self.first['ref']
        self.token=secrets.token_urlsafe(25)
        self.access=dict(url=URL,token=self.token)
        probe=patch.object(C,'probe_keenetic',return_value=COUNTS)
        self.probe=probe.start()
        self.addCleanup(probe.stop)
        self.addCleanup(C._ks_device_requests.clear)
    def save(self):
        return lab.request('keenetic_store',**self.first,url=URL+'/',credential=self.token)
    def forget(self):
        lab.request('keenetic_forget',**self.first,confirm=self.first['previous'])
    def state(self):
        with patch.object(N,'BASE',Path(__file__).resolve().parents[1]), \
             patch.object(N,'status',return_value=None),patch.object(C,'ingress6',return_value=None), \
             patch.object(N,'guard_legacy'),patch.object(C,'cmd',return_value='yes'):
            return C.public(N.settings())
    def test_store_repeat_remove(self):
        before=N.settings()
        with patch.object(N,'apply',side_effect=AssertionError('routing changed')):
            result=self.save()
            self.probe.assert_called_once_with(self.access)
            self.assertEqual(result['url'],URL)
            self.assertNotIn(self.token,json.dumps(result))
            self.assertNotIn(self.token,N.CONF.read_text())
            self.assertEqual((self.root/'keenetic-vault.key').stat().st_mode&0o777,0o600)
            saved=N.settings()
            self.assertEqual(C.routing_stamp(before),C.routing_stamp(saved))
            public=self.state()
            self.assertNotIn('keenetic',public)
            self.assertNotIn(self.token,json.dumps(public))
            self.assertNotIn(saved['keenetic'][self.ref]['box'],json.dumps(public))
            self.assertEqual([c.get('keenetic') for c in public['clients']],[URL,None,None,None])
            self.assertEqual(T.open_keenetic(saved,self.ref),self.access)
            for _ in range(2):
                self.assertTrue(lab.request('keenetic_test',**self.first)['ok'])
                self.probe.assert_called_with(self.access)
            self.assertEqual(N.settings(),saved)
            self.probe.reset_mock()
            for bogus in (self.second,dict(self.first,previous='other'),dict(self.first,url=URL),
                          dict(self.first,credential='invalid'),dict(self.first,address=self.second['address'])):
                lab.rejected(lab.request,'keenetic_test',**bogus)
            lab.rejected(C.run,dict(self.first,op='keenetic_test',rev=before['rev']))
            self.probe.assert_not_called()
            self.forget()
            self.assertNotIn('keenetic',N.settings())
            lab.rejected(lab.request,'keenetic_test',**self.first)
            self.assertEqual(before,dict(N.settings(),rev=before['rev']))
    def test_diagnostics(self):
        self.save()
        state=self.state()
        def request(q):
            if q=={'op':'state'}:return state
            self.assertEqual(q,dict(self.first,op='keenetic_test',rev=state['rev']))
            return C.run(q)
        output=io.StringIO()
        with patch.object(cli,'request',side_effect=request),contextlib.redirect_stdout(output):
            cli.check(self.first['address'])
            with self.assertRaises(SystemExit):cli.check(self.second['address'])
        data=json.loads(output.getvalue())
        self.assertEqual(set(data),{'client','ok','checkedAt','lists','routes'})
        self.assertEqual((data['lists'],data['routes']),(2,1))
        self.assertNotIn(self.token,output.getvalue())
    def test_device_is_read_only_cached_and_bound_to_current_token(self):
        self.save()
        original=N.CONF.read_bytes()
        device=dict(model='Viva (KN-1910)',version='5.2.2')
        def read():return lab.request('keenetic_device',**self.first)['device']
        with patch.object(C,'ks_worker',return_value=dict(device,serial='private',token=self.token)) as worker, \
             patch.object(N,'apply',side_effect=AssertionError('routing changed')), \
             patch.object(C.time,'monotonic',return_value=100) as now:
            with C.busy:
                self.assertEqual(read(),device)
            worker.assert_called_once_with(dict(self.access,deviceOnly=True))
            path=C.ks_device_path(self.ref)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            self.assertEqual(set(json.loads(path.read_text())),{'binding','model','version'})
            self.assertNotIn(self.token,path.read_text())
            now.return_value=30*86400
            C._ks_device_requests.clear()
            self.assertEqual(read(),device)
            self.assertEqual(self.state()['clients'][0]['keeneticSync']['device'],device)
            worker.assert_called_once()
            self.assertEqual(N.CONF.read_bytes(),original)
            self.assertNotIn('Viva',lab.request('export',format='json')['archive'])
            for invalid in (self.second,dict(self.first,previous='wrong'),dict(self.first,query='info')):
                lab.rejected(lab.request,'keenetic_device',**invalid)
            worker.assert_called_once()
            self.probe.return_value=dict(COUNTS,device=dict(device,version='5.2.3'))
            lab.request('keenetic_test',**self.first)
            self.assertEqual(read()['version'],'5.2.3')
            worker.assert_called_once()
            self.probe.return_value=COUNTS
            self.assertNotIn('device',self.save()['status'])
            worker.return_value=dict(model='Giga (KN-1012)',version='5.2.2')
            self.assertEqual(read()['model'],'Giga (KN-1012)')
            self.assertEqual(worker.call_count,2)
            self.forget()
            self.assertFalse(path.exists())
            lab.rejected(read)

    def test_device_failures_do_not_overwrite_last_good_result_or_block_access(self):
        info=dict(model='Viva (KN-1910)',version='5.2.2')
        self.probe.return_value=dict(COUNTS,device=info)
        self.assertEqual(self.save()['status']['device'],info)
        before=N.CONF.read_bytes()
        path=C.ks_device_path(self.ref)
        self.probe.return_value=COUNTS
        self.assertEqual(lab.request('keenetic_test',**self.first)['status']['device'],info)
        self.probe.side_effect=C.Reject('Нет связи')
        lab.rejected(lab.request,'keenetic_test',**self.first)
        self.assertEqual(lab.request('keenetic_progress',**self.first)['status']['device'],info)
        self.probe.side_effect=None
        self.probe.return_value=dict(COUNTS,device=info)
        with patch.object(N,'put',side_effect=OSError('full')) as put:
            lab.request('keenetic_test',**self.first)
            put.assert_not_called()
            path.write_text('{')
            self.assertNotIn('device',lab.request('keenetic_progress',**self.first)['status'])
            self.assertTrue(lab.request('keenetic_test',**self.first)['ok'])
            put.assert_called_once()
        self.assertEqual(lab.request('keenetic_test',**self.first)['status']['device'],info)
        self.assertEqual(N.CONF.read_bytes(),before)

    def test_device_failure_and_late_response(self):
        self.save()
        before=N.CONF.read_bytes()
        with patch.object(C,'ks_worker',side_effect=C.Reject('Timeout')) as worker:
            lab.rejected(lab.request,'keenetic_device',**self.first)
            self.assertFalse(lab.request('keenetic_device',**self.first)['device'])
            worker.assert_called_once()
        self.assertEqual(before,N.CONF.read_bytes())
        self.assertTrue(lab.request('keenetic_test',**self.first)['ok'])
        def replace(job):
            self.assertFalse(C.busy.locked())
            self.save()
            return dict(model='Viva')
        with patch.object(C,'ks_worker',side_effect=replace):
            lab.rejected(lab.request,'keenetic_device',**self.first)
        self.assertNotIn(self.ref,C._ks_device_requests)
        self.assertNotIn('error',lab.request('keenetic_progress',**self.first)['status'])

    def test_device_not_reused_for_restore_or_another_client(self):
        info=dict(model='Viva (KN-1910)',version='5.2.2')
        self.probe.return_value=dict(COUNTS,device=info)
        self.save()
        st=N.settings()
        fresh=T.with_client_state(st,T.serial(st),[self.ref])
        self.assertNotIn('device',C.ks_status(fresh,self.ref))
        self.probe.return_value=COUNTS
        lab.request('keenetic_store',**self.second,url=URL,credential=self.token)
        self.assertNotIn('device',lab.request('keenetic_progress',**self.second)['status'])
        self.assertEqual(lab.request('keenetic_progress',**self.first)['status']['device'],info)

    def test_failure_and_stale_owner(self):
        self.save()
        old=N.settings()
        self.probe.side_effect=C.Reject('Ошибка проверки')
        lab.rejected(lab.request,'keenetic_store',**self.first,url='https://other.example.net',credential='invalid-token')
        self.assertEqual(N.settings(),old)
        self.probe.side_effect=None
        with patch.object(N,'read_peers',side_effect=[N.read_peers(),{}]):
            lab.rejected(self.save)
        self.assertEqual(N.settings(),old)
        wrong=copy.deepcopy(old)
        wrong['keenetic'][self.ref]['url']='https://other.example.net'
        lab.rejected(T.open_keenetic,wrong,self.ref)
        wrong['keenetic'][self.second['ref']]=old['keenetic'][self.ref]
        lab.rejected(T.open_keenetic,wrong,self.second['ref'])
        N.save(wrong)
        self.probe.reset_mock()
        lab.rejected(lab.request,'keenetic_test',**self.first)
        self.probe.assert_not_called()
    def test_client_lifetime(self):
        self.save()
        lab.request('client_rename',**self.first,name='New-Router')
        self.first['previous']='New-Router'
        lab.request('client_pause',**self.first)
        self.assertEqual(T.open_keenetic(N.settings(),self.ref),self.access)
        change=lab.request('client_prepare',**self.first)['replacement']
        lab.request('client_rotate',**self.first,**change,confirm='New-Router')
        self.first['ref']=N._ref(change['public'])
        self.assertNotIn(self.ref,N.settings()['keenetic'])
        self.assertEqual(T.open_keenetic(N.settings(),self.first['ref']),self.access)
        lab.request('client_delete',**self.first,confirm='New-Router')
        self.assertNotIn('keenetic',N.settings())
    def test_backups(self):
        self.save()
        for params in (dict(format='json'),dict(phrase=secrets.token_urlsafe(18))):
            result=lab.request('export',**params)
            self.assertEqual(result['keeneticCount'],1)
            params['archive']=result['archive']
            self.assertEqual(self.token in params['archive'],'format' in params)
            data=T.read_archive(params)
            self.assertEqual(data['keenetic'][self.ref],self.access)
            self.assertNotIn('keenetic',data['routes'])
            self.forget()
            preview=lab.request('settings_preview',**params)
            self.assertNotIn(self.token,json.dumps(preview))
            self.assertEqual(preview['keenetic'][self.ref][1],URL)
            selection=dict(servers=[],rules=[],default=False,keenetic=[self.ref])
            lab.rejected(lab.request,'settings_plan',**params,selection=dict(selection,keenetic=[self.second['ref']]))
            plan=lab.request('settings_plan',**params,selection=selection)
            self.assertTrue(plan['keeneticOnly'])
            self.assertNotIn(self.token,json.dumps(plan))
            with patch.object(N,'apply',side_effect=AssertionError('routing changed')):
                lab.request('settings_restore',**params,selection=selection,token=plan['token'],confirm=True)
            self.assertEqual(T.open_keenetic(N.settings(),self.ref),self.access)
            self.assertNotIn('keenetic',T.with_client_state({},data,[self.second['ref']]))
            fresh=T.with_client_state({},data,[self.ref])
            self.assertEqual(T.open_keenetic(fresh,self.ref),self.access)
            self.assertNotEqual(fresh['keenetic'],N.settings()['keenetic'])
        self.probe.assert_called_once()
    def test_selective_client_restore(self):
        self.save()
        archive=lab.request('export',format='json')['archive']
        lab.request('client_delete',**self.first,confirm=self.first['previous'])
        query=dict(format='json',archive=archive)
        preview=lab.request('clients_preview',**query)
        self.assertNotIn(self.token,json.dumps(preview))
        target=next(x for x in preview['profiles'] if x['id']==self.ref)
        self.assertEqual(target['keenetic'],URL)
        lab.request('clients_restore',**query,clients=[self.ref],token=preview['token'],confirm=True)
        self.assertEqual(T.open_keenetic(N.settings(),self.ref),self.access)
        self.probe.assert_called_once()
    def test_invalid_copy_and_old_backup(self):
        old=T.serial(N.settings())
        self.save()
        lab.request('keenetic_store',**self.second,url=URL,credential=secrets.token_urlsafe(20))
        state=N.settings()
        data=T.serial(state)
        archive=json.loads(T.plain_copy(data))
        self.assertEqual(archive['keenetic'][self.ref],self.access)
        self.assertEqual(archive['overview']['Доступ Keenetic'][0]['Токен'].split(' → ')[-1],'token')
        for records in ({'0'*24:self.access},{self.ref:dict(self.access,url='http://bad.example.org')},
                        {self.ref:dict(self.access,token='')},{self.ref:dict(self.access,box='unexpected')}):
            bad=dict(archive,keenetic=records)
            del bad['sha256']
            bad['sha256']=T.snapshot_hash(bad)
            lab.rejected(T.unpack,json.dumps(bad))
        self.assertEqual(N.settings(),state)
        # Old backup without router credentials. A returning client must not
        # silently inherit a leftover token, and other clients keep theirs.
        restored=T.with_client_state(state,T.unpack(T.plain_copy(old)),[self.ref])
        self.assertEqual(restored['keenetic'],{self.second['ref']:state['keenetic'][self.second['ref']]})
        self.assertEqual(len(state['keenetic']),2)
        self.assertEqual(self.probe.call_count,2)
    def test_move_to_fresh_vault(self):
        self.save()
        lab.request('keenetic_store',**self.second,url=URL,credential=secrets.token_urlsafe(18))
        vault=self.root/'keenetic-vault.key'
        source=vault.read_bytes()
        phrase=secrets.token_urlsafe(20)
        params=dict(phrase=phrase,archive=lab.request('export',phrase=phrase)['archive'])
        lab.request('settings_reset',confirm='ОЧИСТИТЬ')
        self.assertNotIn('keenetic',N.settings())
        if vault.exists():vault.rename(self.root/'source.key')
        key=lab.lab.key()
        self.files[0]=dict(zip(T.FILES,[f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {key}\n',
                                         '[]',key,lab.lab.public(key),lab.lab.key()]))
        def write(data):self.files[0]=copy.deepcopy(data)
        with patch.object(T,'write_files',write),patch.object(P,'candidates',return_value=list(range(1,221))), \
             patch.object(I,'set_port'):
            preview=lab.request('preview',**params)
            self.assertNotIn(self.token,json.dumps(preview))
            self.assertEqual(preview['keeneticCount'],2)
            self.assertFalse(vault.exists())
            lab.request('restore',**params,confirm=P.gateway(),token=preview['token'],clients=[self.ref])
        self.assertNotEqual(source,vault.read_bytes())
        self.assertEqual(set(N.settings()['keenetic']),{self.ref})
        self.assertEqual(T.open_keenetic(N.settings(),self.ref),self.access)
        self.assertEqual(self.probe.call_count,2)
    def test_browser_boundary(self):
        browser=W.app.test_client()
        def post(op='keenetic_test',**more):
            return browser.post('/api/manage',base_url=W.ORIGIN,headers={'Origin':W.ORIGIN,'X-MP':'1'},
                                json=dict(self.first,op=op,rev=1,**more))
        with patch.object(W,'send_control',return_value=W.app.response_class('{}')) as send:
            self.assertEqual(post().status_code,401)
            self.assertEqual(post('keenetic_device').status_code,401)
            with patch.object(W,'authorized',return_value=True):
                self.assertEqual(post(url=URL).status_code,400)
                self.assertEqual(post(credential=self.token).status_code,400)
                self.assertEqual(post('keenetic_device',url=URL).status_code,400)
                self.assertEqual(post('keenetic_device',query=['version']).status_code,400)
                send.assert_not_called()
                self.assertEqual(post().status_code,200)
                send.assert_called_once()
                send.reset_mock()
                self.assertEqual(post('keenetic_device').status_code,200)
                send.assert_called_once_with(dict(self.first,op='keenetic_device',rev=1))
                send.reset_mock()
                for bad in (1,99,1001,'1000',True,None):
                    self.assertEqual(post('keenetic_preview',clear=False,ipLimit=bad).status_code,400)
                self.assertEqual(post('keenetic_preview',clear=True,ipLimit=1000).status_code,400)
                self.assertEqual(post('keenetic_dns',ipLimit=1000).status_code,400)
                send.assert_not_called()
                for limit in (100,300,1000):
                    self.assertEqual(post('keenetic_preview',clear=False,ipLimit=limit).status_code,200)
                    send.assert_called_once_with(dict(self.first,op='keenetic_preview',rev=1,clear=False,ipLimit=limit))
                    send.reset_mock()

class Transport(unittest.TestCase):
    def test_device_fields(self):
        def read(**row):return I.keenetic_device([dict(show=dict(version=row))])
        self.assertEqual(read(model='Giga (KN-1012)',device='Giga',hw_id='KN-1012',title='5.2.2',
                              release='5.02.C.2.0-1',serial='ignore',ndw='private'),
                         dict(model='Giga (KN-1012)',version='5.2.2'))
        self.assertEqual(read(device='Viva',hw_id='KN-1910',release='5.02.C.2.0-1'),
                         dict(model='Viva (KN-1910)',version='5.02.C.2.0-1'))
        self.assertEqual(read(model='Viva',title='invalid'),dict(model='Viva'))
        self.assertEqual(read(title='5.2 Beta 4'),dict(version='5.2 Beta 4'))
        self.assertFalse(read(model='<b>Viva</b>',title='5.2.2\nsecret',release='5.'+'2'*100))
        self.assertFalse(read(model={},title=[],serial='secret',hw_id='unknown'))
        for reply in (None,[],{},[1],[{}],[dict(show=None)],[dict(show=dict(version=[]))],
                      [dict(status='error',show=dict(version=dict(model='Viva')))]):
            self.assertEqual(I.keenetic_device(reply),{})
        def old_firmware(query):
            if len(query)>2:raise I.DeviceBatchUnsupported('unsupported')
            return REPLY
        self.assertEqual(I.ks_with_device(old_firmware,[{},{}]),(REPLY,{}))
    def test_origin_and_data(self):
        self.assertEqual(I.keenetic_url('router.example.org:8443/'),URL)
        self.assertEqual(I.keenetic_url('https://TEST.example.org:443/'),'https://test.example.org')
        for value in (None,'http://router.example.org','https://u:p@router.example.org',
                      URL+'/admin',URL+'#login',URL+'?token=foo','localhost','10.0.0.1','127.1',
                      'router.local','a.test:22',URL+'/../','router.test:0','[::1]'):
            with self.assertRaises(I.Stop):I.keenetic_url(value)
        for value in ('','bad token','test\r\ntoken','a'*1025):
            with self.assertRaises(I.Stop):I.keenetic_token(value)
        with patch.object(socket,'getaddrinfo',return_value=[(0,0,0,'',(addr,443)) for addr in ('8.8.8.8','127.0.0.1')]), \
             patch.object(socket,'create_connection') as connect:
            with self.assertRaises(I.Stop):I.keenetic_probe(URL,'test-token')
            connect.assert_not_called()
        self.assertEqual(I.keenetic_counts(REPLY),COUNTS)
        empty=[{'show':{'rc':{'object-group':{'fqdn':{}}}}},{'show':{'rc':{'dns-proxy':{'route':[]}}}}]
        self.assertEqual(I.keenetic_counts(empty),dict(lists=0,routes=0))
        self.assertEqual(I.keenetic_counts([dict(REPLY[0],prompt='(config)>'),REPLY[1]]),COUNTS)
        for reply in (None,[],{},[{},{}],[dict(REPLY[0],status='error'),REPLY[1]],[REPLY[0],{}],
                      [REPLY[0],{'show':{'rc':{'dns-proxy':{'route':[{'status':'error'}]}}}}]):
            with self.assertRaises(I.Stop):I.keenetic_counts(reply)
    def test_tls_and_read_only(self):
        events=[]
        token=secrets.token_urlsafe(24)
        class Router(http.server.BaseHTTPRequestHandler):
            preflight=401
            response=200
            reject_version=False
            data=json.dumps(REPLY).encode()
            def log_message(self,*args):pass
            def do_GET(self):
                if self.path=='/rci/tools/ping':
                    events.append((self.path,self.headers.get('X-NDMA-TKN')==token,'GET'))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"message":["100% packet loss"],"continued":false}')
                    return
                events.append((self.path,self.headers.get('X-NDMA-TKN') is None))
                self.send_response(self.preflight)
                self.send_header('X-NDM-Challenge','test')
                self.end_headers()
            def do_POST(self):
                msg=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                events.append((self.path,self.headers.get('X-NDMA-TKN')==token,self.headers['Host'],msg))
                if self.reject_version and msg[-1:]==I.KS_DEVICE_QUERY:
                    self.send_response(500)
                    self.end_headers()
                    return
                self.send_response(self.response)
                self.send_header('Content-Type','application/json')
                self.end_headers()
                if self.response==200:
                    try:self.wfile.write(self.data)
                    except (BrokenPipeError,ConnectionResetError):
                        # When testing the cap, the reader closes at limit+1.
                        if len(self.data)<=4*1024*1024:raise
        with tempfile.TemporaryDirectory() as tmp:
            key,crt=Path(tmp)/'key',Path(tmp)/'crt'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                            '-subj','/CN=router.example.org','-addext','subjectAltName=DNS:router.example.org',
                            '-keyout',key,'-out',crt],check=True,capture_output=True)
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(crt,key)
            client=ssl.create_default_context(cafile=crt)
            connect=socket.create_connection
            with http.server.ThreadingHTTPServer(('127.0.0.1',0),Router) as server:
                server.socket=tls.wrap_socket(server.socket,server_side=True)
                threading.Thread(target=server.serve_forever,daemon=True).start()
                def loopback(address,timeout):
                    self.assertEqual(address,('8.8.8.8',8443))
                    return connect(server.server_address,timeout)
                try:
                    with patch.object(T.E,'resolve_outbound',return_value='8.8.8.8'), \
                         patch.object(socket,'create_connection',side_effect=loopback), \
                         patch.object(ssl,'create_default_context',return_value=client):
                        self.assertEqual(I.keenetic_probe(URL,token),COUNTS)
                        self.assertEqual(events,[('/rci/show/system',True),('/rci/',True,'router.example.org:8443',
                            [{'show':{'rc':{'object-group':{'fqdn':{}}}}},{'show':{'rc':{'dns-proxy':{'route':{}}}}},
                             {'show':{'version':{}}}])])
                        events.clear()
                        Router.data=json.dumps([{'show':{'version':dict(
                            model='Viva (KN-1910)',title='5.2.2',serial='omitted')}}]).encode()
                        self.assertEqual(I.keenetic_worker(dict(url=URL,token=token,deviceOnly=True)),
                                         dict(model='Viva (KN-1910)',version='5.2.2'))
                        self.assertEqual(events,[('/rci/show/system',True),('/rci/',True,'router.example.org:8443',
                            [{'show':{'version':{}}}])])
                        Router.data=json.dumps(REPLY+json.loads(Router.data)).encode()
                        self.assertEqual(I.keenetic_probe(URL,token),dict(COUNTS,device=dict(
                            model='Viva (KN-1910)',version='5.2.2')))
                        events.clear()
                        Router.reject_version=True
                        Router.data=json.dumps(REPLY).encode()
                        self.assertEqual(I.keenetic_probe(URL,token),COUNTS)
                        self.assertEqual(len(events),3)
                        self.assertEqual(events[1][3],events[2][3]+I.KS_DEVICE_QUERY)
                        Router.reject_version=False
                        events.clear()
                        data=dict(host='site.example',count=1,packetsize=84)
                        def diagnostic(call,*_):
                            self.assertTrue(call(data,ping=True)['continued'])
                            self.assertFalse(call(None,ping=True)['continued'])
                        Router.data=b'{"message":["sending"],"continued":true}'
                        I.keenetic_session(URL,token,diagnostic)
                        self.assertEqual(events,[('/rci/show/system',True),
                            ('/rci/tools/ping',True,'router.example.org:8443',data),
                            ('/rci/tools/ping',True,'GET')])
                        # Check the actual TLS socket deadline at the point
                        # where a slow router has accepted the POST body.
                        response=http.client.HTTPSConnection.getresponse
                        deadlines=[]
                        def observe(conn):
                            deadlines.append(conn.sock.gettimeout())
                            return response(conn)
                        Router.data=b'[{}]'
                        write=[{'object-group':{'fqdn':{'test':{'include':[dict(address='8.8.8.8')]}}}}]
                        fqdn=[{'show':{'object-group':{'fqdn':{'group':'test'}}}}]
                        events.clear()
                        with patch.object(http.client.HTTPSConnection,'getresponse',observe):
                            I.keenetic_session(URL,token,lambda call,*_:I.ks_write(call,write))
                            I.keenetic_session(URL,token,lambda call,*_:call([{'show':{'interface':{}}}]))
                            I.keenetic_session(URL,token,lambda call,*_:call(fqdn))
                        self.assertEqual(deadlines,[5,I.KS_WRITE_TIMEOUT,5,5,5,I.KS_FQDN_TIMEOUT])
                        self.assertEqual([event[0] for event in events[1::2]],['/rci/','/rci/','/rci/?json=compact'])
                        self.assertEqual(events[-1][1:],(True,'router.example.org:8443',fqdn))
                        self.assertGreater(I.KS_FQDN_TIMEOUT,10)
                        self.assertGreater(I.KS_WRITE_TIMEOUT,24)
                        def lost(conn):
                            result=response(conn)
                            if conn.timeout==5 and result.status==200:
                                result.close()
                                raise TimeoutError
                            return result
                        with patch.object(http.client.HTTPSConnection,'getresponse',lost):
                            with self.assertRaisesRegex(I.Stop,'подтвердить запись'):
                                I.keenetic_session(URL,token,lambda call,*_:I.ks_write(call,write))
                            with self.assertRaisesRegex(I.Stop,'активные адреса'):
                                I.keenetic_session(URL,token,lambda call,*_:call(fqdn))
                            with self.assertRaisesRegex(I.Stop,'Нет связи'):I.keenetic_probe(URL,token)
                        # A single read contains both views. At the instant
                        # of switching the running view includes both sets.
                        suffix=('.'+'a'*63)*3+'.'+'b'*49+'.test'
                        rows=[dict(address=f's{i:05d}'+suffix) for i in range(10000)]
                        groups={f'd{i}':dict(include=rows[i:i+300]) for i in range(0,len(rows),300)}
                        both={**groups,**{'new'+k:v for k,v in groups.items()}}
                        Router.data=json.dumps([{'show':{view:{section:{tag:
                            (both if view=='rc' else groups) if tag=='fqdn' else []}}}}
                            for view,section,tag in I.KS_VIEW_PATHS]).encode()
                        self.assertGreater(len(Router.data),4*1024*1024)
                        rc,sc=I.keenetic_session(URL,token,lambda call,*_:I.ks_read(call))
                        self.assertEqual((len(rc[0]),len(sc[0])),(68,34))
                        self.assertEqual(sc[0]['d9900']['include'][-1],rows[-1])
                        with self.assertRaises(I.Stop):I.keenetic_probe(URL,token)
                        with patch.object(I,'KS_VIEW_BYTES',len(Router.data)-1),self.assertRaises(I.Stop):
                            I.keenetic_session(URL,token,lambda call,*_:I.ks_read(call))
                        for code in (302,403,200):
                            Router.preflight=code
                            events.clear()
                            with self.assertRaises(I.Stop):I.keenetic_probe(URL,token)
                            self.assertEqual(events,[('/rci/show/system',True)])
                        Router.preflight=401
                        for code in (401,403,302,500,200):
                            Router.response=code
                            Router.data=b'<html>login</html>'
                            with self.assertRaises(I.Stop) as error:I.keenetic_probe(URL,token)
                            self.assertNotIn(token,str(error.exception))
                        events.clear()
                        with self.assertRaises(I.Stop):I.keenetic_probe('wrong.example.org:8443',token)
                        self.assertEqual(events,[])
                finally:server.shutdown()

if __name__=='__main__':unittest.main(verbosity=2)
