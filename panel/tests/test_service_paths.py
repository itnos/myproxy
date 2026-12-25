"""Service connections use a separate transport. Never modify a client's route."""
import copy,json,secrets,socket,tempfile,threading,time,unittest,uuid
from pathlib import Path
from unittest.mock import patch
from test_clients import load_lab
from test_settings import N,C,T,P,key,public,choice,refused
from test_xray import W,I,profile
E=C.E
SOURCE='https://source.example.org/profile/fixture'
PIN='SHA256:'+'A'*43
NETPARSE=C.netparse  # load_lab replaces it with an identity function.

def run(op,**kw):
    return C.run(dict(op=op,rev=N.settings()['rev'],**kw))

class ServicePaths(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.files,_,self.events=load_lab(self.root)
        C.ROOT=self.root
        C._issue_latest.clear()
        C._previews.clear()
        C._repairs.clear()
        N.BASE=Path(__file__).resolve().parents[1]
        self.il=N.read_peers()['10.8.1.1'][1]
        self.cz=N.read_peers()['10.8.1.2'][1]
        for module,name in ((I,'ensure_xray'),(N,'domain_binary'),(N,'check_xray_port'),
                            (N,'sync_xray'),(N,'apply_domains'),(N,'start_import'),(N,'stop_import')):
            self.replace(module,name)
        self.replace(I,'site_name',return_value='panel.example.org')
        self.replace(N,'status',return_value=1)
        self.replace(E,'resolve_outbound',return_value='1.0.0.1')
        self.replace(P,'candidates',return_value=[5,6,7])
        self.apply=self.replace(N,'apply',side_effect=AssertionError('client routing changed'))
    def replace(self,module,name,**kwargs):
        p=patch.object(module,name,**kwargs)
        self.addCleanup(p.stop)
        return p.start()
    def test_selection_and_no_dns_leak(self):
        st=N.settings()
        st['dnsOrder']=[4,1,3]
        st['nodes']['1']['disabled']=True
        N.save(st)
        self.assertEqual(C.service_servers(st,'auto'),[4,3])
        self.assertEqual(C.service_servers(st,'auto',{4}),[3])
        self.assertEqual(C.service_servers(st,[3,1,4]),[3,4])
        self.assertEqual(C.service_servers(st,[1]),[])
        self.assertEqual(C.service_servers(st,'direct'),[None])
        for bad in [False,None,'all',[],[4,4],[True],[0],[5]]:
            refused(C.service_servers,st,bad)
        refused(C.service_servers,st,[4],{4})
        self.replace(E,'_local_ips',return_value={C.ip.ip_address('8.8.8.8')})
        self.replace(socket,'getaddrinfo',side_effect=AssertionError('unbound resolver'))
        self.replace(N,'probe_dns',side_effect=[['1.0.0.1'],['10.0.0.1'],['8.8.8.8'],['1.0.0.1','127.0.0.1']])
        dial=self.replace(N,'probe_socket')
        C.service_socket(st,4,'source.example.org',443)
        dial.assert_called_once_with(N.xray_binding(4),'1.0.0.1',443,socket.SOCK_STREAM)
        for _ in range(3):
            with self.assertRaises(ValueError):C.service_socket(st,4,'source.example.org',443)
        changed=copy.deepcopy(st)
        changed['nodes']['4']['disabled']=True
        N.save(changed)
        with self.assertRaises(ConnectionError):C.service_socket(st,4,'1.0.0.1',443)
        self.assertEqual(dial.call_count,1)
    def test_ssh_retry_only_before_host_verification(self):
        req=dict(host='1.0.0.1',port=22,op='fingerprint',via=[4,1,3])
        seen=[]
        def connect(st,n,*args):
            seen.append(n)
            if n==4:raise TimeoutError()
            return socket.socket()
        self.replace(C,'service_socket',side_effect=connect)
        attempt=self.replace(C,'ssh_attempt',side_effect=[dict(retry=True),dict(fingerprint=PIN)])
        self.assertEqual(C.user_ssh(req)['fingerprint'],PIN)
        self.assertEqual(seen,[4,1,3])
        self.assertTrue(all(len(call.args)==2 and call.args[1].fileno()==-1 for call in attempt.call_args_list))
        seen.clear()
        attempt.side_effect=C.Reject('pin mismatch')
        refused(C.user_ssh,req)
        self.assertEqual(seen,[4,1])
        refused(C.user_ssh,dict(req,host='2606:4700:4700::1111'))
        refused(C.user_ssh,dict(req,via=[4]))
        self.assertEqual(seen,[4,1,4])
    def test_ssh_default_on_both_tunnels(self):
        st=N.settings()
        req=dict(op='fingerprint',host='1.0.0.1',port=22,rev=st['rev'])
        for reverse in (False,True):
            with self.subTest(reverse4=reverse):
                q=dict(req,reverse4=reverse)
                self.assertEqual(C.pinned(q,st)['via'],T.SSH_AUTO)
                for via in ('direct',T.SSH_AUTO,'auto',[4,3]):
                    self.assertEqual(C.pinned(dict(q,via=via),st)['via'],via)
                refused(C.pinned,dict(q,via=T.SSH_AUTO,rev=-1),st)
        dial=self.replace(C,'service_socket',side_effect=lambda *a:socket.socket())
        attempt=self.replace(C,'ssh_attempt',side_effect=[dict(retry=True),dict(fingerprint=PIN)])
        self.assertEqual(C.user_ssh(req)['fingerprint'],PIN)
        self.assertEqual(attempt.call_args_list[0].args[0]['via'],T.SSH_AUTO)
        self.assertEqual(len(attempt.call_args_list[0].args),1)
        self.assertEqual(len(attempt.call_args_list[1].args),2)
        dial.reset_mock()
        attempt.side_effect=[dict(retry=True)]
        with self.assertRaisesRegex(C.Reject,'IPv4'):
            C.user_ssh(C.pinned(dict(req,host='2606:4700:4700::1111'),st))
        dial.assert_not_called()
        self.apply.assert_not_called()
    def test_saved_ssh6_fallback_uses_only_pinned_vps(self):
        st=N.settings()
        node=st['nodes']['1']
        T.store_ssh(node,dict(host=node['v6'],user='root',port=2222,secret='example',locked=False,
                              kind='password',fingerprint=PIN))
        st['dnsOrder']=[1,3,4]
        N.save(st)
        dial=self.replace(C,'service_socket',side_effect=lambda *a:socket.socket())
        attempt=self.replace(C,'ssh_attempt',side_effect=[dict(retry=True),dict(kind='password')])
        result=run('ssh_test',id=1,host='8.8.8.8',saved_ipv4='8.8.8.8',port=2221,fingerprint='bad')
        self.assertEqual(result['viaName'],st['nodes']['3']['name'])
        self.assertEqual(dial.call_args.args[1:4],(3,node['ip'],2222))
        direct,relayed=attempt.call_args_list
        self.assertEqual(direct.args[0]['host'],node['v6'])
        self.assertEqual(direct.args[0]['fingerprint'],PIN)
        self.assertEqual(relayed.args[0],dict(direct.args[0],host=node['ip']))
        self.assertEqual(N.settings(),st)
        dial.reset_mock()
        attempt.side_effect=C.Reject('pin mismatch')
        refused(run,'ssh_test',id=1)
        dial.assert_not_called()
        attempt.side_effect=[dict(retry=True),C.Reject('pin mismatch')]
        refused(run,'ssh_test',id=1)
        self.assertEqual(dial.call_count,1)
        self.assertEqual(N.settings(),st)
        self.apply.assert_not_called()
    def test_saved_ssh6_missing_local_route(self):
        st=N.settings()
        node=st['nodes']['1']
        T.store_ssh(node,dict(host=node['v6'],user='root',port=2222,secret='example',locked=False,
                              kind='password',fingerprint=PIN))
        st['dnsOrder']=[1,3,4]
        N.save(st)
        self.replace(C,'netparse',side_effect=NETPARSE)
        addresses=self.replace(C,'cmd',return_value='[]')
        def route(family,address):
            if family=='-6':raise RuntimeError('Network is unreachable')
            return 'eth0','1.0.0.1'
        lookup=self.replace(C.R,'route',side_effect=route)
        dial=self.replace(C,'service_socket',side_effect=lambda *a:socket.socket())
        send=self.replace(C,'ssh_attempt',return_value=dict(kind='password'))
        result=run('ssh_test',id=1,host='9.9.9.9',port=23,fingerprint='other')
        self.assertEqual(result['viaName'],st['nodes']['3']['name'])
        self.assertEqual(lookup.call_args_list[0].args,('-6',node['v6']))
        self.assertEqual(dial.call_args.args[1:4],(3,node['ip'],2222))
        request,stream=send.call_args.args
        self.assertEqual((request['host'],request['port'],request['fingerprint']),(node['ip'],2222,PIN))
        self.assertEqual(stream.fileno(),-1)
        self.assertEqual(N.settings(),st)
        # Strict direct, locally owned addresses and a failed IPv4 validation
        # must never be converted to a relay attempt.
        refused(run,'ssh_test',id=1,via='direct')
        for host in (node['ip'],node['v6']):
            addresses.return_value=json.dumps([{'addr_info':[{'local':host}]}])
            refused(run,'ssh_test',id=1)
        addresses.return_value='[]'
        lookup.side_effect=[('tun0','::1'),('eth0','::1')]
        refused(run,'ssh_test',id=1)
        self.assertEqual(send.call_count,1)
        self.assertEqual(dial.call_count,1)
        lookup.side_effect=route
        dial.side_effect=TimeoutError()
        message=refused(run,'ssh_test',id=1)
        self.assertIn('маршрут IPv6',message)
        self.assertIn('IPv4',message)
        self.assertNotIn('выбранные',message)
        self.assertNotIn('IPv6',refused(run,'ssh_test',id=1,via='auto'))
        self.assertEqual(send.call_count,1)
        # Retry the original IPv6 on the next operation when connectivity returns.
        lookup.side_effect=None
        lookup.return_value=('eth0','1.0.0.1')
        run('ssh_test',id=1)
        self.assertEqual(send.call_args.args[0]['host'],node['v6'])
        self.assertEqual(len(send.call_args.args),1)
        self.assertEqual(N.settings(),st)
        self.apply.assert_not_called()

    def test_saved_ipv6_ssh_relay_only(self):
        st=N.settings()
        node=st['nodes']['1']
        T.store_ssh(node,dict(host=node['v6'],user='root',port=2222,secret='example',locked=False,
                              kind='password',fingerprint=PIN))
        st['dnsOrder']=[1,3,4]
        N.save(st)
        # An IPv6 route on the ingress is not required for a relay-only test.
        def check_host(host,scope):
            self.assertEqual(host,node['ip'])
            return host
        parse=self.replace(C,'netparse',side_effect=check_host)
        dial=self.replace(C,'service_socket',side_effect=lambda *a:socket.socket())
        def attempt(req,stream):
            self.assertEqual((req['host'],req['port'],req['fingerprint']),(node['ip'],2222,PIN))
            return dict(kind='password')
        send=self.replace(C,'ssh_attempt',side_effect=attempt)
        for via,n in [('auto',3),([4,3],4)]:
            with self.subTest(via=via):
                result=run('ssh_test',id=1,via=via,host='8.8.8.8',saved_ipv4='8.8.8.8',port=22,fingerprint='bad')
                self.assertEqual(result['viaName'],st['nodes'][str(n)]['name'])
                self.assertEqual(dial.call_args.args[1:4],(n,node['ip'],2222))
                self.assertEqual(T.path_for(N.settings(),'ssh:1'),via)
                self.assertEqual(N.settings()['nodes'],st['nodes'])
        self.assertEqual(send.call_count,2)
        before=N.settings()
        send.side_effect=C.Reject('pin mismatch')
        refused(run,'ssh_test',id=1,via=[3,4])
        self.assertEqual(dial.call_count,3)
        self.assertEqual(N.settings(),before)
        parse.side_effect=lambda addr,_:addr
        dial.reset_mock()
        send.side_effect=None
        send.return_value=dict(kind='password')
        run('ssh_test',id=1,via='direct')
        self.assertEqual(len(send.call_args.args),1)
        self.assertEqual(send.call_args.args[0]['host'],node['v6'])
        dial.assert_not_called()
        self.apply.assert_not_called()
    def test_ssh_direct_first(self):
        st=N.settings()
        req=dict(host=st['nodes']['1']['ip'],port=22,op='fingerprint',via=T.SSH_AUTO)
        st['dnsOrder']=[3,1,4]
        N.save(st)
        dial=self.replace(C,'service_socket',side_effect=lambda *a:socket.socket())
        attempt=self.replace(C,'ssh_attempt',return_value=dict(fingerprint=PIN))
        self.assertEqual(C.user_ssh(req),dict(fingerprint=PIN))
        attempt.assert_called_once_with(req)
        dial.assert_not_called()
        for why in ('pin mismatch','wrong password','installation failed'):
            attempt.side_effect=C.Reject(why)
            refused(C.user_ssh,req)
            dial.assert_not_called()
        attempt.side_effect=[dict(retry=True),dict(retry=True),dict(fingerprint=PIN)]
        self.assertEqual(C.user_ssh(req)['viaName'],st['nodes']['4']['name'])
        self.assertEqual([c.args[1] for c in dial.call_args_list],[3,4])
        for n in ('3','4'):st['nodes'][n]['disabled']=True
        N.save(st)
        dial.reset_mock()
        attempt.side_effect=[dict(retry=True)]
        refused(C.user_ssh,req)
        dial.assert_not_called()
        self.apply.assert_not_called()
    def test_reverse_repair_saved_ssh(self):
        st=N.settings()
        node=st['nodes']['3']
        node.update(transport='reverse4',externalPort=54003,ownerKey=P.fingerprint(public(key())))
        T.store_ssh(node,dict(host=node['ip'],user='root',port=22,secret='example',locked=False,
                              kind='password',fingerprint=PIN))
        N.save(st)
        service='ssh:3'
        stamp=C.service_stamp(st,service,node['sshAccess'])
        C.service_issue(service,stamp,1,True)
        self.replace(C,'netparse',side_effect=lambda addr,_:addr)
        self.replace(P,'route4',return_value=('lo','127.0.0.1'))
        check=self.replace(C,'repair_check',return_value=False)
        offer=self.replace(E,'PortOffer').return_value
        offer.params.return_value={'slots':[48]}
        result=dict(applied=True,node=3,slot=48,ip=node['ip'])
        apply=self.replace(C,'apply_pair',return_value=result)
        def attempt(ssh,stream=None,*,confirm):
            self.assertEqual(ssh['host'],node['ip'])
            self.assertEqual(ssh['via'],T.SSH_AUTO)
            self.assertEqual(ssh['fingerprint'],PIN)
            self.assertNotIn('example',str(ssh['payload']))
            if stream is None:return dict(retry=True)
            self.assertEqual(confirm(dict(slot=48,proof='test',pub='pub')),result)
            return dict(kind='password',ok=True)
        dial=self.replace(C,'service_socket',side_effect=lambda *a:socket.socket())
        send=self.replace(C,'ssh_attempt',side_effect=attempt)
        params=dict(id=3,owner=node['ownerKey'],keyPass='')
        offer.confirmed.return_value=False
        refused(run,'ssh_repair',**params)
        apply.assert_not_called()
        self.assertTrue(C.service_issue(service,stamp))
        offer.confirmed.return_value=True
        self.assertEqual(run('ssh_repair',**params),result)
        self.assertEqual(send.call_count,4)
        self.assertEqual(dial.call_count,2)
        self.assertNotIn(3,[call.args[1] for call in dial.call_args_list])
        apply.assert_called_once_with(st,3,node['ownerKey'],48,'pub')
        self.assertFalse(C.service_issue(service,stamp))
        check.return_value=True
        self.assertEqual(run('ssh_repair',**params),dict(working=True))
        self.assertEqual(send.call_count,4)
        self.apply.assert_not_called()

    def test_existing_ssh_default_and_explicit_paths(self):
        st=N.settings()
        node=st['nodes']['1']
        k='ssh:1'
        node.pop('transport',None)
        for mode in (None,'ssh6','reverse4'):
            if mode:node['transport']=mode
            for host in (node['ip'],'2001:db8::1'):
                with self.subTest(mode=mode,host=host):
                    node['sshAccess']={'host':host}
                    self.assertEqual(T.path_for(st,k),T.SSH_AUTO)
                    self.assertNotIn('servicePaths',st)
                    for via in ('auto',[3],'direct',T.SSH_AUTO):
                        T.set_path(st,k,via)
                        self.assertEqual(T.path_for(st,k),via)
                        if via==T.SSH_AUTO:self.assertNotIn('servicePaths',st)
                        else:self.assertEqual(T.resolved_paths(st)[k],via)
                        T.check_paths(dict(routes=st,ssh={'1':{}}))
                    T.set_path(st,k,'direct')
                    T.set_path(st,k,None)
                    self.assertNotIn('servicePaths',st)
        self.assertEqual(T.path_for(st,'import:sample'),'direct')
        self.assertEqual(T.path_for(st,'xray:sample'),'direct')
        refused(T.validate_path,st,T.SSH_AUTO)
        refused(T.set_path,st,'xray:sample',T.SSH_AUTO)
    def test_reverse_and_saved_ssh(self):
        self.replace(C,'ingress6',side_effect=AssertionError('IPv6 required'))
        k=key()
        self.replace(P,'keypair',return_value=(k,public(k)))
        host='1.0.0.1'
        ssh=self.replace(C,'user_ssh',return_value=dict(n=5,v4=host,v6=None,pub=public(key()),kind='password'))
        params=dict(name='New',host=host,port=22,code='FR',user='root',via=[4,3],
                    credential='test-password',fingerprint=PIN,remember=True,reverse4=True)
        refused(run,'add',**dict(params,reverse4='yes'))
        refused(run,'add',**dict(params,host='2606:4700:4700::1111'))
        before=N.settings()
        self.assertEqual(run('add',**params),{'added':5})
        payload=ssh.call_args.args[0]['payload']
        self.assertEqual(payload['peer4'],P.gateway())
        self.assertNotIn('peer6',payload)
        st=N.settings()
        self.assertEqual(st['nodes']['5']['transport'],'reverse4')
        self.assertEqual(st['rules'],before['rules'])
        self.assertEqual(st['default'],before['default'])
        self.assertEqual(T.path_for(st,'ssh:5'),[4,3])
        self.assertNotIn('test-password',N.CONF.read_text())
        refused(run,'ssh_test',id=5,via=[5])
        ssh.side_effect=C.Reject('failed')
        refused(run,'ssh_test',id=5,via=[1])
        self.assertEqual(N.settings(),st)
        refused(run,'ssh_test',id=5)
        mark=C.service_stamp(st,'ssh:5',st['nodes']['5']['sshAccess'])
        self.assertTrue(C.service_issue('ssh:5',mark))
        ssh.side_effect=None
        run('ssh_test',id=5,via=[1],host='8.8.4.4',fingerprint='bad')
        self.assertEqual(ssh.call_args.args[0]['host'],host)
        self.assertEqual(ssh.call_args.args[0]['fingerprint'],PIN)
        self.assertEqual(C.routing_stamp(st),C.routing_stamp(N.settings()))
        self.assertEqual(T.path_for(N.settings(),'ssh:5'),[1])
        for via in ('direct',T.SSH_AUTO):
            run('ssh_test',id=5,via=via)
            self.assertEqual(ssh.call_args.args[0]['via'],via)
            self.assertEqual(T.path_for(N.settings(),'ssh:5'),via)
            run('ssh_test',id=5)
            self.assertEqual(ssh.call_args.args[0]['via'],via)
            self.assertEqual(C.routing_stamp(st),C.routing_stamp(N.settings()))
        run('ssh_forget',id=5,confirm='New')
        self.assertNotIn('servicePaths',N.settings())
    def add_links(self):
        a=run('xray_save',url=SOURCE,client=self.il,via=[4,3])['ref']
        b=run('xray_save',url=SOURCE,client=self.cz,via='auto')['ref']
        return a,b
    def test_independent_xray_clients(self):
        a,b=self.add_links()
        before=N.settings()
        links=T.open_xray(before)
        self.assertNotEqual(links[a]['uuid'],links[b]['uuid'])
        self.assertNotEqual(links[a]['token'],links[b]['token'])
        self.assertNotEqual(run('xray_link',ref=a),run('xray_link',ref=b))
        N.sync_xray.reset_mock()
        run('xray_save',ref=a,client=self.il,name=links[a]['name'],via=[1,3])
        after=N.settings()
        N.sync_xray.assert_not_called()
        self.assertEqual(before['xray'],after['xray'])
        self.assertEqual(C.routing_stamp(before),C.routing_stamp(after))
        self.assertEqual(C.xray_sub(links[a]['token'])['paths'],[1,3])
        self.assertEqual(C.xray_sub(links[b]['token'])['paths'],[1,3,4])
        self.assertNotIn(SOURCE,json.dumps(C.xray_public(after)))
        run('xray_pause',ref=a)
        refused(C.xray_sub,links[a]['token'])
        self.assertEqual(C.xray_sub(links[b]['token'])['uuid'],links[b]['uuid'])
        run('xray_remove',ref=a)
        self.assertEqual(N.settings()['servicePaths'],{'xray:'+b:'auto'})
    def test_xray_transport_and_error(self):
        a,_=self.add_links()
        row=T.open_xray(N.settings())[a]
        relay=C.xray_sub(row['token'])
        def local(relay,**fields):
            return C.xray_transport(dict(fields,ref=relay['ref'],rev=relay['rev'],stamp=relay['stamp']),None)
        self.replace(W,'xray_local',side_effect=local)
        fetch=self.replace(W,'fetch_xray',side_effect=[({},None),([profile(True)],None)])
        self.assertEqual(W.load_xray(relay)[2],3)
        self.assertEqual(fetch.call_count,2)
        self.assertTrue(all(callable(c.args[1]) for c in fetch.call_args_list))
        fetch.side_effect=TimeoutError()
        with self.assertRaises(ValueError):W.load_xray(relay)
        status=lambda:next(v for v in C.xray_public(N.settings()) if v['ref']==a)
        self.assertTrue(status()['sourceIssue'])
        self.assertNotIn(SOURCE,(self.root/'service-issues.json').read_text())
        fetch.side_effect=None
        fetch.return_value=(profile(),None)
        self.assertEqual(W.load_xray(relay)[2],4)
        self.assertFalse(status()['sourceIssue'])
        q=dict(op='xray_dial',ref=a,stamp=relay['stamp'],rev=relay['rev'],server=4,hop=0,host='source.example.org')
        for bad in [dict(server=1),dict(host='other.example.org'),dict(rev=0),dict(hop=4),dict(stamp='stale')]:
            refused(C.xray_transport,dict(q,**bad),None)
        C.service_issue('xray:'+a,relay['stamp'],time.monotonic_ns()-1_000_000_000,True)
        self.assertFalse(status()['sourceIssue'])
    def test_happ_download_with_local_tls_and_fd_transfer(self):
        # Real local TLS, Unix descriptor passing and the public Flask route,
        # all over unnamed socket pairs. No listener, real provider or DNS.
        import ssl,types,datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization as ser
        from cryptography.hazmat.primitives.asymmetric import ec
        src='source.example.org'
        alt='redirect.example.org'
        key=ec.generate_private_key(ec.SECP256R1())
        subject=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,src)])
        now=datetime.datetime.now(datetime.timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5))
              .not_valid_after(now+datetime.timedelta(days=1))
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(src),x509.DNSName(alt)]),False)
              .sign(key,hashes.SHA256()))
        pem=cert.public_bytes(ser.Encoding.PEM)
        chain=self.root/'tls.pem'
        chain.write_bytes(pem+key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(chain)
        client=ssl.create_default_context(cadata=pem.decode())
        self.replace(ssl,'_create_default_https_context',return_value=client)
        a,b=self.add_links()
        links=T.open_xray(N.settings())
        threads=[]
        errors=[]
        def spawn(stream,target):
            def work():
                try:
                    with stream:
                        stream.settimeout(4)
                        target(stream)
                except Exception as exc:errors.append(exc)
            thread=threading.Thread(target=work,daemon=True)
            threads.append(thread)
            thread.start()
        class ControlSocket(socket.socket):
            def connect(s,path):
                self.assertEqual(path,W.SOCKET)
        class TransportSocket(socket.socket):
            def setsockopt(self,level,option,*args):
                # http.client sets TCP_NODELAY even on a test Unix socket.
                if (level,option)!=(socket.IPPROTO_TCP,socket.TCP_NODELAY):
                    return super().setsockopt(level,option,*args)
        pending=[]
        def local(*args,**kwargs):
            if 'fileno' in kwargs:
                # Start TLS after delivery to the simulated web worker.
                s=TransportSocket(**kwargs)
                right,host,n=pending.pop()
                spawn(right,lambda stream:serve(stream,host,n))
                return s
            self.assertEqual(args,(socket.AF_UNIX,socket.SOCK_STREAM))
            left,right=socket.socketpair()
            spawn(right,lambda stream:C.Handler(stream,None,None))
            return ControlSocket(fileno=left.detach())
        ui_socket=types.ModuleType('ui_socket')
        ui_socket.__dict__.update(vars(socket))
        ui_socket.socket=local
        requests=[]
        def serve(stream,host,n):
            with server.wrap_socket(stream,server_side=True) as conn:
                data=b''
                while b'\r\n\r\n' not in data:
                    incoming=conn.recv(4096)
                    if not incoming or len(data)>16384:raise ValueError()
                    data+=incoming
                self.assertIn(b'Host: '+host.encode()+b'\r\n',data)
                if host==src:
                    response=b'302 Found\r\nLocation: https://redirect.example.org/files\r\nContent-Length: 0\r\n\r\n'
                else:
                    body=json.dumps([profile(),profile(True)]).encode()
                    response=b'200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body
                conn.sendall(b'HTTP/1.1 '+response)
                # Keep the peer alive until http.client consumes the response.
                try:conn.recv(1)
                except (ssl.SSLEOFError,ConnectionResetError,BrokenPipeError):pass
        def connect(st,n,host,port):
            requests.append((n,host,port))
            if n in (1,4):raise TimeoutError()
            left,right=socket.socketpair()
            pending.append((right,host,n))
            return left
        self.replace(C,'service_socket',side_effect=connect)
        self.replace(socket,'getaddrinfo',side_effect=AssertionError('unexpected system DNS'))
        with patch.object(W,'socket',ui_socket),W.app.test_client() as browser:
            for ref,primary in [(a,4),(b,1)]:
                requests.clear()
                r=browser.get('/xray/'+links[ref]['token']+'/sub')
                self.assertEqual(r.status_code,200,(requests,errors))
                self.assertEqual(requests,[(primary,src,443),(3,src,443),(3,alt,443)])
                self.assertEqual(len(r.json),2)
                self.assertNotIn(SOURCE,r.get_data(as_text=True))
                for p in r.json:
                    hop=p['outbounds'][-2]['settings']['vnext'][0]['users'][0]
                    self.assertEqual(hop['id'],links[ref]['uuid'])
            C.service_socket.side_effect=TimeoutError()
            r=browser.get('/xray/'+links[a]['token']+'/sub')
            self.assertEqual(r.status_code,502)
            self.assertTrue(next(v['sourceIssue'] for v in C.xray_public(N.settings()) if v['ref']==a))
        for thread in threads:
            thread.join(4)
            self.assertFalse(thread.is_alive())
        self.assertFalse(errors,errors)
    def add_imports(self):
        self.profiles='\n'.join('vless://'+str(uuid.uuid4())+'@example.org:443?security=tls#'+name for name in ('East','West'))
        self.fetch=self.replace(E,'subscription_text',return_value=self.profiles)
        preview=run('outbound_preview',source=SOURCE,via=[4,1])
        items=[dict(uid=r['uid'],name=r['label'],code='CZ') for r in preview['items']]
        self.assertEqual(run('outbound_add',token=preview['token'],items=items)['added'],[5,6])
        self.assertNotIn(SOURCE,json.dumps(preview))
        self.assertNotIn(SOURCE,N.CONF.read_text())
        return T.subscription_key(SOURCE)
    def test_import_server_name_with_parentheses(self):
        self.replace(E,'subscription_text',return_value='vless://'+str(uuid.uuid4())+'@example.org:443?security=tls#East')
        preview=run('outbound_preview',source=SOURCE,via=[4,1])
        item=dict(uid=preview['items'][0]['uid'],name='Восток (резерв)',code='CZ')
        self.assertEqual(run('outbound_add',token=preview['token'],items=[item])['added'],[5])
        self.assertEqual(N.settings()['nodes']['5']['name'],item['name'])
    def trial_lab(self):
        self.replace(P,'check_slot')
        self.replace(E,'outbound_addresses',side_effect=lambda host:[E.resolve_outbound(host)])
        self.replace(N,'namespace',return_value=(1,['ns'],None,0))
        self.replace(N,'attach')
        self.replace(N,'detach')
        self.replace(N,'external_ip',return_value='8.8.8.8')
        self.replace(N,'dns_probe',return_value=True)
        N.start_import.reset_mock()
        N.stop_import.reset_mock()
        self.addCleanup(self.wait_for_checks)

    def wait_for_checks(self):
        for worker in threading.enumerate():
            if worker.name=='subscription-check':
                worker.join(5)
                self.assertFalse(worker.is_alive())
        self.assertFalse(C._subscription_checks)

    def test_duplicate_location_dns_refresh(self):
        k=self.add_imports()
        self.trial_lab()
        st=N.settings()
        del st['nodes']['6']
        old=self.profiles.splitlines()[0].replace('tls#','tls&fp=chrome#')
        original=E.parse_outbounds(old)[0]
        T.store_outbound(st['nodes']['5'],original,SOURCE)
        T.set_path(st,k,'auto')
        N.save(st)
        host=old.split('#')[0]
        self.fetch.return_value=host+'#NL-A\n'+host+'#NL-B'
        self.assertEqual(run('outbound_refresh',id=5)['added'],[])
        self.assertEqual(N.settings(),st)
        self.fetch.return_value=self.fetch.return_value.replace('chrome','firefox')
        E.resolve_outbound.return_value='9.9.9.9'
        self.assertEqual(run('outbound_refresh',id=5)['added'],[5])
        updated=N.settings()
        row=updated['nodes']['5']
        self.assertEqual(row['ip'],'9.9.9.9')
        self.assertEqual(T.open_outbound(row),(original,SOURCE))
        self.assertEqual(T.path_for(updated,k),'auto')
        self.assertEqual([c.args[0] for c in N.start_import.call_args_list],[6,5])
        for changed in [host.replace(original['config']['uuid'],str(uuid.uuid4())),
                        host.replace('example.org','other.example.org'),host.replace(':443',':8443'),
                        host+'&sni=other.example.org',host.replace('&fp=chrome','')]:
            self.fetch.return_value=changed+'#Other A\n'+changed+'#Other B'
            self.assertIn('Восстановить подключение',refused(run,'outbound_refresh',id=5))
            self.assertEqual(N.settings(),updated)
        self.assertTrue(C.server_status(updated)['nodes']['5']['subscriptionIssue'])
        self.assertFalse(self.apply.called)

    def test_repair_ip_without_subscription(self):
        k=self.add_imports()
        self.trial_lab()
        saved=N.settings()
        self.fetch.side_effect=TimeoutError
        refused(run,'outbound_refresh',id=5)
        self.fetch.reset_mock()
        E.resolve_outbound.return_value='9.9.9.9'
        N.external_ip.side_effect=TimeoutError
        refused(run,'outbound_verify_ip',id=5)
        self.assertEqual(N.settings(),saved)
        self.assertFalse(N._trials)
        N.detach.assert_called_once_with(7,['ns'])
        N.external_ip.side_effect=None
        info=run('outbound_verify_ip',id=5)
        self.assertEqual((info['ip'],info['external'],info['dns']),('9.9.9.9','8.8.8.8',True))
        self.assertEqual(info['oldIp'],saved['nodes']['5']['ip'])
        self.assertEqual(N.settings(),saved)
        self.assertNotIn(SOURCE,json.dumps(info))
        N.dns_probe.assert_called_once_with(7)
        args=dict(id=5,confirm=True,token=info['token'])
        for bad in [dict(id=6),dict(confirm=1),dict(ip='8.8.8.8'),dict(id=True),dict(token=[])]:
            refused(run,'outbound_replace',**dict(args,**bad))
        self.assertEqual(N.settings(),saved)
        E.resolve_outbound.side_effect=AssertionError('must use the tested address')
        self.assertFalse(self.fetch.called)
        self.assertTrue(run('outbound_replace',**args)['subscriptionChecking'])
        self.wait_for_checks()
        self.assertEqual(self.fetch.call_count,2)
        self.assertTrue(C.server_status(N.settings())['nodes']['5']['subscriptionIssue'])
        refused(run,'outbound_replace',**args)
        saved['rev']+=1
        saved['nodes']['5']['ip']='9.9.9.9'
        self.assertEqual(N.settings(),saved)
        self.assertEqual(T.path_for(saved,k),[4,1])
        self.assertEqual([c.args[0] for c in N.start_import.call_args_list],[7,7,5])
        self.assertFalse(self.apply.called)

    def test_repair_rechecks_rotating_profile_in_background(self):
        k=self.add_imports()
        self.trial_lab()
        st=N.settings()
        del st['nodes']['6']
        original=self.profiles.splitlines()[0].replace('tls#','tls&fp=chrome#')
        T.store_outbound(st['nodes']['5'],E.parse_outbounds(original)[0],SOURCE)
        T.set_path(st,k,'auto')
        N.save(st)
        self.fetch.side_effect=TimeoutError
        refused(run,'outbound_refresh',id=5)
        stamp=C.service_stamp(st,k,k)
        self.assertTrue(C.service_issue(k,stamp))
        self.fetch.reset_mock()
        E.resolve_outbound.return_value='9.9.9.9'
        checked=run('outbound_verify_ip',id=5)
        self.assertFalse(self.fetch.called)
        renamed=original.split('#')[0].replace('chrome','firefox')
        entries=[renamed+'#NL-1',renamed+'#NL-2']+[
            self.profiles.splitlines()[1].replace('example.org','node%d.example.org'%i) for i in range(79)]
        seen=[]
        waiting=threading.Event()
        release=threading.Event()
        self.addCleanup(release.set)
        self.replace(C,'service_socket',side_effect=lambda st,n,*args:seen.append(n))
        def fetch(url,dial,deadline):
            dial('source.example.org',4)
            if len(seen)==1:raise TimeoutError
            waiting.set()
            if not release.wait(4):raise TimeoutError
            return '\n'.join(entries)
        self.fetch.side_effect=fetch
        response=run('outbound_replace',id=5,token=checked['token'],confirm=True)
        self.assertTrue(response['subscriptionChecking'])
        self.assertTrue(waiting.wait(2))
        self.assertFalse(C.busy.locked())
        self.assertTrue(C.lock.acquire(timeout=1))
        C.lock.release()
        saved=N.settings()
        pending=C.server_status(saved)['nodes']['5']
        self.assertTrue(pending['subscriptionIssue'] and pending['subscriptionChecking'])
        self.assertEqual(saved['nodes']['5']['ip'],'9.9.9.9')
        self.assertEqual(saved['rev'],st['rev']+1)
        self.assertEqual(seen,C.service_servers(st,'auto',{5})[:2])
        self.assertNotIn(5,seen)
        # An unrelated edit must not be lost or prevent the warning clearing.
        saved['nodes']['1']['name']='Renamed'
        saved['rev']+=1
        N.save(saved)
        release.set()
        self.wait_for_checks()
        reply=C.server_status(N.settings())['nodes']['5']
        self.assertFalse(reply['subscriptionIssue'] or reply['subscriptionChecking'])
        self.assertNotIn(k,C.service_issues())
        self.assertNotIn(SOURCE,json.dumps(reply))
        self.assertEqual(N.settings(),saved)
        self.assertEqual([c.args[0] for c in N.start_import.call_args_list],[6,5])
        self.assertFalse(self.apply.called)

    def test_repair_checks_whole_group_without_updating_it(self):
        k=self.add_imports()
        self.trial_lab()
        st=N.settings()
        T.set_path(st,k,'direct')
        N.save(st)
        first,second=self.profiles.splitlines()
        changed='vless://'+str(uuid.uuid4())+'@example.org:443?security=tls#West'
        original=st['nodes']['6']
        def repair(text,issue):
            self.fetch.reset_mock()
            self.fetch.return_value=text
            v=run('outbound_verify_ip',id=5)
            before=N.settings()
            run('outbound_replace',id=5,token=v['token'],confirm=True)
            self.wait_for_checks()
            self.fetch.assert_called_once_with(SOURCE)
            self.assertEqual(N.settings(),dict(before,rev=before['rev']+1))
            result=C.server_status(N.settings())
            for n in ('5','6'):
                self.assertEqual(result['nodes'][n]['subscriptionIssue'],issue)
                self.assertFalse(result['nodes'][n]['subscriptionChecking'])
        repair(first,True)
        repair(first+'\n'+changed,True)
        repair('invalid subscription',True)
        repair(self.profiles,False)
        self.assertEqual(N.settings()['nodes']['6'],original)
        st=N.settings()
        st['nodes']['6']['disabled']=True
        N.save(st)
        C.service_issue(k,C.service_stamp(st,k,k),time.monotonic_ns(),True)
        repair(first,False)
        self.assertTrue(N.exit_off(N.settings(),6))
        self.assertNotIn(6,[call.args[0] for call in N.start_import.call_args_list])
        self.assertFalse(self.apply.called)

    def test_recheck_handles_dns_rotation_and_rejects_invalid_answers(self):
        k=self.add_imports()
        addresses=E.outbound_addresses
        self.trial_lab()
        self.replace(E,'_local_ips',return_value=set())
        self.replace(E,'outbound_addresses',side_effect=addresses)
        dns=self.replace(socket,'getaddrinfo')
        stamp=C.service_stamp(N.settings(),k,k)
        C.service_issue(k,stamp,time.monotonic_ns(),True)
        for values,issue in ((['9.9.9.9','1.0.0.1'],False),(['9.9.9.9'],True),
                             (['1.0.0.1','9.9.9.9'],False),(['1.0.0.1','127.0.0.1'],True)):
            dns.reset_mock()
            dns.return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',(v,0)) for v in values]
            trial=run('outbound_verify_ip',id=5)
            run('outbound_replace',id=5,token=trial['token'],confirm=True)
            self.wait_for_checks()
            self.assertEqual(C.service_issue(k,stamp),issue)
            dns.assert_called_once_with('example.org',None,socket.AF_UNSPEC,socket.SOCK_STREAM)
            self.assertEqual(N.settings()['nodes']['5']['ip'],'1.0.0.1')

    def test_recheck_ignores_stale_results(self):
        k=self.add_imports()
        self.trial_lab()
        stamp=C.service_stamp(N.settings(),k,k)
        def delayed():
            entered=threading.Event()
            resume=threading.Event()
            self.addCleanup(resume.set)
            def fetch(*args):
                entered.set()
                if not resume.wait(4):raise TimeoutError
                return self.profiles
            self.fetch.side_effect=fetch
            info=run('outbound_verify_ip',id=5)
            run('outbound_replace',id=5,token=info['token'],confirm=True)
            self.assertTrue(entered.wait(2))
            return resume
        resume=delayed()
        self.fetch.side_effect=TimeoutError
        refused(run,'outbound_refresh',id=6)
        resume.set()
        self.wait_for_checks()
        self.assertTrue(C.service_issue(k,stamp))
        resume=delayed()
        run('outbound_path',id=5,via=[3])
        resume.set()
        self.wait_for_checks()
        self.assertTrue(C.service_issue(k,stamp))
        self.assertEqual(T.path_for(N.settings(),k),[3])
        run('outbound_path',id=5,via=[4,1])
        resume=delayed()
        st=N.settings()
        st['nodes']['6']['serverNumber']=300
        st['rev']+=1
        N.save(st)
        resume.set()
        self.wait_for_checks()
        self.assertTrue(C.service_issue(k,stamp))
        self.assertEqual(N.settings(),st)

    def test_rapid_repairs_only_latest_check_counts(self):
        k=self.add_imports()
        self.trial_lab()
        entered=threading.Event()
        release=threading.Event()
        self.addCleanup(release.set)
        calls=[]
        def fetch(*args):
            calls.append(threading.get_ident())
            if len(calls)==1:
                entered.set()
                if not release.wait(4):raise TimeoutError
                return self.profiles
            return self.profiles.splitlines()[0]
        self.fetch.side_effect=fetch
        for n in (5,6,5):
            info=run('outbound_verify_ip',id=n)
            run('outbound_replace',id=n,token=info['token'],confirm=True)
            self.assertTrue(entered.wait(2))
        self.assertEqual(len(calls),1)
        release.set()
        self.wait_for_checks()
        # The first, stale success was ignored. The latest request missed a profile.
        self.assertEqual(len(calls),3)
        self.assertEqual(len(set(calls)),1)
        self.assertTrue(C.service_issue(k,C.service_stamp(N.settings(),k,k)))

    def test_repair_profile_and_restore(self):
        st=N.settings()
        st['next']=221
        N.save(st)
        k=self.add_imports()
        self.trial_lab()
        link=run('xray_save',client=self.il,url=SOURCE,via=[6,5])['ref']
        saved=N.settings()
        new='vless://'+str(uuid.uuid4())+'@new.example.org:443?security=tls'
        self.fetch.return_value=self.profiles+'\n'+new+'#New\n'+new+'#Alias'
        data=run('outbound_locations',id=5)
        self.assertEqual(len(data['items']),3)
        first,used,item=data['items']
        self.assertTrue(first['current'] and used['already'])
        self.assertEqual(item['copies'],2)
        args=dict(id=5,token=data['token'],uid=item['uid'])
        refused(run,'outbound_replace',id=5,token=args['token'],confirm=True)
        refused(run,'outbound_add',token=args['token'],items=[])
        for bad in [dict(uid=used['uid']),dict(uid='bad'),dict(id=6),dict(source=SOURCE),dict(uid={})]:
            refused(run,'outbound_verify_profile',**dict(args,**bad))
        self.assertFalse(N.start_import.called)
        E.resolve_outbound.return_value='9.9.9.9'
        info=run('outbound_verify_profile',**args)
        self.assertNotEqual(info['token'],data['token'])
        self.assertEqual(N.settings(),saved)
        for secret in (SOURCE,'vless://',new[8:].split('@')[0],'outboundBox','config'):
            self.assertNotIn(secret,json.dumps([data,info]))
        refused(run,'outbound_verify_profile',**dict(args,token=info['token']))
        self.fetch.reset_mock()
        self.fetch.side_effect=TimeoutError
        run('outbound_replace',id=5,token=info['token'],confirm=True)
        self.wait_for_checks()
        self.assertEqual(self.fetch.call_count,2)
        fresh=N.settings()
        self.assertTrue(C.server_status(fresh)['nodes']['5']['subscriptionIssue'])
        self.assertEqual(N.server_numbers(fresh)[5],221)
        self.assertEqual(T.path_for(fresh,'xray:'+link),[6,5])
        self.assertEqual(T.path_for(fresh,k),[4,1])
        expected=E.parse_outbounds(new+'#New')[0]
        self.assertEqual(T.open_outbound(fresh['nodes']['5']),(expected,SOURCE))
        saved['rev']+=1
        saved['nodes']['5'].update(uid=expected['uid'],ip='9.9.9.9',outboundBox=fresh['nodes']['5']['outboundBox'])
        self.assertEqual(fresh,saved)
        self.assertFalse(self.apply.called)
        P.candidates.return_value=list(range(1,221))
        for opts in [dict(format='json'),dict(format='encrypted',phrase=secrets.token_urlsafe(24))]:
            opts['archive']=run('export',**opts)['archive']
            archive=T.read_archive(opts)
            self.assertEqual(archive['outbounds']['5'],dict(profile=expected,url=SOURCE))
            restored,_=T.route_plan(archive,dict(nodes={},rev=1),C,local=False)
            self.assertEqual(N.server_numbers(restored),N.server_numbers(fresh))
            self.assertEqual(restored['nodes']['5']['ip'],'9.9.9.9')
            self.assertEqual(T.path_for(restored,k),[4,1])
            self.assertEqual(T.path_for(restored,'xray:'+link),[6,5])

    def test_repair_stale_disabled_and_rollback(self):
        self.add_imports()
        self.trial_lab()
        saved=N.settings()
        info=run('outbound_verify_ip',id=5)
        self.assertTrue(info['same'])
        with patch.object(time,'monotonic',return_value=time.monotonic()+121):
            refused(run,'outbound_replace',id=5,token=info['token'],confirm=True)
        info=run('outbound_verify_ip',id=5)
        N.start_import.side_effect=[RuntimeError('failed'),None]
        refused(run,'outbound_replace',id=5,token=info['token'],confirm=True)
        N.stop_import.assert_called_once_with(5)
        self.assertEqual(N.start_import.call_args.args,(5,saved['nodes']['5']))
        self.assertEqual(N.settings(),saved)
        N.start_import.side_effect=None
        E.resolve_outbound.return_value='9.9.9.9'
        info=run('outbound_verify_ip',id=5)
        run('outbound_path',id=6,via='auto')
        refused(run,'outbound_replace',id=5,token=info['token'],confirm=True)
        saved=N.settings()
        saved['nodes']['5']['disabled']=True
        N.save(saved)
        N.start_import.reset_mock()
        N.dns_probe.return_value=False
        info=run('outbound_verify_ip',id=5)
        self.assertTrue(info['disabled'])
        self.assertFalse(info['dns'])
        run('outbound_replace',id=5,token=info['token'],confirm=True)
        self.assertEqual([c.args[0] for c in N.start_import.call_args_list],[7])
        saved['nodes']['5']['ip']='9.9.9.9'
        saved['rev']+=1
        self.assertEqual(N.settings(),saved)
        self.assertFalse(self.apply.called)

    def test_reselect_after_provider_rename(self):
        k=self.add_imports()
        self.trial_lab()
        st=N.settings()
        del st['nodes']['6']
        T.set_path(st,k,'auto')
        N.save(st)
        self.fetch.side_effect=TimeoutError
        refused(run,'outbound_refresh',id=5)
        self.assertTrue(C.server_status(st)['nodes']['5']['subscriptionIssue'])
        self.fetch.side_effect=None
        old=self.profiles.splitlines()[0].split('#')[0]
        self.fetch.return_value=self.profiles.splitlines()[1]+'\n'+old+'#NL-1\n'+old+'#NL-2'
        choices=run('outbound_locations',id=5)
        current=choices['items'][0]
        self.assertTrue(current['current'])
        self.assertEqual(current['copies'],2)
        for item in choices['items']*4:
            check=run('outbound_verify_profile',id=5,token=choices['token'],uid=item['uid'])
        self.assertEqual(N.settings(),st)
        self.assertEqual(len(C._repairs),2)
        result=run('outbound_replace',id=5,token=check['token'],confirm=True)
        self.assertTrue(result['subscriptionChecking'])
        self.wait_for_checks()
        updated=N.settings()
        self.assertFalse(C.server_status(updated)['nodes']['5']['subscriptionIssue'])
        self.assertEqual(T.open_outbound(updated['nodes']['5'])[0]['label'],'West')
        self.assertEqual(T.path_for(updated,k),'auto')
        self.assertEqual(run('outbound_refresh',id=5)['added'],[])

    def test_repair_awg_does_not_take_over_active_peer(self):
        source='[Interface]\nAddress = 10.9.1.30/24\nPrivateKey = '+key()+(
            '\n[Peer]\nPublicKey = '+public(key())+'\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n')
        self.replace(E,'subscription_text',return_value=source)
        preview=run('outbound_preview',source=SOURCE,via='auto')
        one=dict(uid=preview['items'][0]['uid'],name='AWG',code='NL')
        run('outbound_add',token=preview['token'],items=[one])
        self.trial_lab()
        st=N.settings()
        self.assertIn('ключи',refused(run,'outbound_verify_ip',id=5))
        self.assertFalse(N.start_import.called)
        self.assertEqual(N.settings(),st)
        st['nodes']['5']['disabled']=True
        N.save(st)
        E.resolve_outbound.return_value='9.9.9.9'
        trial=run('outbound_verify_ip',id=5)
        run('outbound_replace',id=5,token=trial['token'],confirm=True)
        self.assertTrue(N.exit_off(N.settings(),5))
        self.assertEqual(N.settings()['nodes']['5']['ip'],'9.9.9.9')

    def test_repair_api(self):
        key=self.add_imports()
        self.trial_lab()
        opts=dict(id=5,rev=N.settings()['rev'])
        with W.app.test_client() as web,patch.object(W,'authorized',return_value=True),\
             patch.object(W,'send_control',side_effect=lambda q:(C.run(q),200)):
            def post(op,**args):
                return web.post('/api/transfer',base_url=W.ORIGIN,json=dict(opts,op=op,**args),
                                headers={'X-MP':'1','Origin':W.ORIGIN})
            for op in C.I.OUTBOUND_REPAIR:
                self.assertEqual(post(op,source=SOURCE).status_code,400)
            info=post('outbound_locations').json
            test=post('outbound_verify_profile',uid=info['items'][0]['uid'],token=info['token']).json
            result=post('outbound_verify_ip')
            self.assertEqual(result.status_code,200)
            refused(run,'outbound_replace',id=5,token=test['token'],confirm=True)
            C.service_issue(key,C.service_stamp(N.settings(),key,key),time.monotonic_ns(),failed=True)
            release=threading.Event()
            self.addCleanup(release.set)
            def fetch(*args):
                if not release.wait(5):raise TimeoutError
                return self.profiles
            self.fetch.side_effect=fetch
            saved=post('outbound_replace',token=result.json['token'],confirm=True)
            self.assertEqual(saved.status_code,200)
            self.assertTrue(saved.json['subscriptionChecking'])
            def status():
                reply=web.post('/api/manage',base_url=W.ORIGIN,
                    json=dict(op='server_status',rev=saved.json['rev'],includeClients=True),
                    headers={'X-MP':'1','Origin':W.ORIGIN})
                self.assertEqual(reply.status_code,200)
                self.assertNotIn(SOURCE,reply.get_data(as_text=True))
                self.assertEqual(reply.json['rev'],saved.json['rev'])
                return [(node['subscriptionChecking'],node['subscriptionIssue'])
                        for node in (reply.json['nodes']['5'],reply.json['nodes']['6'])]
            self.assertEqual(status(),[(True,True)]*2)
            release.set()
            self.wait_for_checks()
            self.assertEqual(status(),[(False,False)]*2)

    def test_shared_import_updates(self):
        k=self.add_imports()
        st=N.settings()
        st['nodes']['6']['disabled']=True
        N.save(st)
        self.assertEqual(run('outbound_lookup',source=SOURCE),dict(members=[5,6],via=[4,1]))
        refused(run,'outbound_path',id=5,via=[6])
        refused(run,'outbound_preview',source=SOURCE,via='direct')
        self.assertEqual(run('outbound_path',id=6,via=[3,1])['count'],2)
        now=N.settings()
        self.assertEqual(T.path_for(now,k),[3,1])
        self.assertEqual(C.routing_stamp(st),C.routing_stamp(now))
        tried=[]
        def connect(st,n,*a):
            tried.append(n)
        self.replace(C,'service_socket',side_effect=connect)
        def fetch(url,dial,deadline):
            self.assertEqual(url,SOURCE)
            dial('source.example.org',4)
            if tried[-1]==3:return self.profiles.splitlines()[-1]
            return self.profiles
        self.fetch.side_effect=fetch
        run('outbound_refresh',id=5)
        self.assertEqual(tried,[3,1])
        self.assertEqual(N.settings(),now)
        self.fetch.side_effect=TimeoutError()
        refused(run,'outbound_refresh',id=5)
        self.assertEqual(N.settings(),now)
        status=C.server_status(now)
        for k2 in ('5','6'):
            self.assertTrue(status['nodes'][k2]['subscriptionIssue'])
            self.assertEqual(status['nodes'][k2]['subscriptionVia'],[3,1])
        self.assertNotIn(SOURCE,json.dumps(status))
        tried.clear()
        self.fetch.side_effect=fetch
        class Done(BaseException):pass
        (self.root/'subscription-checks.json').write_text(json.dumps({k.split(':')[1]:1}))
        with patch.object(C.time,'sleep',side_effect=[None,Done()]),self.assertRaises(Done):
            C.refresh_subscriptions()
        self.assertEqual(tried,[3,1])
        self.assertFalse(C.server_status(now)['nodes']['5']['subscriptionIssue'])
        refused(T.unneeded_paths,now,{'3'})
        T.unneeded_paths(now,{'5'})
        self.assertIn(k,now['servicePaths'])
        T.unneeded_paths(now,{'5','6'})
        self.assertNotIn('servicePaths',now)
    def test_damaged_profile_isolated_and_recoverable(self):
        primary=self.add_imports()
        other='https://secondary.example.org/example'
        secondary=T.subscription_key(other)
        st=N.settings()
        node=st['nodes']['6']
        profile,_=T.open_outbound(node)
        T.store_outbound(node,profile,other)
        node['disabled']=True
        T.set_path(st,secondary,[3,1])
        N.save(st)
        opts=dict(format='json',archive=run('export',format='json')['archive'])
        node['outboundBox']='not-readable'
        N.save(st)
        status=C.server_status(st)['nodes']
        self.assertEqual(status['5']['subscriptionVia'],[4,1])
        self.assertFalse(status['5']['subscriptionIssue'])
        self.assertTrue(status['6']['subscriptionIssue'])
        self.assertEqual(status['6']['subscriptionVia'],[])
        refused(run,'export',format='json')
        refused(run,'outbound_preview',source=other,via='direct')
        refused(T.unneeded_paths,copy.deepcopy(st),{'3'})
        refused(T.unneeded_paths,copy.deepcopy(st),{'4'})
        run('outbound_refresh',id=5)
        run('outbound_preview',source='https://third.example.org/example',via=[1])
        node['disabled']=False
        self.assertEqual(set(C.subscriptions(st)),{SOURCE})
        sel=choice(['6'])
        plan=run('settings_plan',selection=sel,**opts)
        with patch.object(N,'apply'):
            run('settings_restore',selection=sel,token=plan['token'],confirm=True,**opts)
        fixed=N.settings()
        self.assertEqual(T.open_outbound(fixed['nodes']['6']),(profile,other))
        self.assertEqual(T.path_for(fixed,primary),[4,1])
        self.assertEqual(T.path_for(fixed,secondary),[3,1])
        run('export',format='json')
    def test_reused_number_is_not_authority(self):
        k=self.add_imports()
        run('server_edit',id=4,name='Renamed',code='NL')
        saved=N.settings()
        self.assertEqual(T.path_for(saved,k),[4,1])
        refused(run,'remove',id=4,confirm='Renamed',replacement=None)
        self.assertEqual(N.settings(),saved)
        archive=run('export',format='json')['archive']
        run('outbound_path',id=5,via='auto')
        current=N.settings()
        refs=N.path(4)/'link.conf'
        # Same number, display name and IP, but a new tunnel key on this host.
        text=refs.read_text()
        refs.write_text(text.replace(T.fields(text)['PublicKey'],public(key())))
        opts=dict(format='json',archive=archive)
        def slot():
            return next(s for s in run('settings_preview',**opts)['servers'] if s['key']=='4')
        self.assertEqual(slot()['action'],'replace')
        self.assertTrue(slot()['differentKeys'])
        self.assertIn('выберите также сервер',refused(run,'settings_plan',selection=choice(['5']),**opts))
        self.assertEqual(N.settings(),current)
        refs.write_text(text)
        self.assertEqual(slot()['action'],'same')
        plan=run('settings_plan',selection=choice(['5']),**opts)
        run('server_edit',id=4,name='Another name',code='NL')
        refused(run,'settings_restore',selection=choice(['5']),token=plan['token'],confirm=True,**opts)
        self.assertEqual(T.path_for(N.settings(),k),'auto')
        self.apply.assert_not_called()

    def test_restore_without_servers(self):
        blank=dict(nodes={},routingVersion=2,rules={},default=None,rev=1)
        data=dict(routes=dict(blank,next=9999),peers={})
        P.candidates.return_value=list(range(1,221))
        restored,_=T.route_plan(data,blank,C,local=False)
        self.assertEqual(restored['next'],1)
        N.register_exit(restored,4,dict(name='First'))
        self.assertEqual(N.server_numbers(restored),{4:1})
        self.assertEqual(restored['next'],2)

    def test_record_numbers(self):
        st=N.settings()
        del st['nodes']['3']
        st.update(next=16,rules={'HOME':'4'},default='1')
        st['nodes']['1']['serverNumber']=2
        st['nodes']['4']['serverNumber']=7
        T.store_ssh(st['nodes']['1'],dict(host='1.1.1.1',port=22,user='root',fingerprint=PIN,
                                          kind='password',secret='test-password',locked=False))
        T.set_path(st,'ssh:1',[4])
        self.assertEqual(st['servicePaths'],{'ssh:2':[7]})
        self.assertEqual(T.path_for(st,'ssh:1'),[4])
        data=T.serial(st)
        self.assertEqual(data['routes']['next'],8)
        data['routes']['next']=9999
        P.candidates.return_value=list(range(1,221))
        blank=dict(nodes={},rules={},default=None,rev=1)
        restored,_=T.route_plan(data,blank,C,local=False)
        self.assertEqual(restored['next'],8)
        self.assertEqual(N.server_numbers(restored),{1:2,4:7})
        self.assertEqual(T.path_for(restored,'ssh:1'),[4])
        restored['next']=2  # stale cursor, even after startup
        N.register_exit(restored,2,dict(name='After restore'))
        self.assertEqual(N.server_numbers(restored)[2],8)
        self.assertEqual(restored['next'],9)
        N.register_exit(restored,2,dict(name='After refresh'))
        self.assertEqual(N.server_numbers(restored)[2],8)
        self.assertEqual(T.path_for(restored,'ssh:1'),[4])
        del restored['nodes']['2']
        N.register_exit(restored,2,dict(name='Replacement'))
        self.assertEqual(N.server_numbers(restored)[2],9)
        restored['next']=221
        N.register_exit(restored,7,dict(name='Next'))
        self.assertEqual(N.server_numbers(restored)[7],221)
        self.assertEqual(T.path_for(restored,'ssh:1'),[4])
        refused(T.unneeded_paths,restored,{'4'})
        unknown=copy.deepcopy(restored)
        del unknown['nodes']['4']
        refused(T.path_for,unknown,'ssh:1')
        for bad in (2,True,-3,2**53):
            invalid=copy.deepcopy(data)
            invalid['routes']['nodes']['4']['serverNumber']=bad
            with self.assertRaises(N.DomainError):T.route_plan(invalid,blank,C,local=False)

    def test_import_reuses_slot_but_not_server_number(self):
        st=N.settings()
        st['next']=221
        N.save(st)
        k=self.add_imports()
        first=N.settings()
        self.assertEqual(N.server_numbers(first)[5],221)
        self.assertEqual(N.server_numbers(first)[6],222)
        a=run('xray_save',client=self.il,url=SOURCE,via=[6,5])['ref']
        st=N.settings()
        self.assertEqual(st['servicePaths']['xray:'+a],[222,221])
        self.assertEqual(T.path_for(st,'xray:'+a),[6,5])
        self.assertEqual(T.path_for(st,k),[4,1])
        refused(T.unneeded_paths,st,{'5'})
        copy_data=T.serial(st)
        P.candidates.return_value=list(range(1,221))
        restored,_=T.route_plan(copy_data,dict(nodes={},rev=1),C,local=False)
        self.assertEqual(restored['next'],223)
        self.assertEqual(T.path_for(restored,'xray:'+a),[6,5])
        self.assertEqual(T.path_for(restored,k),[4,1])
        self.assertEqual(N.server_numbers(restored),N.server_numbers(st))

    def test_move_to_blank_host(self):
        state=N.settings()
        state['nodes']['4']['serverNumber']=2
        N.save(state)
        a,b=self.add_links()
        k=self.add_imports()
        state=N.settings()
        state['next']=16   # Historical server numbers above 6 were already removed.
        node=state['nodes']['1']
        T.store_ssh(node,dict(host=node['ip'],port=22,user='root',fingerprint=PIN,
                              kind='password',secret='test-password',locked=False))
        T.set_path(state,'ssh:1',[4,3])
        N.save(state)
        opts=[dict(format='json'),dict(format='encrypted',phrase=secrets.token_urlsafe(24))]
        for q in opts:q['archive']=run('export',**q)['archive']
        data=T.read_archive(opts[0])
        P.candidates.return_value=list(range(1,221))
        self.replace(T,'write_files',side_effect=lambda data:self.files.__setitem__(0,copy.deepcopy(data)))
        for i,q in enumerate(opts):
            # Separate on-disk root, new keys and empty Amnezia client table.
            dst=self.root/('blank'+str(i))
            dst.mkdir()
            N.ROOT=C.ROOT=I.ROOT=dst
            N.CONF=dst/'routes.json'
            N.LEG=dst/'legacy'
            N.put(dst/'gateway','8.8.4.9')
            blank=dict(nodes={},rules={},routingVersion=2,default=None,next=1,rev=1)
            N.save(blank)
            sk=key()
            self.files[0]=dict(zip(T.FILES,[f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {sk}\n',
                                         '[]',sk,public(sk),key()]))
            for count in (1,None,16,9999):
                routes=copy.deepcopy(data['routes'])
                if count is None:routes.pop('next')
                else:routes['next']=count
                adjusted,_=T.route_plan(dict(data,routes=routes),blank,C,local=False)
                self.assertEqual(adjusted['next'],7)
            preview=run('preview',**q)
            self.assertEqual(N.settings(),blank)
            self.assertNotIn(SOURCE,json.dumps(preview))
            with patch.object(N,'apply'):
                run('restore',confirm=P.gateway(),clients=[p['id'] for p in preview['profiles']],token=preview['token'],**q)
            moved=N.settings()
            self.assertEqual(moved['next'],7)
            self.assertEqual(moved['servicePaths'][k],[2,1])
            self.assertEqual(moved['servicePaths']['ssh:1'],[2,3])
            self.assertEqual(moved['rules'],state['rules'])
            self.assertEqual(moved['default'],state['default'])
            self.assertEqual(moved['servicePaths'],state['servicePaths'])
            self.assertEqual(T.open_xray(moved),data['xray'])
            self.assertEqual(T.open_ssh(moved['nodes']['1'])['secret'],'test-password')
            self.assertEqual(T.open_outbound(moved['nodes']['6'])[1],SOURCE)
            self.assertEqual(C.xray_sub(data['xray'][a]['token'])['paths'],[4,3])
            self.assertEqual(C.xray_sub(data['xray'][b]['token'])['paths'],N.dns_order(moved))
            self.assertEqual(T.path_for(moved,k),[4,1])
            N.register_exit(moved,2,dict(name='New record'))
            self.assertEqual(N.server_numbers(moved)[2],7)
            self.assertEqual(T.path_for(moved,k),[4,1])

    def test_missing_import_keeps_live_group_path(self):
        k=self.add_imports()
        run('outbound_path',id=5,via='direct')
        opts=[dict(format='json'),dict(format='encrypted',phrase=secrets.token_urlsafe(24))]
        for opt in opts:opt['archive']=run('export',**opt)['archive']
        for opt in opts:
            self.assertNotIn('servicePaths',T.read_archive(opt)['routes'])
            run('outbound_path',id=5,via=[4,1])
            with patch.object(N,'apply'):
                run('remove',id=6,confirm='West',replacement=None)
                sel=choice(['6'])
                plan=run('settings_plan',selection=sel,**opt)
                self.assertIn('Останется текущая загрузка',plan['connections'][0][1])
                self.assertNotIn(SOURCE,json.dumps(plan))
                run('settings_restore',selection=sel,token=plan['token'],confirm=True,**opt)
            new=N.settings()
            self.assertEqual(T.import_members(new)[k],{'5','6'})
            self.assertEqual(T.path_for(new,k),[4,1])

    def test_duplicate_archive_choices(self):
        # Simulate an archive produced during a rollback. Its checksum is valid.
        # Re-check both archive formats, without writing to the real server.
        a,b=self.add_links()
        k=self.add_imports()
        st=N.settings()
        node=st['nodes']['1']
        T.store_ssh(node,dict(host=node['ip'],port=22,user='root',fingerprint=PIN,
                              kind='password',secret='test-password',locked=False))
        T.set_path(st,'ssh:1',[4,3])
        data=T.serial(st)
        data['routes']['nodes']['3']['serverNumber']=4
        # These two destinations cannot be collapsed into a single path entry.
        data['routes']['servicePaths']['xray:'+a]=[4]
        data['routes']['servicePaths']['ssh:1']=[4]
        opts=[dict(format='json'),dict(format='encrypted',phrase=secrets.token_urlsafe(24))]
        with patch.object(T,'overview',return_value={}):
            opts[0]['archive']=T.plain_copy(data)
            opts[1]['archive']=T.seal(data,opts[1]['phrase'])
        P.candidates.return_value=list(range(1,221))
        self.replace(T,'write_files',side_effect=lambda data:self.files.__setitem__(0,copy.deepcopy(data)))
        for i,q in enumerate(opts):
            dst=self.root/('duplicates'+str(i))
            dst.mkdir()
            N.ROOT=C.ROOT=I.ROOT=dst
            N.CONF=dst/'routes.json'
            N.LEG=dst/'legacy'
            N.put(dst/'gateway','8.8.4.9')
            blank=dict(nodes={},rules={},routingVersion=2,default=None,next=1,rev=1)
            N.save(blank)
            sk=key()
            self.files[0]=dict(zip(T.FILES,[f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {sk}\n',
                                         '[]',sk,public(sk),key()]))
            conflict=run('preview',**q)
            self.assertEqual([g['number'] for g in conflict['numberConflicts']],[4])
            self.assertNotIn(SOURCE,json.dumps(conflict))
            self.assertNotIn('test-password',json.dumps(conflict))
            self.assertEqual(len(conflict['references']),3)
            bindings={r:('3' if item['label'].startswith('Xray') else '4') for r,item in conflict['references'].items()}
            choices=dict(actions={'3':'new','4':'keep'},bindings=bindings)
            for bad in [dict(choices,actions={'3':'keep','4':'keep'}),dict(choices,actions={'3':'skip','4':'keep'}),
                        dict(choices,bindings={}),dict(choices,bindings=dict.fromkeys(bindings,'1')),
                        dict(choices,actions={'3':'new','4':'new'})]:
                refused(run,'preview',numberChoices=bad,**q)
            preview=run('preview',numberChoices=choices,**q)
            params=dict(confirm=P.gateway(),clients=[p['id'] for p in preview['profiles']],token=preview['token'])
            refused(run,'restore',**params,**q)
            refused(run,'restore',**params,numberChoices=dict(choices,bindings=dict.fromkeys(bindings,'4')),**q)
            self.assertEqual(N.settings(),blank)
            with patch.object(N,'apply'):
                run('restore',**params,numberChoices=choices,**q)
            moved=N.settings()
            self.assertEqual(N.server_numbers(moved),{1:1,3:7,4:4,5:5,6:6})
            self.assertEqual(moved['next'],8)
            self.assertEqual(T.path_for(moved,k),[4,1])
            self.assertEqual(T.path_for(moved,'ssh:1'),[4])
            self.assertEqual(T.path_for(moved,'xray:'+a),[3])
            self.assertEqual(T.path_for(moved,'xray:'+b),'auto')
            self.assertEqual(moved['default'],st['default'])
            self.assertEqual(moved['rules'],st['rules'])
            self.assertEqual(T.read_archive(q)['routes'],data['routes'])

    def test_duplicate_skip_and_preview(self):
        before=N.settings()
        data=T.serial(before)
        data['routes']['nodes']['4']['serverNumber']=1
        opts=dict(format='json',archive=T.plain_copy(data))
        preview=run('settings_preview',**opts)
        items=preview['numberConflicts'][0]['servers']
        self.assertEqual([v['key'] for v in items],['1','4'])
        self.assertIn('выход',items[0]['uses'])
        self.assertEqual(items[1]['uses'],[])
        decision=dict(actions={'1':'keep','4':'skip'},bindings={})
        preview=run('settings_preview',numberChoices=decision,**opts)
        self.assertEqual({v['key'] for v in preview['servers']},{'1','3'})
        self.assertEqual(N.settings(),before)
        refused(run,'settings_preview',numberChoices=dict(actions={'1':'skip','4':'keep'},bindings={}),**opts)
        refuse=copy.deepcopy(data)
        refuse['routes']['nodes']['3']['serverNumber']=False
        refused(run,'settings_preview',format='json',archive=T.plain_copy(refuse))
        N.save(dict(before,nodes={k:v for k,v in before['nodes'].items() if k!='4'}))
        opts['numberChoices']=dict(actions={'1':'keep','4':'new'},bindings={})
        selection=choice(['4'])
        plan=run('settings_plan',selection=selection,**opts)
        denied=dict(opts,numberChoices=dict(actions={'1':'new','4':'keep'},bindings={}))
        refused(run,'settings_restore',selection=selection,confirm=True,token=plan['token'],**denied)

    def test_local_number_collision(self):
        before=N.settings()
        # A local node holds the logical number of a missing node from the backup.
        opts=dict(format='json',archive=run('export',format='json')['archive'])
        with patch.object(N,'apply'):
            run('remove',id=4,confirm=before['nodes']['4']['name'],replacement=None)
        st=N.settings()
        st['nodes']['3']['serverNumber']=4
        st['next']=12
        N.save(st)
        preview=run('settings_preview',**opts)
        saved=next(x for x in preview['servers'] if x['key']=='4')
        self.assertEqual(saved['numberConflict']['key'],'3')
        sel=choice(['4'])
        replace=dict(sel,replaceNumbers=['4'])
        self.assertIn('выход',refused(run,'settings_plan',selection=replace,**opts).lower())
        self.assertEqual(N.settings(),st)
        plan=run('settings_plan',selection=sel,**opts)
        self.assertEqual(plan['servers'][0]['number'],12)
        self.assertEqual(plan['servers'][0]['replaced'],[])
        # A replacement must have its own confirmation and cannot leave any orphan exits.
        st['rules']={'IL':'1'}
        st['rev']+=1
        N.save(st)
        plan=run('settings_plan',selection=sel,**opts)
        alternative=run('settings_plan',selection=replace,**opts)
        self.assertEqual(alternative['servers'][0]['number'],4)
        self.assertEqual(alternative['servers'][0]['replaced'],[T.server_label(st['nodes']['3'])])
        refused(run,'settings_restore',confirm=True,token=plan['token'],selection=replace,**opts)
        with patch.object(N,'apply'):
            run('settings_restore',selection=replace,confirm=True,token=alternative['token'],**opts)
        self.assertEqual(N.server_numbers(N.settings()),{1:1,4:4})
        self.assertEqual(N.settings()['next'],12)

    def test_live_conflicts_and_local_history(self):
        a,b=self.add_links()
        run('xray_save',ref=a,client=self.il,name='Primary',via=[4])
        opts=dict(format='json',archive=run('export',format='json')['archive'])
        st=N.settings()
        st['nodes']['3']['serverNumber']=4
        st['next']=35
        N.save(st)
        self.assertIn('Совпадают номера',run('state')['routeIssue'])
        prompt=run('settings_preview',**opts)
        self.assertTrue(prompt['live'])
        self.assertEqual(prompt['maximum'],34)
        self.assertEqual(len(prompt['references']),1)
        bindings=dict.fromkeys(prompt['references'],'3')
        decide=dict(actions={'3':'new','4':'keep'},bindings=bindings)
        refused(run,'settings_preview',liveChoices=dict(decide,actions={'4':'skip','3':'keep'}),**opts)
        ready=run('settings_preview',liveChoices=decide,**opts)
        self.assertEqual(ready['renumber'][0][1:],[4,35])
        plan=run('settings_plan',liveChoices=decide,selection=choice(),**opts)
        self.assertTrue(plan['numbersOnly'])
        self.assertEqual(st,N.settings())
        refused(run,'settings_restore',liveChoices=dict(decide,bindings=dict.fromkeys(bindings,'4')),selection=choice(),
                token=plan['token'],confirm=True,**opts)
        run('settings_restore',liveChoices=decide,selection=choice(),token=plan['token'],confirm=True,**opts)
        now=N.settings()
        self.assertEqual(N.server_numbers(now),{1:1,3:35,4:4})
        self.assertEqual(now['next'],36)
        self.assertEqual(T.path_for(now,'xray:'+a),[3])
        self.assertEqual(T.path_for(now,'xray:'+b),'auto')
        self.assertEqual(st['rules'],now['rules'])
        self.assertEqual(st['default'],now['default'])
        self.assertNotIn('Совпадают номера',run('state').get('routeIssue',''))
        self.apply.assert_not_called()
        conflict=T.read_archive(opts)
        conflict['routes']['nodes']['3']['serverNumber']=4
        with patch.object(T,'overview',return_value={}):
            damaged=dict(format='json',archive=T.plain_copy(conflict))
        again=run('settings_preview',**damaged)
        self.assertNotIn('live',again)
        self.assertEqual(again['maximum'],35)

    def test_two_replacements(self):
        st=N.settings()
        copy_data=T.serial(st)
        copy_data['routes']['nodes']['3']['serverNumber']=7
        opts=dict(format='json',archive=T.plain_copy(copy_data))
        st['nodes']['4']['serverNumber']=7
        st['next']=11
        N.save(st)
        refs=N.path(3)/'link.conf'
        text=refs.read_text()
        refs.write_text(text.replace(T.fields(text)['PublicKey'],public(key())))
        preview=run('settings_preview',**opts)
        entry=next(s for s in preview['servers'] if s['key']=='3')
        self.assertEqual(entry['action'],'replace')
        self.assertEqual(entry['numberConflict']['key'],'4')
        plan=run('settings_plan',selection=choice(['3']),**opts)
        self.assertEqual(plan['servers'][0]['number'],11)
        self.assertEqual(len(plan['servers'][0]['replaced']),1)
        both=run('settings_plan',selection=dict(choice(['3']),replaceNumbers=['3']),**opts)
        self.assertEqual(both['servers'][0]['number'],7)
        self.assertEqual(set(both['servers'][0]['replaced']),{T.server_label(st['nodes'][k]) for k in ('3','4')})
        self.assertEqual(N.settings(),st)

    def test_release_number_in_same_plan(self):
        opts=dict(format='json',archive=run('export',format='json')['archive'])
        with patch.object(N,'apply'):
            run('remove',id=4,confirm=N.settings()['nodes']['4']['name'],replacement=None)
        st=N.settings()
        st['nodes']['3']['serverNumber']=4
        N.save(st)
        refs=N.path(3)/'link.conf'
        text=refs.read_text()
        refs.write_text(text.replace(T.fields(text)['PublicKey'],public(key())))
        for order in (['4','3'],['3','4']):
            for replace in ([],['4']):
                sel=dict(choice(order),replaceNumbers=replace)
                plan=run('settings_plan',selection=sel,**opts)
                added=next(v for v in plan['servers'] if v['action']=='add')
                self.assertEqual(added['number'],4)
                self.assertEqual(added['replaced'],[])
        with patch.object(N,'apply'):
            run('settings_restore',selection=sel,confirm=True,token=plan['token'],**opts)
        self.assertEqual(N.server_numbers(N.settings()),{1:1,3:3,4:4})

    def test_ambiguous_ssh_owner_and_destination(self):
        st=N.settings()
        for k in ('1','4'):
            node=st['nodes'][k]
            T.store_ssh(node,dict(host=node['ip'],port=22,user='root',fingerprint=PIN,
                                  kind='password',secret='test-password',locked=False))
        T.set_path(st,'ssh:1',[4])
        data=T.serial(st)
        data['routes']['nodes']['4']['serverNumber']=1
        data['routes']['servicePaths']={'ssh:1':[1]}
        prompt=T.number_conflicts(data,dict(op='preview'))
        self.assertEqual(set(prompt['references']),{'0','0:0'})
        choices=dict(actions={'1':'keep','4':'new'},bindings={'0':'1','0:0':'4'})
        wrong=dict(choices,bindings={'0':'1','0:0':'1'})
        refused(T.number_conflicts,copy.deepcopy(data),dict(op='preview',numberChoices=wrong))
        fixed=copy.deepcopy(data)
        T.number_conflicts(fixed,dict(op='preview',numberChoices=choices))
        self.assertEqual(T.path_for(fixed['routes'],'ssh:1'),[4])
        data['routes']['servicePaths']={'ssh:1':[3]}
        omit=dict(actions={'1':'keep','4':'skip'},bindings={'0':'1'})
        T.number_conflicts(data,dict(op='preview',numberChoices=omit))
        self.assertEqual(set(data['ssh']),{'1'})
        self.assertEqual(T.path_for(data['routes'],'ssh:1'),[3])

    def test_archive_transport(self):
        before=N.settings()
        self.assertNotIn('servicePaths',T.serial(before)['routes'])
        a,b=self.add_links()
        k=self.add_imports()
        st=N.settings()
        node=st['nodes']['1']
        T.store_ssh(node,dict(host=node['ip'],port=22,user='root',fingerprint=PIN,
                              kind='password',secret='test-password',locked=False))
        T.set_path(st,'ssh:1',[4,3])
        N.save(st)
        self.assertEqual(st['servicePaths'],{k:[4,1],'ssh:1':[4,3],'xray:'+a:[4,3],'xray:'+b:'auto'})
        data=T.serial(st)
        for bad in [{k:[6]},{k:[1,1]},{k:[9]},{'ssh:1':[1]},{'xray:other':'auto'}]:
            refused(T.check_paths,dict(data,routes=dict(data['routes'],servicePaths=bad)))
        for opts in [dict(format='json'),dict(format='encrypted',phrase=secrets.token_urlsafe(24))]:
            opts['archive']=run('export',**opts)['archive']
            saved=T.read_archive(opts)
            self.assertEqual(saved['routes']['servicePaths'],st['servicePaths'])
            if opts['format']=='encrypted':self.assertNotIn(SOURCE,opts['archive'])
            run('outbound_path',id=6,via='auto')
            self.assertEqual(next(s for s in run('settings_preview',**opts)['servers'] if s['name']=='West')['action'],'metadata')
            sel=choice(['6'])
            plan=run('settings_plan',selection=sel,**opts)
            run('settings_restore',selection=sel,token=plan['token'],confirm=True,**opts)
            self.assertEqual(N.settings()['servicePaths'],st['servicePaths'])
            self.apply.assert_not_called()
            with patch.object(N,'apply'):
                run('settings_reset',confirm='ОЧИСТИТЬ')
                refused(run,'settings_plan',selection=choice(['5']),**opts)
                refused(run,'settings_plan',selection=dict(choice(),xray=True),**opts)
                sel=dict(choice(list(st['nodes']),list(st['rules']),True),xray=True)
                plan=run('settings_plan',selection=sel,**opts)
                run('settings_restore',selection=sel,confirm=True,token=plan['token'],**opts)
            current=N.settings()
            self.assertEqual(current['servicePaths'],st['servicePaths'])
            self.assertEqual(T.open_xray(current),data['xray'])
            self.assertEqual(T.open_outbound(current['nodes']['6'])[1],SOURCE)
            self.assertEqual(T.open_ssh(current['nodes']['1'])['secret'],'test-password')
            self.assertEqual(current['rules'],st['rules'])
            self.assertEqual(current['default'],st['default'])

if __name__=='__main__':unittest.main()
