"""Real loopback UDP, synthetic addresses/keys in the controller. No VPS or system services."""
import base64,contextlib,http.client,io,secrets,socket,ssl,sys,tempfile,time,unittest
import os,socketserver,subprocess,threading
from pathlib import Path
from unittest.mock import Mock,patch
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base))
import control as C, network as N, reverse as P, reverse_exit as M, exit_profile as E, exit_install as I
from transfer import link_keys
LO='127.0.0.1'
def key():return base64.b64encode(secrets.token_bytes(32)).decode()

class Ports(unittest.TestCase):
    def setUp(self):
        self.stack=contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(E,'_WAITS',(.025,.035,.05)))
    def offer(self,slots,ttl=90):
        o=E.PortOffer(LO,LO,slots,ttl)
        self.stack.callback(o.close)
        return o
    def bind(self,port):
        s=self.stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
        s.bind((LO,port))
        return s
    def test_retry_and_one_way(self):
        o=self.offer([8,48,62])
        seen=[]
        reply=o._reply
        def lossy(n,src,raw):
            seen.append((n,len(raw)))
            if n==8 or (n==48 and seen.count((n,len(raw)))<3):return
            return reply(n,src,raw)
        o._reply=lossy
        o.report=Mock()
        log=Mock()
        n,proof=E.choose_pair(LO,LO,o.params(),[],log)
        self.assertEqual(seen,[(8,96)]*3+[(48,96)]*3+[(48,1400)]*3)
        log.assert_called_once_with(8)
        o.report.assert_called_once_with(E.retry_message(8))
        self.assertEqual((n,seen.count((8,96)),seen.count((48,96)),seen.count((48,1400))),(48,3,3,3))
        self.assertTrue(o.confirmed(n,proof))
        self.assertFalse(o.confirmed(62,proof))
        self.assertFalse(o.confirmed(True,proof))
        self.assertFalse(o.confirmed(n,'0'*64))
        o.close()
        self.assertFalse(o.confirmed(n,proof))
        self.assertFalse(o.thread.is_alive())
        self.bind(54048)
        self.assertFalse(self.offer([48]).confirmed(n,proof))
    def test_full_size_and_busy_ports(self):
        panel=self.bind(53201)
        exit=self.bind(54002)
        o=self.offer([1,2,3,4,5,6])
        self.assertNotIn(1,o.slots)
        reply=o._reply
        o._reply=lambda n,s,raw:None if n==4 and len(raw)>100 else reply(n,s,raw)
        n,proof=E.choose_pair(LO,LO,o.params(),[3])
        self.assertTrue(o.confirmed(n,proof))
        self.assertEqual(n,5)
        self.assertEqual((panel.getsockname(),exit.getsockname()),((LO,53201),(LO,54002)))
    def test_expiry_spoof_and_replay(self):
        o=self.offer([8],.15)
        src=(LO,54008)
        nonce=secrets.token_bytes(16)
        first=E._packet(o.key,8,b'Q',nonce,bytes(16),96)
        for raw in (b'',first[:-1],first+b'0',first[:-2]+b'xx',
                    E._packet(o.key,8,b'Q',nonce,bytes(16),1400),
                    E._packet(o.key,9,b'Q',nonce,bytes(16),96)):
            self.assertIsNone(o._reply(8,src,raw))
        self.assertIsNone(o._reply(8,(LO,54009),first))
        self.assertIsNone(o._reply(8,('127.0.0.2',54008),first))
        small=o._reply(8,src,first)
        self.assertEqual(len(small),len(first))
        self.assertFalse(o.confirmed(8,(nonce+small[18:34]).hex()))
        self.assertIsNone(o._reply(8,src,small))
        o.thread.join(1)
        self.assertFalse(o.thread.is_alive())
        self.assertIsNone(self.offer([8])._reply(8,src,first))
    def test_all_fail_and_last_slot(self):
        o=self.offer([1,2,3,4,5,220])
        reply=o._reply
        self.stack.enter_context(patch.object(E,'_PAUSE',.01))
        with patch.object(o,'_reply',side_effect=lambda n,s,r:reply(n,s,r) if n==220 else None):
            self.assertEqual(E.choose_pair(LO,LO,o.params(),[])[0],220)
        with self.assertRaisesRegex(RuntimeError,'истекло'):
            E.choose_pair(LO,LO,o.params(),[],timeout=0)
        with self.assertRaisesRegex(RuntimeError,'двусторонней'):
            E.choose_pair(LO,LO,dict(o.params(),probe='f'*64),[])
        with self.assertRaisesRegex(RuntimeError,'общей'):
            E.choose_pair(LO,LO,o.params(),o.slots)
        for slots in ([True],[0],['8'],[8,8],[221]):
            with self.assertRaises(RuntimeError):E.choose_pair(LO,LO,dict(o.params(),slots=slots),[])
    def test_bootstrap(self):
        o=self.offer([8,48])
        answer=o._reply
        o._reply=lambda n,s,raw:answer(n,s,raw) if n==48 else None
        # Use the same in-memory bootstrap and payload layout as the SSH channel.
        fixture="""
import contextlib
lock=contextlib.nullcontext
deps=lambda:None
unavailable=lambda:[]
config=lambda n,mode,peer:dict(v4='127.0.0.1')
keypair=lambda folder:('test-private','test-public')
def install(n,*args):sys.modules['reverse_fixture'].install(n)
"""
        fake=Mock()
        payload=dict(**o.params(),peer4=LO,host=LO,peerkey=key(),shared=P.shared(),
                     relay=(base/'relay.py').read_text()+"\nHASH={}\nroute=lambda *a:('lo','127.0.0.1')",
                     profile=(base/'exit_profile.py').read_text()+fixture)
        with patch.dict(sys.modules,reverse_fixture=fake):
            with contextlib.redirect_stdout(io.StringIO()) as output:result=I.boot(payload)
            self.assertEqual(output.getvalue(),'MP-RETRY 8\n')
            fake.install.assert_called_once_with(48)
            self.assertTrue(o.confirmed(result['n'],result['proof']))
            fake.reset_mock()
            failed=I.boot(dict(payload,slots=[8]))
            self.assertEqual(failed,dict(error=E.NO_PAIR))
            fake.install.assert_not_called()

class Invitation(unittest.TestCase):
    def setUp(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.addCleanup(P.stop_trial)
        tmp=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(N,ROOT=tmp,CONF=tmp/'routes.json'))
        stack.enter_context(patch.multiple(P,route4=lambda addr:('lo',LO),command=lambda *a:'fake command',
                                            keypair=lambda:(key()+'\n',key()),check_slot=lambda *a:None))
        self.slots=stack.enter_context(patch.object(P,'candidates',return_value=[8,48,62]))
        self.started=stack.enter_context(patch.object(P,'start'))
        stack.enter_context(patch.object(C,'netparse',side_effect=lambda ip,st:ip))
        stack.enter_context(patch.object(N,'apply',side_effect=AssertionError('routes changed')))
        stack.enter_context(patch.object(E,'unavailable',return_value=[]))
        stack.enter_context(patch.object(E.R,'route',return_value=('lo',LO)))
        stack.enter_context(patch.object(E,'_WAITS',(.02,.03,.04)))
        self.output=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.st=dict(nodes={'2':dict(name='existing',ip='192.0.2.2',serverNumber=7,transport='ssh6')},
                     routingVersion=2,rev=10,rules={'CZ':'2'},default='2',next=8)
        N.save(self.st)
        self.original=N.CONF.read_bytes()
        inv=P.invite(dict(name='loop',host=LO,code='IL'),self.st,C)
        self.args=(LO,LO,inv['pending']['id'],key(),[62],inv['token'])
        self.stages=[]
        self.exchange=M.exchange
        stack.enter_context(patch.object(M,'exchange',side_effect=self.request))
    def request(self,gateway,addr,ticket,pub,used,token,**fields):
        self.stages.append(fields.get('stage'))
        q=dict(op='enroll',id=ticket,pub=pub,token=token,used=used,**{'from':addr},**fields)
        return P.claim(q,self.st,C)
    def test_success(self):
        reply=E.PortOffer._reply
        with patch.object(E.PortOffer,'_reply',lambda o,n,s,r:None if n==8 else reply(o,n,s,r)):
            res=M.register(*self.args)
        self.assertEqual(self.stages,['ports','join'])
        self.assertEqual(res['node'],48)
        self.assertIn(E.retry_message(8),self.output.getvalue())
        self.assertIn(E.pair_message(48),self.output.getvalue())
        for secret in (self.args[-1],self.args[2],self.args[3],res['pub'],*res['shared'].splitlines()):
            self.assertNotIn(secret,self.output.getvalue())
        self.started.assert_called_once_with(48)
        self.assertIsNone(P.pending())
        self.assertIsNone(P._trial)
        self.assertEqual(N.server_numbers(self.st),{2:7,48:8})
        self.assertEqual((self.st['default'],self.st['rules']),('2',{'CZ':'2'}))
        self.assertEqual(link_keys(dict(nodes={'48':{}}))['48']['oldport'],54048)
        self.assertIn('ListenPort = 53248',(N.path(48)/'link.conf').read_text())
        with self.assertRaises(P.PairError):self.request(*self.args,stage='ports')
    def test_no_answer_no_changes_and_retry(self):
        with patch.object(E.PortOffer,'_reply',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'двусторонней'):M.register(*self.args)
        self.assertEqual(self.stages,['ports','cancel_ports'])
        self.assertIn(E.NO_PAIR,self.output.getvalue())
        self.assertIsNone(P._trial)
        self.assertIsNotNone(P.pending())
        self.assertEqual(N.CONF.read_bytes(),self.original)
        self.started.assert_not_called()
        self.assertEqual(M.register(*self.args)['node'],8)
    def test_ticket_and_ownership(self):
        with self.assertRaises(P.PairError):self.request(*self.args)
        offer=self.request(*self.args,stage='ports')
        self.assertEqual(offer['slots'],[8,48])
        self.assertNotIn(offer['probe'],(N.ROOT/'pending.json').read_text()+str(P.view()))
        n,proof=E.choose_pair(LO,LO,offer,[])
        fields=dict(stage='join',slot=n,proof=proof)
        for changes in (dict(used=[]),dict(pub=key()),dict(token='x'*32),{'from':'127.0.0.2'}):
            with self.assertRaises(P.PairError):
                q=dict(zip(('id','pub','used','token'),self.args[2:]),op='enroll',**{'from':LO},**fields)
                P.claim({**q,**changes},self.st,C)
        for changes in (dict(slot=True),dict(slot=48),dict(proof='f'*64)):
            with self.assertRaises(P.PairError):self.request(*self.args,**{**fields,**changes})
        self.request(*self.args,stage='ports')
        with self.assertRaises(P.PairError):self.request(*self.args,**fields)
        P.revoke(dict(id=self.args[2]))
        self.assertIsNone(P._trial)
        self.started.assert_not_called()
    def test_occupied_after_probe(self):
        offer=self.request(*self.args,stage='ports')
        n,proof=E.choose_pair(LO,LO,offer,[])
        self.slots.return_value=[48]
        with self.assertRaises(P.PairError):self.request(*self.args,stage='join',slot=n,proof=proof)
        self.assertIsNotNone(P.pending())
        self.assertEqual(N.CONF.read_bytes(),self.original)
        self.started.assert_not_called()
    def test_https_controller(self):
        # Stand in for nginx on a random loopback port. Exercise the actual
        # HTTPS client, Flask envelope, Unix RPC, controller and UDP path.
        from werkzeug.serving import make_server,WSGIRequestHandler
        with patch.dict(os.environ,MP_IP=LO):import web as W
        cert=N.ROOT/'tls.crt'
        private=N.ROOT/'tls.key'
        subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
            '-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:'+LO,
            '-keyout',str(private),'-out',str(cert)],check=True,capture_output=True)
        trust=ssl.create_default_context(cafile=str(cert))
        address=str(N.ROOT/'rpc')
        def proxy(env,start):
            env['HTTP_X_REAL_IP']=env['REMOTE_ADDR']
            return W.app(env,start)
        class Quiet(WSGIRequestHandler):
            def log(self,*args):pass
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.multiple(W,SOCKET=address,ORIGIN='https://'+LO))
            stack.enter_context(patch.object(C.U,'running',return_value=False))
            stack.enter_context(patch.object(M,'exchange',self.exchange))
            rpc=stack.enter_context(socketserver.UnixStreamServer(address,C.Handler))
            https=stack.enter_context(make_server(LO,0,proxy,ssl_context=(str(cert),str(private)),request_handler=Quiet))
            for server in (rpc,https):
                thread=threading.Thread(target=server.serve_forever,args=(.05,),daemon=True)
                thread.start()
                stack.callback(thread.join)
                stack.callback(server.shutdown)
            class Local(http.client.HTTPSConnection):
                def __init__(self,host,port,**kw):
                    assert host==LO and port==443 and kw['source_address']==(LO,0)
                    super().__init__(host,port,context=trust,**kw)
                    self._create_connection=lambda _,*a,**k:socket.create_connection(https.server_address,*a,**k)
            with patch.object(M,'http',Mock(client=Mock(HTTPSConnection=Local,HTTPException=http.client.HTTPException))):
                with self.assertRaisesRegex(RuntimeError,'отклонила'):
                    M.register(*self.args[:-1],'Z'*32)
                self.assertEqual(M.register(*self.args)['node'],8)
                with self.assertRaisesRegex(RuntimeError,'отклонила'):M.register(*self.args)
        self.started.assert_called_once_with(8)
        self.assertIsNone(P.pending())
        self.assertNotIn(self.args[-1],self.output.getvalue())

class Https(unittest.TestCase):
    def test_preconnect_only(self):
        args=(LO,LO,'a'*20,key(),[],'x'*32)
        with patch.object(http.client,'HTTPSConnection') as httpconn:
            c=httpconn.return_value
            c.connect.side_effect=[TimeoutError(),ConnectionResetError(),TimeoutError(),None]
            c.getresponse.side_effect=http.client.RemoteDisconnected()
            with self.assertRaises(http.client.RemoteDisconnected):M.exchange(*args,stage='join',slot=8,proof='0'*64)
            self.assertEqual(c.connect.call_count,4)
            self.assertEqual(c.request.call_count,1)
            c.reset_mock()
            c.connect.side_effect=ssl.SSLCertVerificationError()
            with self.assertRaisesRegex(RuntimeError,'сертификат'):M.exchange(*args,stage='ports')
            c.connect.assert_called_once()
            c.request.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)
