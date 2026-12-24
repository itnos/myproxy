"""Защита публичной части. Все адреса и ответы синтетические, сеть не требуется."""
import base64, hashlib, http.client, io, json, os, socket, struct, sys, time, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ['MP_IP']='192.0.2.10'
import control as C, reverse as P, web as W

class PublicRequests(unittest.TestCase):
    def setUp(self):
        self.web=W.app.test_client(use_cookies=False)
        self.site={'Origin':W.ORIGIN,'X-MP':'1','Sec-Fetch-Site':'same-origin'}
        self.join={'X-MP-Enroll':'1','X-Real-IP':'192.0.2.24'}
        self.packet=dict(id='1'*20,pub=base64.b64encode(bytes(range(32))).decode(),
                         token='A'*32,used=[1,5,220])
        self.token='b'*64
        self.url='/xray/'+self.token+'/sub'
        W.sessions.clear()
        W.failures.clear()
    def post(self,endpoint,headers=None,**opts):
        return self.web.post('/api/'+endpoint,base_url=W.ORIGIN,
                             headers=self.site if headers is None else headers,**opts)
    def test_before_session(self):
        with patch.object(W,'request_object') as parse,patch.object(W,'send_control') as rpc:
            for path in ('manage','transfer'):
                for cookie in ('','invalid','x'*48):
                    res=self.post(path,{**self.site,'Cookie':W.admin+'='+cookie},json={})
                    self.assertEqual(res.status_code,401)
                    self.assertIn('no-store',res.headers['Cache-Control'])
            parse.assert_not_called()
            rpc.assert_not_called()
        res=self.web.get('/private/admin.html',headers={'Accept':'text/html'})
        self.assertEqual((res.status_code,res.location),(302,'/#login'))
        self.assertEqual(self.web.get('/private/admin.js').status_code,401)
    def test_pending_session(self):
        sid='s'*48
        now=time.time()
        W.sessions[W.digest(W.ORIGIN[8:]+'|'+sid)]=dict(scope='change',seen=now,end=now+100)
        headers={**self.site,'Cookie':W.admin+'='+sid}
        with patch.object(W,'send_control') as rpc:
            for path in ('manage','transfer'):
                self.assertEqual(self.post(path,headers,json={}).status_code,401)
            rpc.assert_not_called()
    def test_browser_boundary(self):
        with patch.object(W,'read') as auth,patch.object(W,'send_control') as rpc:
            for headers in ({},{**self.site,'Origin':'https://other.example'},
                            {**self.site,'Sec-Fetch-Site':'cross-site'},
                            {**self.site,'Content-Encoding':'gzip'}):
                self.assertEqual(self.post('login',headers,json={}).status_code,403)
            self.assertEqual(self.post('login',data='text').status_code,403)
            self.assertEqual(self.post('login?x=1',json={}).status_code,403)
            self.assertEqual(self.post('login',json={'x':'x'*6144}).status_code,413)
            for body in [b'[]',b'{"a":1,"a":2}',b'{"a":{"b":{"c":1}}}',b'{"a":1.5}',
                         b'{"a":"\\u0000"}',b'{"a":"\\ud800"}',b'\xff']:
                self.assertEqual(self.post('login',data=body,content_type='application/json').status_code,403)
            auth.assert_not_called()
            rpc.assert_not_called()
    def test_enrollment_envelope(self):
        with patch.object(W,'send_control') as rpc:
            for extra in ({'Origin':W.ORIGIN},{'Sec-Fetch-Site':'same-origin'},{'Cookie':'a=b'},
                          {'X-Real-IP':''},{'X-MP-Enroll':'0'}):
                self.assertEqual(self.post('enroll',{**self.join,**extra},json=self.packet).status_code,403)
            for diff in ({'extra':1},{'used':[0]},{'used':[2,2]},{'used':[True]},{'used':[221]},
                         {'id':None},{'token':''},{'pub':base64.b64encode(bytes(32)).decode()}):
                self.assertEqual(self.post('enroll',self.join,json={**self.packet,**diff}).status_code,403)
            with W._enroll_slot:
                self.assertEqual(self.post('enroll',self.join,json=self.packet).status_code,429)
            rpc.assert_not_called()
            rpc.return_value=({'ok':True},200)
            self.assertEqual(self.post('enroll',self.join,json=self.packet).status_code,200)
            rpc.assert_called_once_with({**self.packet,'op':'enroll','from':self.join['X-Real-IP']})
    def test_ports_envelope(self):
        with patch.object(W,'send_control') as rpc:
            ok=dict(stage='join',slot=33,proof='a'*64)
            for extra in ({'stage':'ports','slot':33},{'stage':'cancel_ports','v6':''},{'stage':'cancel_ports','reason':'x'},
                          {'stage':'join'},dict(ok,slot=True),dict(ok,slot=0),dict(ok,slot=221),
                          dict(ok,proof='a'*63),dict(ok,proof='x'*64),dict(ok,proof=None),dict(ok,host='127.0.0.1')):
                self.assertEqual(self.post('enroll',self.join,json={**self.packet,**extra}).status_code,403)
            rpc.assert_not_called()
            rpc.return_value=({'ok':True},200)
            for extra in ({'stage':'ports'},{'stage':'cancel_ports','reason':'no_reply'},ok,dict(ok,stage='repair')):
                self.assertEqual(self.post('enroll',self.join,json={**self.packet,**extra}).status_code,200)
                rpc.assert_called_with({**self.packet,**extra,'op':'enroll','from':self.join['X-Real-IP']})
    def test_invitation(self):
        q=W.enrollment(self.packet,self.join['X-Real-IP'])
        d=dict(ip=q['from'],id=q['id'],until=time.time()+300,
               digest=hashlib.sha256(q['token'].encode()).hexdigest())
        self.assertEqual(P.verify(q,d),q['pub'])
        for stored in (None,dict(d,ip='192.0.2.11'),dict(d,until=0),dict(d,digest='0'*64)):
            self.assertRaises(P.PairError,P.verify,q,stored)
        self.assertRaises(P.PairError,P.verify,dict(q,extra=0),d)
        with patch.object(P,'pending',return_value=d),patch.object(P,'candidates') as find:
            self.assertRaises(P.PairError,P.claim,dict(q,used=[True]),{},C)
            find.assert_not_called()
    def test_switch_envelope_and_socket(self):
        packet=dict(self.packet,used=[],stage='check',v6='')
        with patch.object(W.socket,'socket') as connection:
            sock=connection.return_value.__enter__.return_value
            sock.makefile.return_value.__enter__.return_value.readline.return_value=b'{"ready":true}\n'
            for stage,v6 in [('check',''),('apply','2606:4700:4700::1111'),('status','')]:
                message=dict(packet,stage=stage,v6=v6)
                self.assertEqual(self.post('enroll',self.join,json=message).status_code,200)
                self.assertEqual(json.loads(sock.sendall.call_args.args[0]),{**message,'from':self.join['X-Real-IP'],'op':'enroll'})
            for fields in ({'used':[1]},{'id':'test'},{'stage':'move'},{'v6':'not-ip'},{'v6':'fe80::1%em0'},{'mode':'ssh6'}):
                self.assertEqual(self.post('enroll',self.join,json=dict(packet,**fields)).status_code,403)
            self.assertEqual(sock.sendall.call_count,3)
    def test_subscription_credentials(self):
        with patch.object(W,'send_control') as rpc,patch.object(W,'fetch_xray') as fetch:
            self.assertEqual(self.web.get(self.url+'?extra=1').status_code,404)
            self.assertEqual(self.web.get(self.url,data='text').status_code,404)
            self.assertEqual(self.web.get('/xray/unknown/sub').status_code,404)
            with W._xray_slots,W._xray_slots:
                self.assertEqual(self.web.get(self.url).status_code,503)
            rpc.assert_not_called()
            rpc.return_value=({},400)
            self.assertEqual(self.web.get(self.url).status_code,404)
            rpc.assert_called_once_with({'op':'xray_sub','token':self.token})
            fetch.assert_not_called()
    def test_control_access(self):
        with patch.object(socket,'socket') as connect:
            for url in ('/api/login','/api/manage','/api/transfer','/api/enroll',self.url):
                with W.app.test_request_context(url,method='GET' if url==self.url else 'POST'):
                    self.assertIn(W.send_control({'op':'state'})[1],(401,403))
            with W.app.test_request_context(self.url):
                self.assertEqual(W.send_control({'op':'xray_sub','token':'a'*64})[1],403)
            connect.assert_not_called()
    def test_socket_messages(self):
        def parse(line):return C.read_request(io.BytesIO(line))
        self.assertEqual(parse(b'{"op":"update_status"}\n'),dict(op='update_status'))
        for raw in (b'',b'{}',b'[]\n',b'{"op":"state"}',b'{"op":"state","rev":true}\n',
                    b'{"op":"state","rev":1,"rev":2}\n',b'{"op":"state","args":{"a":1,"a":2}}\n'):
            self.assertRaises(C.Reject,parse,raw)
        with patch.object(C,'MAX_FRAME',12):
            self.assertRaises(C.Reject,parse,b'{"op":"update_status"}\n')
        record=dict(op='xray_sub',token=self.token)
        self.assertEqual(parse((json.dumps(record)+'\n').encode()),record)
        with patch.object(C.T,'journal') as journal,patch.object(C,'xray_sub') as sub:
            journal.return_value.exists.return_value=False
            self.assertRaises(C.Reject,C.run,dict(record,extra=1))
            sub.assert_not_called()
    def test_socket_peer(self):
        req=Mock()
        with patch.object(sys,'platform','linux'),patch.object(socket,'SO_PEERCRED',17,create=True),\
             patch.object(os,'geteuid',return_value=0),patch.object(C.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=150)):
            for uid,expected in [(0,True),(150,True),(151,False)]:
                req.getsockopt.return_value=struct.pack('iII',12,uid,150)
                self.assertEqual(C.Server.verify_request(None,req,None),expected)
            req.getsockopt.side_effect=OSError()
            self.assertFalse(C.Server.verify_request(None,req,None))


class Subscriptions(unittest.TestCase):
    def simulate(self,answers,replies):
        # Настоящая обработка HTTP, но без DNS, TLS и сетевых соединений.
        self.dials=[]
        def lookup(host,port,*args):
            return [(socket.AF_INET,socket.SOCK_STREAM,6,'',(ip,port)) for ip in answers[host]]
        dials=self.dials
        class Connection(http.client.HTTPSConnection):
            def __init__(self,host,timeout,**kwargs):
                self.host=host
                self.timeout=timeout
            def set_debuglevel(self,level):pass
            def request(self,method,path,*args,**kwargs):
                self.sock=self._create_connection((self.host,443),self.timeout)
                dials.append((self.host,self.sock.connect.call_args.args[0]))
            def getresponse(self):
                transport=Mock()
                transport.makefile.return_value=io.BytesIO(replies.pop(0))
                response=http.client.HTTPResponse(transport)
                response.begin()
                return response
            def close(self):pass
        with patch.object(socket,'getaddrinfo',lookup),patch.object(socket,'socket'),\
             patch.object(http.client,'HTTPSConnection',Connection):
            return W.fetch_xray('https://profile.example/sub')
    first={'profile.example':['8.8.8.8']}
    redirect=b'HTTP/1.1 302 Found\r\nLocation: https://other.example/sub\r\nContent-Length: 0\r\n\r\n'
    response=b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSubscription-Userinfo: total=2\r\n\r\n[]'
    def test_public_redirect(self):
        self.assertEqual(self.simulate({**self.first,'other.example':['1.1.1.1']},
                                      [self.redirect,self.response]),([],'total=2'))
        self.assertEqual(self.dials,[('profile.example',('8.8.8.8',443)),('other.example',('1.1.1.1',443))])
    def test_recheck_each_host(self):
        self.assertRaises(ValueError,self.simulate,{**self.first,'other.example':['1.1.1.1','127.0.0.1']},
                          [self.redirect])
        self.assertEqual(len(self.dials),1)
        for address in ('192.88.99.2','192.0.0.9','10.0.0.1','127.0.0.1'):
            self.assertRaises(ValueError,self.simulate,{'profile.example':[address]},[])
            self.assertFalse(self.dials)
        with patch.dict(os.environ,{'MP_IP':'8.8.8.8'}):
            self.assertRaises(ValueError,self.simulate,self.first,[])
            self.assertFalse(self.dials)
    def test_response_bounds(self):
        for body in (self.response.replace(b'Length: 2',b'Length: 4'),
                     self.response.replace(b'Length: 2',b'Length: 5000001'),
                     self.response.replace(b'Length: 2',b'Encoding: gzip')):
            self.assertRaises(ValueError,self.simulate,self.first,[body])
        self.assertRaises(ValueError,self.simulate,{**self.first,'other.example':['1.1.1.1']},
                          [self.redirect]*4)
        self.assertEqual(len(self.dials),4)

if __name__=='__main__':unittest.main()
