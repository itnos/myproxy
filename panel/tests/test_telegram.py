"""Offline notification tests with real panel archives, simulated health and no Telegram traffic."""
import copy,json,os,secrets,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
import test_clients as lab

C,N,T,P,I=lab.C,lab.N,lab.T,lab.P,lab.I
os.environ['MP_IP']='192.0.2.10'
import web as W

OK=200,dict(ok=True,result=dict(message_id=17))
class Notifications(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.files,_,self.events=lab.load_lab(self.root)
        self.token='123456:'+secrets.token_urlsafe(26)
        self.item=dict(enabled=True,chat='-100123456789',token=self.token,watch=[1,3],via=[3,4],down=1,up=1)
        self.now=0
        self.monitor=C.TelegramMonitor()
        self.posts=[]
        self.reply=OK
        def post(n,item,text,valid):
            if not valid():return 0,{}
            self.posts.append((n,text))
            return self.reply
        for obj,key,val in ((C,'telegram_post',post),(C,'telegram',self.monitor),(N,'health',N.ExitHealth(lambda:self.now))):
            substitute=patch.object(obj,key,val)
            substitute.start()
            self.addCleanup(substitute.stop)
    def save(self,**changes):
        return lab.request('telegram_save',config=dict(self.item,**changes))
    def advance(self,now,**values):
        self.now=now
        st=N.settings()
        for key,value in values.items():
            n=int(key[1:])
            N.health.record(n,st['nodes'][str(n)],'8.8.4.4' if value else None)
        self.monitor.tick(st,1700000000+now)
        if self.monitor.sending:
            for _ in range(200):
                if 'result' in self.monitor.sending:break
                time.sleep(.005)
            self.assertIn('result',self.monitor.sending)
            self.monitor.tick(st,1700000000+now)
    def test_validation_secrets_and_routing(self):
        previous=N.settings()
        previous['domainRouting']=dict(enabled=True,default='direct',confirmed='direct',unknown='block',lists=[
            dict(id='web',name='Сайты',subdomains=True,domains=['example.org'])],rules=[dict(list='web',client='',target='node:3')])
        N.save(previous)
        with patch.object(N,'apply',side_effect=AssertionError('No traffic changes')):
            result=self.save()
            state=N.settings()
            self.assertEqual(C.routing_stamp(previous),C.routing_stamp(state))
            self.assertEqual({k:v for k,v in state.items() if k not in ('rev','telegram')},
                             {k:v for k,v in previous.items() if k!='rev'})
            self.assertEqual((self.root/'telegram-vault.key').stat().st_mode&0o777,0o600)
            self.assertNotIn(self.token,N.CONF.read_text())
            self.assertEqual(T.open_telegram(state),self.item)
            with patch.object(N,'BASE',Path(__file__).resolve().parents[1]), \
                 patch.object(N,'status',return_value=None),patch.object(C,'ingress6',return_value=None), \
                 patch.object(N,'guard_legacy'),patch.object(C,'cmd',return_value='yes'):
                page=C.public(state)
            self.assertEqual(page['telegram'],result['telegram'])
            for key in (self.token,state['telegram']['box'],state['telegram']['epoch']):
                self.assertNotIn(key,json.dumps(page))
            self.save(token='',via=None,watch=None,down=30)
            self.assertEqual(state['telegram']['epoch'],N.settings()['telegram']['epoch'])
            for bad in (dict(chat='0'),dict(chat='1\n'),dict(chat=0),dict(token=self.token+'/path'),
                        dict(url='file:///tmp/'),dict(down=31),dict(up=0),dict(up=True),dict(enabled=1),
                        dict(via=[]),dict(watch=[]),dict(watch=[True]),dict(watch=[1,1]),dict(via=[221]),dict(via=[9])):
                with self.assertRaises((P.PairError,C.Reject)):self.save(**bad)
            with self.assertRaises(C.Reject):C.run(dict(op='telegram_save',rev=previous['rev'],config=self.item))
            wrong=copy.deepcopy(state)
            wrong['telegram']['chat']='8'
            with self.assertRaises(P.PairError):T.open_telegram(wrong)
            lab.request('telegram_delete',confirm=True)
            self.assertNotIn('telegram',N.settings())
            self.assertEqual(C.routing_stamp(previous),C.routing_stamp(N.settings()))
        self.assertFalse(self.posts)
    def test_delivery(self):
        st=N.settings()
        st['dnsOrder']=[4,1,3]
        st['nodes']['1']['disabled']=True
        def send(via=None):return C.telegram_send(st,dict(self.item,via=via),'TEST',lambda:True)
        for via,order in ((None,[4,3]),([3,1,4],[3,4])):
            with patch.object(C,'telegram_post',side_effect=[TimeoutError(self.token),OK]) as post:
                result=send(via)
                self.assertEqual([c.args[0] for c in post.call_args_list],order)
                self.assertEqual(result,dict(server=st['nodes'][str(order[-1])]['name']))
        for code in (400,401,403,404,429):
            with patch.object(C,'telegram_post',return_value=(code,dict(ok=False,error_code=code,
                    description=self.token,parameters={'retry_after':127}))) as post:
                result=send()
                self.assertEqual(post.call_count,1)
                self.assertNotIn(self.token,json.dumps(result))
                self.assertEqual(result['retry'],127 if code==429 else None)
        for reply in ((500,{}),(200,dict(ok=False)),(200,dict(ok=True)),(302,{})):
            with patch.object(C,'telegram_post',return_value=reply) as post:
                self.assertEqual(send()['retry'],60)
                self.assertEqual(post.call_count,2)
        with patch.object(C,'telegram_post') as post:
            self.assertIn('error',send([]))
            self.assertIn('error',send([1]))
            self.assertIn('error',send([N.DIRECT]))
            post.assert_not_called()
    def test_short_outage_stale_and_manual_disable(self):
        self.save()
        for t in (0,30):self.advance(t,n1=False,n4=False)
        self.advance(60,n1=True,n4=False)
        self.advance(90,n1=False,n4=False)
        self.advance(250,n4=False)
        self.assertFalse(self.posts)
        for t in (260,290,320):self.advance(t,n1=False)
        self.assertTrue(self.monitor.state['rows'])
        st=N.settings();st['nodes']['1']['disabled']=True;N.save(st)
        self.advance(360)
        self.assertFalse(self.monitor.state['rows'])
        self.assertFalse(self.posts)
    def test_group_restart_flap_and_recovery(self):
        self.save()
        for t in (0,30,60,90):self.advance(t,n1=False,n3=False,n4=False)
        self.assertEqual(len(self.posts),1)
        self.assertEqual(self.posts[0][0],3) # even a red delivery path gets an actual attempt
        self.assertEqual(self.posts[0][1].count('🔴'),2)
        self.assertNotIn('IL-04',self.posts[0][1])
        self.monitor=C.TelegramMonitor()
        self.advance(120,n1=False,n3=False)
        self.advance(150,n1=True,n3=True)
        self.advance(180,n1=False,n3=False)
        self.save(token='',via=[4])
        for t in (210,240,270):self.advance(t,n1=True,n3=True)
        self.assertEqual(len(self.posts),1)
        self.advance(300,n1=True,n3=True)
        self.advance(330,n1=True,n3=True)
        self.assertEqual(len(self.posts),2)
        self.assertEqual(self.posts[1][0],4)
        self.assertEqual(self.posts[1][1].count('🟢'),2)
        self.assertIn('3 мин',self.posts[1][1])
        self.assertFalse(self.monitor.state['rows'])
    def test_undelivered_outage_summary(self):
        self.save(via=[4])
        self.reply=503,{}
        before=N.CONF.read_bytes()
        for t in (0,30,60,90,110):self.advance(t,n1=False)
        self.assertEqual(len(self.posts),1)
        path=self.root/'telegram-state.json'
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        self.assertNotIn(self.token,path.read_text())
        self.assertNotIn(self.item['chat'],path.read_text())
        self.monitor=C.TelegramMonitor()
        self.reply=OK
        for t in (120,150,180,210,240):self.advance(t,n1=True)
        self.assertEqual(len(self.posts),2)
        self.assertIn('Сбой завершён',self.posts[-1][1])
        self.assertIn('2 мин',self.posts[-1][1])
        self.assertEqual(before,N.CONF.read_bytes())
    def test_recovery_during_slow_delivery(self):
        self.save()
        for t in (0,30,60):self.advance(t,n1=False)
        def timeout(n,item,text,valid):
            N.health.record(1,N.settings()['nodes']['1'],'8.8.4.4')
            raise TimeoutError()
        with patch.object(C,'telegram_post',side_effect=timeout) as post:
            self.advance(90,n1=False)
            self.assertEqual(post.call_count,1)
        for t in (120,150,180,210):self.advance(t,n1=True)
        self.assertEqual(len(self.posts),1)
        self.assertIn('Сбой завершён',self.posts[0][1])
    def test_change_while_connecting(self):
        self.save()
        for t in (0,30,60):self.advance(t,n1=False)
        entered=threading.Event()
        resume=threading.Event()
        def slow(n,item,text,valid):
            entered.set()
            resume.wait(3)
            if valid():
                self.posts.append((n,text))
                return OK
            return 0,{}
        with patch.object(C,'telegram_post',slow):
            self.now=90
            self.monitor.tick(N.settings(),1700000090)
            self.assertTrue(entered.wait(1))
            self.assertFalse(C.busy.locked())
            self.save(chat='12345',watch=[4])
            self.monitor.wake.clear()
            resume.set()
            self.assertTrue(self.monitor.wake.wait(1))
        for t in (120,150,180,210):self.advance(t,n1=False,n4=True)
        self.assertFalse(self.posts)
        self.assertFalse(self.monitor.state['rows'])
    def test_restart_slot_and_switch(self):
        self.save(watch=None,via=None)
        st=N.settings()
        st['nodes']['5']=dict(name='New',code='NL',ip='8.8.8.7',uid='stable',outboundBox='old')
        N.save(st)
        for t in (0,30,60,90):self.advance(t,n5=False)
        self.assertEqual(len(self.posts),1)
        self.assertIn('New',self.posts[0][1])
        st['nodes']['5']['outboundBox']='different'
        N.save(st)
        for t in (120,150,180,210):self.advance(t,n5=False)
        self.assertEqual(len(self.posts),1)
        N.health.forget(5) # admin toggled off and on between two samples
        for t in (240,270,300,330):self.advance(t,n5=True)
        self.assertEqual(len(self.posts),1)
        self.assertFalse(self.monitor.state['rows'])
    def test_different_thresholds_and_full_batch(self):
        self.save(watch=None,via=[4],down=2,up=3)
        for t in range(0,121,30):self.advance(t,n1=False)
        self.assertFalse(self.posts)
        self.advance(150,n1=False)
        for t in range(180,361,30):self.advance(t,n1=True)
        self.assertEqual(len(self.posts),1)
        self.advance(390,n1=True)
        self.assertEqual(len(self.posts),2)
        self.assertIn('3 мин',self.posts[1][1])
        st=dict(nodes={str(n):dict(name='Я'*32,code='NL') for n in range(32)},endpoint=dict(domain='a'*253))
        text=C.telegram_message(st,{k:dict(start=123,end=1700000000,sent=True) for k in st['nodes']})
        self.assertLessEqual(len(text.encode('utf-16-le'))//2,4096)
    def test_rate_limit_and_bad_chat(self):
        self.save()
        self.reply=429,dict(parameters={'retry_after':127})
        for t in range(0,211,30):self.advance(t,n1=False)
        self.assertEqual(len(self.posts),1)
        self.reply=403,{}
        for t in range(220,500,30):self.advance(t,n1=False)
        self.assertEqual(len(self.posts),2)
        self.reply=OK
        self.save(chat='54321')
        for t in (500,530,560):self.advance(t,n1=True)
        self.assertEqual(len(self.posts),2)
        self.save(enabled=False)
        self.advance(590,n1=True)
        self.assertFalse((self.root/'telegram-state.json').exists())
    def test_async_test_and_access(self):
        before=N.CONF.read_bytes()
        entered=threading.Event()
        resume=threading.Event()
        def delayed(*a):
            entered.set();resume.wait(2)
            return OK
        with patch.object(C,'telegram_post',delayed):
            job=lab.request('telegram_test',config=dict(self.item,enabled=False))
            self.assertTrue(entered.wait(1))
            self.assertFalse(C.busy.locked())
            self.assertIsNone(lab.request('telegram_result',**job)['result'])
            with self.assertRaises(C.Reject):lab.request('telegram_test',config=self.item)
            resume.set()
            for _ in range(200):
                result=lab.request('telegram_result',**job)['result']
                if result:break
                time.sleep(.005)
            self.assertEqual(result,dict(server='CZ-03'))
        self.assertEqual(before,N.CONF.read_bytes())
        browser=W.app.test_client()
        def call(**extra):
            return browser.post('/api/manage',base_url=W.ORIGIN,headers={'X-MP':'1','Origin':W.ORIGIN},
                                json=dict(op='telegram_test',config=self.item,rev=1,**extra))
        with patch.object(W,'send_control',return_value=W.app.response_class('{}')) as send:
            self.assertEqual(call().status_code,401)
            with patch.object(W,'authorized',return_value=True):
                self.assertEqual(call(url='https://invalid.example').status_code,400)
                send.assert_not_called()
                self.assertEqual(call().status_code,200)
                send.assert_called_once()
    def test_restore(self):
        self.save()
        original=N.settings()
        for args in (dict(format='json'),dict(phrase=secrets.token_urlsafe(24))):
            archive=lab.request('export',**args)['archive']
            self.assertEqual(self.token in archive,'format' in args)
            params=dict(args,archive=archive)
            data=T.read_archive(params)
            self.assertNotIn('telegram',data['routes'])
            self.assertEqual(data['telegram'],self.item)
            lab.request('telegram_delete',confirm=True)
            with patch.object(N,'apply',side_effect=AssertionError('restore changed routes')):
                preview=lab.request('settings_preview',**params)
                self.assertTrue(preview['telegram'])
                selection=dict(lab.lab.choice(),telegram=True)
                plan=lab.request('settings_plan',**params,selection=selection)
                self.assertNotIn(self.token,json.dumps([preview,plan]))
                self.assertNotIn('telegram',N.settings())
                lab.request('settings_restore',**params,selection=selection,token=plan['token'],confirm=True)
            self.assertEqual(T.open_telegram(N.settings()),dict(self.item,enabled=False))
            self.assertEqual(C.routing_stamp(original),C.routing_stamp(N.settings()))
            self.save()
        self.assertFalse(self.posts)
    def test_invalid_copy_and_conflicting_slots(self):
        old=T.serial(N.settings())
        self.assertNotIn('telegram',T.unpack(T.plain_copy(old)))
        self.save()
        data=T.serial(N.settings())
        for changed in (dict(via=[]),dict(via=[N.DIRECT]),dict(watch=[2]),dict(box='fake'),dict(chat='')):
            bad=dict(data,telegram=dict(self.item,**changed))
            doc=json.loads(T.plain_copy(data))
            doc.pop('sha256')
            doc.update(bad)
            doc['sha256']=T.snapshot_hash(doc)
            with self.assertRaises(P.PairError):T.unpack(json.dumps(doc))
        st=N.settings()
        st['nodes']['3']['ip']='8.8.4.5'
        N.save(st)
        with self.assertRaises(P.PairError):
            lab.request('settings_plan',format='json',archive=T.plain_copy(data),selection=dict(lab.lab.choice(),telegram=True))
        T.telegram_removed(st,{'1','3'})
        self.assertFalse(st['telegram']['enabled'])
        self.assertEqual(st['telegram']['watch'],[])
        self.assertEqual(st['telegram']['via'],[4])
    def test_migration(self):
        self.save()
        vault=self.root/'telegram-vault.key'
        old=vault.read_bytes()
        args=dict(phrase=secrets.token_urlsafe(20))
        params=dict(args,archive=lab.request('export',**args)['archive'])
        lab.request('settings_reset',confirm='ОЧИСТИТЬ')
        self.assertNotIn('telegram',N.settings())
        vault.rename(self.root/'previous.key')
        key=lab.lab.key()
        self.files[0]=dict(zip(T.FILES,[f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {key}\n',
                                         '[]',key,lab.lab.public(key),lab.lab.key()]))
        def write(data):self.files[0]=copy.deepcopy(data)
        with patch.object(T,'write_files',write),patch.object(P,'candidates',return_value=list(range(1,221))),patch.object(I,'set_port'):
            preview=lab.request('preview',**params)
            self.assertTrue(preview['telegram'])
            self.assertNotIn(self.token,json.dumps(preview))
            self.assertFalse(vault.exists())
            lab.request('restore',**params,confirm=P.gateway(),token=preview['token'],clients=[preview['profiles'][0]['id']])
        self.assertNotEqual(old,vault.read_bytes())
        self.assertEqual(T.open_telegram(N.settings()),dict(self.item,enabled=False))
        self.assertFalse(self.posts)
    def test_remove_last_transport_and_restore_disabled(self):
        self.save(via=[4])
        lab.request('remove',id=4,confirm='IL-04')
        current=N.settings()
        self.assertNotIn('4',current['nodes'])
        self.assertEqual(T.open_telegram(current),dict(self.item,enabled=False,via=[]))
        copied=T.unpack(T.plain_copy(T.serial(current)))
        self.assertEqual(copied['telegram']['via'],[])
        self.assertFalse(copied['telegram']['enabled'])
        for t in (0,30,60,90):self.advance(t,n1=False)
        self.assertFalse(self.posts)
    def test_automatic_and_selective_are_independent(self):
        self.save(via=None,watch=[3])
        for t in (0,30,60,90):self.advance(t,n1=False,n3=False,n4=False)
        self.assertEqual(len(self.posts),1)
        self.assertEqual(self.posts[0][0],1)
        self.assertIn('CZ-03',self.posts[0][1])
        self.assertNotIn('IL-01',self.posts[0][1])
        self.assertNotIn('IL-04',self.posts[0][1])
    def test_pause_and_restore_with_keenetic_and_theme(self):
        row=N.client_rows(N.settings())[0]
        ref=row['ref']
        access=dict(url='https://router.example.org:8443',token=secrets.token_urlsafe(23))
        st=N.settings()
        T.store_keenetic(st,ref,**access)
        N.save(st)
        self.save()
        params=dict(format='json',archive=lab.request('export',format='json',theme='dark')['archive'])
        self.save(token='',enabled=False)
        st=N.settings()
        st.pop('keenetic')
        N.save(st)
        selection=dict(lab.lab.choice(),telegram=True,theme=True,keenetic=[ref])
        plan=lab.request('settings_plan',**params,selection=selection)
        self.assertNotIn(access['token'],json.dumps(plan))
        self.assertNotIn(self.token,json.dumps(plan))
        with patch.object(N,'apply',side_effect=AssertionError('routing changed')):
            result=lab.request('settings_restore',**params,selection=selection,token=plan['token'],confirm=True)
        self.assertEqual(result['theme'],'dark')
        self.assertEqual(T.open_keenetic(N.settings(),ref),access)
        self.assertEqual(T.open_telegram(N.settings()),dict(self.item,enabled=False))
        self.assertFalse(self.posts)

if __name__=='__main__':unittest.main(verbosity=2)
