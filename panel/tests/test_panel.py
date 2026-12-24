import sys, os, tempfile, secrets, time, base64
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N, control as C
from unittest.mock import patch
os.environ['MP_IP']='192.0.2.10'
import web as W

def test_password_change():
    with tempfile.TemporaryDirectory() as tmp, patch.object(W,'DB',Path(tmp)), \
            patch.object(W,'sessions',{}), patch.object(W,'failures',{}), \
            patch.object(W.ingress,'site_name',return_value='panel.example.org'), \
            patch.object(W,'send_control') as rpc:
        domain='https://panel.example.org'
        one,two,other=(W.app.test_client() for _ in range(3))
        def post(client,body,host=domain,origin=None):
            return client.post('/api/login',base_url=host,json=body,
                               headers={'Origin':origin or host,'X-MP':'1','Sec-Fetch-Site':'same-origin'})
        def sign(client,secret,host=domain):
            return post(client,dict(username='admin',password=secret),host)
        def status(client,host=domain):
            return client.get('/private/admin.js',base_url=host).status_code
        old=secrets.token_urlsafe(20)
        new=' '+secrets.token_urlsafe(22)+' Ж! '
        change=dict(action='change_password',current=old,password=new,confirm=new)
        assert W.init('1234567890') and sign(one,'1234567890').json['change_required']
        assert post(one,change).status_code==401 and W.read()['must_change']
        W.set_password(old)
        W.write_theme('dark')
        assert post(one,change).status_code==401
        login=sign(one,old)
        previous=login.headers['Set-Cookie'].split(';')[0]
        assert sign(two,old).status_code==sign(other,old,W.ORIGIN).status_code==200
        auth=W.DB/'auth.json'
        before=auth.read_bytes()
        assert post(one,change,origin='https://other.example').status_code==403
        assert post(one,dict(action='change',password=new,confirm=new)).status_code==401
        for body in [dict(change,extra=0),{k:v for k,v in change.items() if k!='current'},
                     dict(change,current='wrong-password-test'),dict(change,confirm=''),
                     dict(change,current=None),dict(change,password=[],confirm=[])]:
            assert post(one,body).status_code==400
        for value in [old,'x'*14,'x'*193,' '*15]:
            assert post(one,dict(change,password=value,confirm=value)).status_code==400
        with patch.object(Path,'replace',side_effect=OSError('private path')):
            reply=post(one,change)
            assert reply.status_code==503 and b'private path' not in reply.data
        assert auth.read_bytes()==before and status(one)==status(two)==status(other,W.ORIGIN)==200
        assert 'Set-Cookie' not in reply.headers and len(W.sessions)==3
        reply=post(one,change)
        assert reply.status_code==200 and reply.json==dict(ok=True,change_required=False)
        cookie=reply.headers['Set-Cookie']
        assert previous not in cookie and all(k in cookie for k in ('Secure','HttpOnly','SameSite=Strict'))
        assert len(W.sessions)==1 and status(one)==200 and status(two)==status(other,W.ORIGIN)==401
        stale=W.app.test_client(use_cookies=False)
        assert stale.get('/private/admin.js',base_url=domain,headers={'Cookie':previous}).status_code==401
        assert post(two,dict(change,current=new)).status_code==401
        assert sign(two,old).status_code==401 and sign(two,new).status_code==200
        assert W.panel_theme()=='dark' and auth.stat().st_mode & 0o777==0o600
        assert old.encode() not in auth.read_bytes() and new.encode() not in auth.read_bytes()
        assert not W.failures and not W.read()['must_change']
        expired=W.sessions[W.digest(domain[8:]+'|'+cookie.split(';')[0].split('=',1)[1])]
        expired['seen']=time.time()-1201
        assert post(one,dict(change,current=new,password=old,confirm=old)).status_code==401
        for _ in range(6):assert post(two,change).status_code==400
        assert post(two,dict(change,current=new,password=old,confirm=old)).status_code==429
        assert W.ph.verify(W.read()['hash'],new) and status(two)==200

        # Two browsers submit different replacements for the same password.
        W.failures.clear()
        assert sign(one,new).status_code==200
        start=Barrier(2)
        def submit(client,value):
            start.wait(timeout=5)
            return post(client,dict(change,current=new,password=value,confirm=value)).status_code
        clients=(one,two)
        values=(secrets.token_hex(12)[:15],secrets.token_hex(96))
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies=list(pool.map(submit,clients,values))
        assert sorted(replies)==[200,401] and len(W.sessions)==1
        assert [status(c) for c in clients]==replies
        assert W.ph.verify(W.read()['hash'],values[replies.index(200)])
        rpc.assert_not_called()
    print('PASS password change, session rotation and revocation, write failure, expiry, throttling and concurrent submissions')

def main():
    test_password_change()
    st=N.server_routes({'nodes':{'0':{},'1':{}},'default':'IL','active':{'IL':0,'CZ':1},'rules':{'IL':'IL','WORK':'IL','CZ':'CZ'}})
    for name,c in [('Клиент','IL'),('IL-Юля','IL'),('cZ-one','CZ'),('ZZ-three','IL'),('IL-','IL'),('CZ-client-2','CZ'),('WORK-Фёдор','IL'),('CZ','IL'),
                   ('Office-Router','IL'),('Office Router','IL'),('Дом-Роутер','IL'),('CZ-','IL'),('  ',None)]:
        assert N.classify(name,st)=={'IL':'0','CZ':'1',None:None}[c]
    st['default']=None
    assert N.classify('Alex',st) is None and N.classify('Office-Router',st) is None
    assert N.classify('IL-Олег',st)=='0'
    for addr in ['10.0.0.4','127.0.0.1','::1','169.254.169.254','::ffff:127.0.0.1','something','ff02::1','fe80::12','224.0.0.1','192.168.1.1']:
        try: C.netparse(addr,{'nodes':{}})
        except C.Reject: pass
        else: raise AssertionError('private IP')
    with tempfile.TemporaryDirectory() as tmp:
        W.DB=Path(tmp)
        initial=str(1_000_000_000+secrets.randbelow(9_000_000_000))
        other=('1' if initial[0]!='1' else '2')+initial[1:]
        pw=secrets.token_urlsafe(24)
        assert W.init(initial)
        assert W.read()['must_change'] and W.read()['hash'].startswith('$argon2id$')
        assert (W.DB/'auth.json').stat().st_mode & 0o777 == 0o600
        assert initial not in (W.DB/'auth.json').read_text()
        # Simulate an interrupted install and a fresh invocation. The prior
        # temporary password must stop working, including after its expiry.
        saved=W.read()
        assert W.init(other) and W.read()['must_change'] is True
        assert W.ph.verify(W.read()['hash'],other)
        assert W.read()['hash']!=saved['hash']
        W.store(dict(W.read(),until=1))
        assert W.init(initial) and W.read()['until']>time.time()+86390
        assert W.ph.verify(W.read()['hash'],initial)
        for ambiguous in [None,1,'true']:
            W.store(dict(saved,must_change=ambiguous))
            assert not W.init(other)
        W.store(dict(enrollment='old',secret='old'))
        assert W.init(initial) and not {'secret','enrollment'}.intersection(W.read())
        client=W.app.test_client()
        second=W.app.test_client()
        def api(path,who=client,**data):
            return who.post('/api/'+path,base_url=W.ORIGIN,json=data,headers={'Origin':W.ORIGIN,'X-MP':'1'})
        def private(who=client):
            return who.get('/private/admin.js',base_url=W.ORIGIN).status_code
        def page(who=client):
            return who.get('/private/admin.html',base_url=W.ORIGIN,headers={'Accept':'text/html,application/xhtml+xml'})
        def sign(password=initial,who=client):
            return api('login',who,username='admin',password=password)
        def change(password=pw,who=client):
            return api('login',who,action='change',password=password,confirm=password)
        # При обновлении curl обращается к веб-службе напрямую, без nginx и сеанса.
        def ready():
            return second.get('/private/admin.html',base_url='http://127.0.0.1:18787',
                              environ_base={'REMOTE_ADDR':'127.0.0.1'}).status_code
        stored=W.read()
        assert ready()==401
        for bad in (None,{},dict(stored,hash='bad'),dict(stored,until=None)):
            with patch.object(W,'read',return_value=bad):
                assert ready()==503 and sign().status_code==503
                assert private()==401 and page().status_code==302
        with patch.object(W,'read',side_effect=PermissionError('secret-path')):
            assert ready()==503 and b'secret-path' not in sign().data
        with patch.object(W,'ph') as verifier:
            verifier.verify.side_effect=W.VerificationError('secret-error')
            failure=sign()
            assert failure.status_code==503 and b'secret-error' not in failure.data
        assert not W.sessions and not W.failures and W.read()==stored
        print('PASS проверка учётной записи при запуске, ошибки чтения и проверки пароля без сброса доступа')
        assert api('manage',op='state').status_code==401 and private()==401
        assert api('manage',op='set_theme',theme='dark').status_code==401
        assert api('manage',op='server_status').status_code==401
        assert api('manage',op='server_status',rev=1,includeClients=True).status_code==401
        assert page().status_code==302 and page().location=='/#login' and 'no-store' in page().headers['Cache-Control']
        assert client.get('/private/admin.html',base_url=W.ORIGIN,headers={'Accept':'*/*'}).status_code==401
        assert client.get('/private/admin.html',base_url=W.ORIGIN,headers={'Sec-Fetch-Mode':'navigate'}).location=='/#login'
        for op in ('update_check','update_install','update_status'):
            assert api('manage',op=op,rev=1).status_code==401
        assert api('transfer',op='export').status_code==401
        settings=('settings_reset','settings_preview','settings_plan','settings_restore','clients_preview','clients_restore')
        for op in settings+('addresses','client_delete','client_prepare'):assert api('transfer',op=op).status_code==401
        packet=dict(pub=base64.b64encode(bytes(range(32))).decode(),token='T'*32,id='a'*20,used=[])
        assert api('enroll',**packet).status_code==403
        with patch.object(W,'send_control',return_value=dict(ok=True)) as send:
            resp=client.post('/api/enroll',base_url=W.ORIGIN,json=packet,headers={'X-MP-Enroll':'1','X-Real-IP':'192.0.2.5'})
            assert resp.status_code==200 and send.call_args.args[0]['from']=='192.0.2.5'
            assert client.post('/api/enroll',base_url=W.ORIGIN,json=dict(packet,op='restore'),headers={'X-MP-Enroll':'1'}).status_code==403
        assert client.post('/api/login',json={}).status_code==403
        assert api('login',ticket='old',show=True).status_code==401
        assert change().status_code==401
        assert api('login',username='user',password=initial).status_code==401
        assert sign(other).status_code==401
        first=sign()
        assert first.status_code==200 and first.json['change_required'] is True
        cookie=first.headers['Set-Cookie']
        assert all(x in cookie for x in ('Secure','HttpOnly','SameSite=Strict','__Host-mp='))
        assert private()==401 and api('manage',op='state').status_code==401
        assert api('manage',op='set_theme',theme='dark').status_code==401
        assert client.get('/private/admin.html',base_url=W.ORIGIN).status_code==401
        assert change(initial).status_code==400
        assert change(' '*16).status_code==400
        assert api('login',action='change',password=pw,confirm='').status_code==400
        assert private()==401 and W.read()['must_change']
        assert sign(who=second).json['change_required']
        with patch.object(W,'set_password',side_effect=OSError('secret-path')):
            failure=change()
            assert failure.status_code==503 and b'secret-path' not in failure.data and W.read()==stored
        result=change()
        assert result.status_code==200 and result.json['change_required'] is False
        assert result.headers['Set-Cookie']!=cookie
        assert private()==200 and page().status_code==200 and private(second)==401 and change(who=second).status_code==401
        with patch.object(W,'send_control') as rpc:
            profile=W.DB/'admin-profile.json'
            auth=(W.DB/'auth.json').read_bytes()
            assert not profile.exists() and b'data-theme="system"' in page().data
            assert 'no-store' in page().headers['Cache-Control']
            assert api('manage',op='set_theme',theme='dark',rev=5).json=={'theme':'dark'}
            assert profile.stat().st_mode & 0o777==0o600
            assert sign(pw,second).status_code==200 and b'data-theme="dark"' in page(second).data
            for invalid in ('auto','',None,True,1,[],{},'dark" onclick="'):
                assert api('manage',op='set_theme',theme=invalid).status_code==400
            assert api('manage',op='set_theme').status_code==400
            assert api('manage',op='set_theme',theme='light',user='other').status_code==400
            with patch.object(Path,'replace',side_effect=OSError):
                assert api('manage',op='set_theme',theme='light').status_code==503
            assert b'data-theme="dark"' in page().data
            assert api('manage',second,op='set_theme',theme='light').status_code==200
            assert api('logout',second).status_code==200 and private(second)==401
            assert b'data-theme="light"' in page().data
            assert api('manage',op='set_theme',theme='system').status_code==200
            assert b'data-theme="system"' in page().data
            for broken in ('{','[]','{"theme":"bad"}'):
                profile.write_text(broken)
                assert b'data-theme="system"' in page().data
            assert api('manage',op='set_theme',theme='dark').status_code==200
            assert (W.DB/'auth.json').read_bytes()==auth
            rpc.assert_not_called()
        print('PASS тема профиля, второй сеанс, отказ записи и безопасный возврат к автоматическому режиму')
        with patch.object(W,'send_control',return_value=dict(ok=True)) as send:
            for op in ('client_delete','client_prepare','addresses'):
                assert api('manage',op=op).status_code==403 and api('transfer',op=op).status_code==403
                assert api('transfer',op=op,password=pw).status_code==200 and 'password' not in send.call_args.args[0]
            for op in ('client_add','client_rename','client_pause','client_resume','client_rotate','server_switch'):
                assert api('manage',op=op).status_code==200
                assert api('manage',who=second,op=op).status_code==401
        with patch.object(W.ingress,'site_name',return_value='vpn.example.com'):
            def login_origin(host,origin):
                return client.post('/api/login',base_url=host,json={},headers={'X-MP':'1','Origin':origin}).status_code
            assert login_origin('https://vpn.example.com',W.ORIGIN)==403
            assert login_origin(W.ORIGIN,'https://vpn.example.com')==403
            assert login_origin('https://bad.example.com','https://bad.example.com')==403
            assert login_origin('https://vpn.example.com','https://vpn.example.com')==401
            W.failures.clear()
        assert not W.read()['must_change'] and 'until' not in W.read()
        with patch.object(W,'send_control',return_value=dict(ok=True)) as update:
            assert api('manage',op='update_install',rev=1,url='elsewhere').status_code==400
            assert not update.called
            assert api('manage',op='update_check',rev=1).status_code==200
            assert api('manage',op='update_install',rev=1,target='v1.2.1',token='test').status_code==200
            assert update.call_args.args[0]['target']=='v1.2.1'
        with patch.object(W,'send_control',return_value=dict(ok=True)) as send:
            assert api('manage',op='export').status_code==403
            assert api('transfer',op='export',password=pw,phrase=pw).status_code==403
            assert api('transfer',op='export',password='a'*22,phrase='b'*24).status_code==403
            assert not send.called
            assert api('transfer',op='export',password=pw,phrase='c'*23).status_code==200
            assert send.call_args.args[0]=={'op':'export','phrase':'c'*23,'theme':'dark'}
            send.reset_mock()
            assert api('transfer',op='export',password=pw).status_code==403
            assert api('transfer',op='export',password='z'*20,format='json').status_code==403
            assert api('transfer',op='export',password=pw,format='json',phrase='c'*23).status_code==400
            assert api('transfer',op='export',password=pw,format='bad').status_code==400
            assert not send.called
            assert api('transfer',op='export',password=pw,format='json',theme='light').status_code==200
            assert send.call_args.args[0]=={'op':'export','format':'json','theme':'dark'}
            assert api('transfer',op='clients_preview',password=pw,format='json',archive='{}').status_code==200
            assert 'password' not in send.call_args.args[0]
            for action in ('ssh_store','ssh_test','ssh_forget','ssh_move','channel_add'):
                assert api('manage',op=action,password=pw).status_code==403
                assert api('transfer',op=action,password='wrong'*4).status_code==403
                assert api('transfer',op=action,password=pw).status_code==200
                assert send.call_args.args[0]==dict(op=action)
            for op in settings:
                send.reset_mock()
                assert api('manage',op=op).status_code==403
                assert api('transfer',op=op,password='wrong'*4,confirm='ОЧИСТИТЬ',phrase='b'*24).status_code==403
                if op=='settings_reset':
                    assert api('transfer',op=op,password=pw).status_code==400
                    extra=dict(confirm='ОЧИСТИТЬ')
                else:
                    assert api('transfer',op=op,password=pw,phrase=pw).status_code==403
                    extra=dict(phrase='b'*24)
                assert not send.called
                assert api('transfer',op=op,password=pw,**extra).status_code==200
                assert 'password' not in send.call_args.args[0]
        with patch.object(W,'send_control') as send:
            def transfer(op,**extra):
                return api('transfer',op=op,password=pw,format='json',**extra)
            send.return_value=dict(theme='light')
            for op in ('preview','settings_preview','settings_plan','clients_restore'):
                assert transfer(op).status_code==200 and W.panel_theme()=='dark'
            send.return_value=dict(ok=True)
            assert transfer('restore',theme='light').status_code==200 and W.panel_theme()=='dark'
            send.return_value=(dict(error='Ошибка восстановления',theme='light'),400)
            assert transfer('restore').status_code==400 and W.panel_theme()=='dark'
            send.return_value=dict(ok=True,theme='light',themeOnly=True)
            sel=dict(servers=[],rules=[],default=False,theme=True)
            with patch.object(W,'write_theme',side_effect=OSError):
                assert transfer('settings_restore',selection=sel).status_code==503
                send.return_value=dict(clients=3,theme='light')
                partial=transfer('restore').json
                assert partial['clients']==3 and partial['themeWarning'] and 'theme' not in partial
            assert W.panel_theme()=='dark'
            send.return_value=dict(ok=True,theme='system',themeOnly=True)
            assert transfer('settings_restore',selection=sel).json['theme']=='system'
            assert b'data-theme="system"' in page().data
            send.return_value=dict(clients=3,theme='dark')
            assert api('transfer',op='restore',password=pw,phrase='c'*23).json['theme']=='dark'
            assert b'data-theme="dark"' in page().data and (W.DB/'auth.json').read_bytes()==auth
        print('PASS тема в обеих копиях, в профиле после восстановления и при сбое записи')
        with patch.object(W,'send_control',return_value=dict(ok=True)):
            last=time.time()-1190
            for session in W.sessions.values():session['seen']=last
            assert api('manage',op='server_status',rev=1).status_code==200
            assert api('manage',op='server_status',rev=1,includeClients=True).status_code==200
            assert api('manage',op='state',rev=1,background=True).status_code==200
            assert W.sessions and all(s['seen']==last for s in W.sessions.values())
            assert api('manage',op='state',rev=1).status_code==200
            assert any(s['seen']>last for s in W.sessions.values())
        print('PASS автоматическое обновление требует входа и не продлевает сеанс')
        configured=(W.DB/'auth.json').read_bytes()
        assert not W.init(other) and change().status_code==401
        assert (W.DB/'auth.json').read_bytes()==configured
        for session in W.sessions.values():session['seen']=time.time()-1201
        expired=api('manage',op='update_status',rev=1)
        assert expired.status_code==401 and expired.is_json and '__Host-mp-show-login=1' in expired.headers['Set-Cookie']
        assert page().location=='/#login' and private()==401
        assert sign(pw).status_code==200
        assert api('logout').status_code==200 and private()==401
        assert sign().status_code==401
        assert sign(pw).json['change_required'] is False and private()==200
        assert W.init(other,True) and private()==401 and sign(pw).status_code==401
        assert sign(other).json['change_required'] and private()==401
        assert W.init(initial) and change().status_code==401 and sign(other).status_code==401
        assert sign(initial).json['change_required']
        assert W.init(other) and sign(other).json['change_required']
        for session in W.sessions.values(): session['end']=time.time()-1
        assert change().status_code==401
        assert sign(other).json['change_required']
        assert api('logout').status_code==200 and change().status_code==401
        W.store(dict(W.read(),until=time.time()-1))
        assert sign(other).status_code==401
        W.store(dict(hash='old',secret='old'))
        try: W.init(initial)
        except SystemExit: pass
        else: raise AssertionError('Refuse silent replacement of configured legacy login')
        assert W.init(initial,True)
        session=sign(initial)
        assert session.json['change_required']
        before=W.read()
        for invalid in ('short',' '*15,'x'*193):
            try:W.set_password(invalid)
            except ValueError:pass
            else: raise AssertionError('invalid permanent password')
        assert W.read()==before
        personal=' '+secrets.token_urlsafe(20)+'! $Ж '
        W.set_password(personal)
        assert change().status_code==401 and sign(initial).status_code==401
        assert sign(personal).json['change_required'] is False and private()==200
        assert b'data-theme="dark"' in page().data
        assert not W.init(other) and W.ph.verify(W.read()['hash'],personal)
        W.failures.clear()
        for _ in range(6): assert api('login',username='user',password=initial).status_code==401
        assert sign().status_code==429
    print('PASS prefix selection, SSRF limits, fresh and interrupted setup, expired password renewal, personal password preservation, restricted session, required change, logout, reset, rate limits')
if __name__=='__main__': main()
