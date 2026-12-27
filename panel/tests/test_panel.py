import sys, os, tempfile, secrets, time, base64, io
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N, control as C
from unittest.mock import patch
os.environ['MP_IP']='192.0.2.10'
import web as W

def stored_sessions():
    with W.session_store() as con:
        return [dict(s) for s in con.execute('SELECT * FROM sessions')] if con is not None else []

def test_sessions():
    with tempfile.TemporaryDirectory() as tmp, patch.object(W,'DB',Path(tmp)), \
            patch.object(W,'sessions',{}),patch.object(W,'failures',{}),patch.object(W,'time') as clock, \
            patch.object(W.ingress,'site_name',return_value='panel.example.org'),patch.object(W,'send_control') as rpc:
        start=int(time.time())
        clock.time.return_value=start
        pw=secrets.token_urlsafe(22)
        first,second,third=(W.app.test_client() for _ in range(3))
        host='https://panel.example.org'
        path=W.DB/'sessions.sqlite3'
        def call(client,op,origin=host,ip='192.0.2.23',ua='Mozilla/5.0 (Macintosh) Firefox/145',**data):
            route=op if op in ('login','logout') else 'manage'
            if route=='manage':data.update(op=op,rev=1)
            return client.post('/api/'+route,base_url=origin,json=data,
                headers={'Origin':origin,'X-MP':'1','X-Real-IP':ip,'User-Agent':ua})
        def login(client,remember=True,**options):
            return call(client,'login',username='admin',password=pw,remember=remember,**options)
        def check(client,origin=host):
            return call(client,'session_check',origin=origin).status_code
        W.set_password(pw)
        assert not path.exists() and check(first)==401 and not path.exists()
        for bad in (None,1,0,'yes',[],{}):assert login(first,bad).status_code==400
        r=login(first)
        cookie=r.headers['Set-Cookie']
        raw=cookie.split(';')[0].split('=',1)[1]
        assert all(part in cookie for part in ('Max-Age=604800','Secure','HttpOnly','SameSite=Strict','Path=/'))
        assert path.stat().st_mode&0o777==0o600 and raw.encode() not in path.read_bytes()
        assert pw.encode() not in path.read_bytes() and W.read()['hash'].encode() not in path.read_bytes()
        # On reopening the login page WebKit can send Origin: null despite
        # the cookie. Preserve the server check and fix the request policy.
        script=(W.STATIC/'studio.js').read_text()
        resume=script[script.index('async function resume()'):script.index('function show()')]
        assert "referrerPolicy:'strict-origin'" in resume and "op:'session_resume'" in resume
        for origin in ('null','https://other.example.org'):
            assert first.post('/api/manage',base_url=host,json=dict(op='session_resume'),
                              headers={'Origin':origin,'X-MP':'1'}).status_code==403
        for address in ('198.51.100.1','2001:db8::1','192.0.2.23'):
            reply=call(first,'session_resume',ip=address)
            assert reply.status_code==200 and 'Set-Cookie' not in reply.headers
            assert reply.headers['X-MP-Session-TTL']=='604800' and stored_sessions()[0]['ip']==address
        assert login(second,False,ip='192.0.2.24',ua='(iPhone) Version/18 Safari/604.1').status_code==200
        assert 'Max-Age' not in login(third,False,origin=W.ORIGIN).headers['Set-Cookie']
        W.sessions.clear()
        assert not W.init('1234567890') and check(first)==check(second)==200
        other=W.app.test_client(use_cookies=False)
        for duplicate,origin in [(False,W.ORIGIN),(True,host)]:
            header=cookie.split(';')[0]
            if duplicate:header+='; '+header
            assert other.get('/private/admin.js',base_url=origin,headers={'Cookie':header}).status_code==401
        def listing():
            reply=call(first,'session_list')
            assert 'no-store' in reply.headers['Cache-Control']
            assert raw.encode() not in reply.data and W.digest(host[8:]+'|'+raw).encode() not in reply.data
            return reply.json['sessions']
        rows=listing()
        assert len(rows)==3 and [s['current'] for s in rows]==[True,False,False]
        assert rows[0]['device']=='Firefox · macOS' and rows[0]['remember'] and rows[0]['expires']==start+604800
        phone=next(s for s in rows if s['ip']=='192.0.2.24')
        assert phone['device']=='Safari · iPhone' and phone['expires']==start+1200
        for ref in (rows[0]['ref'],None,1,'',False,['x'],'others',raw):
            assert call(first,'session_end',ref=ref).status_code==400
        assert call(first,'session_end_others',ref=phone['ref']).status_code==400
        assert call(second,'session_list',background=False).status_code==400
        assert call(first,'session_end',ref=phone['ref']).status_code==200
        assert check(first)==check(third,W.ORIGIN)==200 and check(second)==401
        assert len(listing())==2
        assert call(first,'session_end_others').status_code==200 and check(third,W.ORIGIN)==401
        assert len(listing())==1 and check(first)==200
        assert check(second)==401 and call(second,'session_end_others').status_code==401
        rpc.assert_not_called()
        assert 'Max-Age' not in login(second,False).headers['Set-Cookie']
        clock.time.return_value=start+1199
        with patch.object(W,'send_control',return_value={'newer':False}):
            assert call(second,'update_check').status_code==200
        assert check(second)==200 and call(second,'session_list',background=True).json['sessions'][0]['seen']==start
        clock.time.return_value=start+1200
        assert check(second)==401 and check(first)==200 and len(listing())==1
        assert login(second,False).status_code==200
        for i in range(600,28800,600):
            clock.time.return_value=start+1200+i
            assert call(second,'session_list').status_code==200
        clock.time.return_value=start+1200+28800
        assert check(second)==401 and check(first)==200
        clock.time.return_value=start+604799
        assert listing()[0]['expires']==start+604800 and check(first)==200
        clock.time.return_value=start+604800
        assert check(first)==401
        assert login(first).status_code==200 and login(second).status_code==200
        clock.time.return_value+=3600
        new=secrets.token_urlsafe(20)
        changed=call(first,'login',action='change_password',current=pw,password=new,confirm=new)
        assert 'Max-Age=601200' in changed.headers['Set-Cookie'] and check(second)==401
        assert check(first)==200 and len(stored_sessions())==1 and listing()[0]['remember']
        pw=new
        old=path.read_bytes()
        W.set_password(pw)  # Same password, new salt, including after an offline reset.
        path.write_bytes(old)
        assert check(first)==401 and login(first).status_code==200
        assert call(first,'logout').status_code==200 and check(first)==401 and not stored_sessions()
        assert W.init('1234567890',True)
        setup=call(first,'login',username='admin',password='1234567890',remember=True)
        assert setup.json['change_required'] and 'Max-Age' not in setup.headers['Set-Cookie']
        assert check(first)==401 and not stored_sessions()
        assert call(first,'login',action='change',password=pw,confirm=pw,remember=True).status_code==200
        assert listing()[0]['remember']
        print('PASS seven-day sessions, startup, expiry, revocation, scopes, cookies, password reset and rotation')
        # A damaged session store must never grant access, alter credentials or
        # prevent a verified password login and the local update health check.
        auth=(W.DB/'auth.json').read_bytes()
        path.write_bytes(b'invalid database')
        assert check(first)==401
        assert first.get('/private/admin.html',base_url='http://127.0.0.1:18787',
                         environ_base={'REMOTE_ADDR':'127.0.0.1'}).status_code==401
        assert call(second,'login',username='admin',password='wrong'*4,remember=True).status_code==401
        fallback=login(second)
        assert fallback.status_code==200 and fallback.headers['X-MP-Session-Temporary']=='1'
        assert 'Max-Age' not in fallback.headers['Set-Cookie'] and check(second)==200
        assert call(second,'session_end_others').status_code==503
        assert (W.DB/'auth.json').read_bytes()==auth and call(second,'logout').status_code==200
        assert check(second)==401
        path.unlink()
        assert login(third).status_code==200 and len(stored_sessions())==1 and check(first)==401
        # Login must not bounce between the public and private pages if
        # records can be read but SQLite refuses to commit an update.
        import sqlite3
        connect=sqlite3.connect
        def readonly(*args,**kw):
            db=connect(*args,**kw)
            db.execute('PRAGMA query_only=ON')
            return db
        with patch.object(sqlite3,'connect',readonly):
            assert check(third)==200 and call(third,'session_resume').status_code==401
            assert third.get('/private/admin.html',base_url=host).status_code==401
            assert call(third,'logout').status_code==503
            assert login(second).headers['X-MP-Session-Temporary']=='1'
            assert call(second,'session_resume').status_code==200
        assert call(third,'session_resume').status_code==200
        assert call(third,'session_end_others').status_code==200
        assert check(second)==401 and check(third)==200
        path.chmod(0o644)
        assert check(third)==401 and login(second).headers['X-MP-Session-Temporary']=='1'
        assert (W.DB/'auth.json').read_bytes()==auth
        rpc.assert_not_called()
        print('PASS unavailable storage, short session with explicit warning, local health and recovery')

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
        assert 'Set-Cookie' not in reply.headers and len(stored_sessions())==3
        reply=post(one,change)
        assert reply.status_code==200 and reply.json==dict(ok=True,change_required=False)
        cookie=reply.headers['Set-Cookie']
        assert previous not in cookie and all(k in cookie for k in ('Secure','HttpOnly','SameSite=Strict'))
        assert len(stored_sessions())==1 and status(one)==200 and status(two)==status(other,W.ORIGIN)==401
        stale=W.app.test_client(use_cookies=False)
        assert stale.get('/private/admin.js',base_url=domain,headers={'Cookie':previous}).status_code==401
        assert post(two,dict(change,current=new)).status_code==401
        assert sign(two,old).status_code==401 and sign(two,new).status_code==200
        assert W.panel_theme()=='dark' and auth.stat().st_mode & 0o777==0o600
        assert old.encode() not in auth.read_bytes() and new.encode() not in auth.read_bytes()
        assert not W.failures and not W.read()['must_change']
        with W.session_store() as con:
            con.execute('UPDATE sessions SET seen=? WHERE sid=?',(time.time()-1201,W.digest(domain[8:]+'|'+cookie.split(';')[0].split('=',1)[1])))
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
        assert sorted(replies)==[200,401] and len(stored_sessions())==1
        assert [status(c) for c in clients]==replies
        assert W.ph.verify(W.read()['hash'],values[replies.index(200)])
        rpc.assert_not_called()
    print('PASS password change, session rotation and revocation, write failure, expiry, throttling and concurrent submissions')

def test_amnezia_admin():
    with tempfile.TemporaryDirectory() as tmp,patch.object(W,'DB',Path(tmp)), \
         patch.object(W,'_admin_failures',[]),patch.object(W,'failures',{}):
        client=W.app.test_client()
        password=secrets.token_urlsafe(23)
        secret=secrets.token_urlsafe(24)
        W.set_password(password)
        def post(endpoint,data):
            return client.post('/api/'+endpoint,base_url=W.ORIGIN,json=data,headers={'Origin':W.ORIGIN,'X-MP':'1'})
        q=dict(op='amnezia_admin',rev=1,password=password,expectedIP=os.environ['MP_IP'],
               user='root',port=22,kind='password',credential=secret)
        assert post('transfer',q).status_code==401
        assert post('login',dict(username='admin',password=password)).status_code==200
        def verified(packet):
            assert packet=={k:v for k,v in q.items() if k!='password'}
            return W.jsonify(hostName=packet['expectedIP']),200
        with patch.object(W,'send_control',side_effect=verified) as send:
            assert post('manage',q).status_code==403
            assert post('transfer',dict(q,password='')).status_code==403
            assert post('transfer',dict(q,password='incorrect-password')).status_code==403
            for extra in (dict(host='other'),dict(credential=password),dict(expectedIP='192.0.2.5'),dict(via='auto')):
                assert post('transfer',dict(q,**extra)).status_code==400
            send.assert_not_called()
            result=post('transfer',q)
            assert result.status_code==200 and 'no-store' in result.headers['Cache-Control']
            assert not W._admin_failures and 'credential' not in send.call_args.args[0]
            assert secret.encode() not in result.data and password.encode() not in result.data
            send.reset_mock()
            for _ in range(5):assert post('transfer',dict(q,password=secret)).status_code==403
            limited=post('transfer',q)
            assert limited.status_code==429 and 'пять минут' in limited.get_json()['error']
            send.assert_not_called()
            W._admin_failures.clear()
            def revoke(packet):
                with W.session_store() as con:con.execute('DELETE FROM sessions')
                return verified(packet)
            send.side_effect=revoke
            assert post('transfer',q).status_code==401
        assert not any(secret.encode() in p.read_bytes() for p in W.DB.iterdir() if p.is_file())
    print('PASS повторная авторизация Amnezia, лимит попыток, отзыв сеанса во время проверки и очистка данных')

def test_country_flags():
    import re
    import xml.etree.ElementTree as ET
    static=Path(__file__).resolve().parents[1]/'static'
    script=(static/'admin.js').read_text()
    codes=re.search(r"const codes = \('([A-Z ]+)'",script)[1].split()
    # The private page must carry a self-contained, font-independent image
    # for every country, including the native Windows emoji fallback case.
    sprite=(static/'admin.html').read_text().split('<defs>',1)[1].split('</defs>',1)[0]
    symbols=[s for s in ET.fromstring('<defs>'+sprite+'</defs>') if s.get('id','').startswith('mpl-flag-')]
    assert sorted(s.get('id')[9:] for s in symbols)==sorted(codes)
    assert len(set(codes))==249 and 'NL' in codes
    assert '0x1f1e6' not in script.lower() and "icon('flag-'+node.code" in script
    for symbol in symbols:
        assert symbol.tag=='symbol' and symbol.get('viewBox') and len(symbol)
        for part in symbol.iter():
            assert part.tag in {'symbol','g','path','circle','ellipse'}
            assert all(not attr.lower().startswith('on') and 'href' not in attr and 'url(' not in value
                       for attr,value in part.items())
    print('PASS local SVG flags for all country codes')

def main():
    test_amnezia_admin()
    test_country_flags()
    test_sessions()
    test_password_change()
    st=N.server_routes({'nodes':{'0':{},'1':{}},'default':'IL','active':{'IL':0,'CZ':1},'rules':{'IL':'IL','WORK':'IL','CZ':'CZ'}})
    for name,c in [('Клиент','IL'),('IL-Юля','IL'),('cZ-one','CZ'),('ZZ-three','IL'),('IL-','IL'),('CZ-client-2','CZ'),('WORK-Фёдор','IL'),('CZ','IL'),
                   ('Office-Router','IL'),('Office Router','IL'),('Дом-Роутер','IL'),('CZ-','IL'),('  ',None)]:
        assert N.classify(name,st)=={'IL':'0','CZ':'1',None:None}[c]
    st['default']=None
    assert N.classify('Test',st) is None and N.classify('Office-Router',st) is None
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
        def probe(**headers):
            return second.get('/private/admin.html',base_url='http://127.0.0.1:18787',
                              environ_base={'REMOTE_ADDR':'127.0.0.1'},headers=headers)
        def ready():return probe().status_code
        stored=W.read()
        assert ready()==401
        active=W.ingress.RUNNING_VERSION
        assert active and active==C.run(dict(op='update_status'))['version']==probe().headers['X-MyProxy-Version']
        with patch.object(C.U,'current',return_value='v99.99.99'):
            assert C.run(dict(op='update_status'))['version']==active
            assert probe().headers['X-MyProxy-Version']==active
        assert 'X-MyProxy-Version' not in probe(**{'X-Real-IP':'192.0.2.13'}).headers
        assert 'X-MyProxy-Version' not in second.get('/private/admin.html',base_url=W.ORIGIN).headers
        with patch.object(W.ingress,'RUNNING_VERSION',None):
            assert ready()==503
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
            assert api('manage',op='client_add',name='test',admin=True).status_code==403
            assert api('manage',op='client_add',name='test',credential='dummy').status_code==403
            send.assert_not_called()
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
        # Test the web boundary including send_control. Only the local controller socket is synthetic.
        with patch.object(W.socket,'socket') as sock:
            channel=sock.return_value.__enter__.return_value
            for endpoint,request in [('manage',dict(op='invite',host='192.0.2.1',name='Test',code='')),
                                     ('transfer',dict(op='transport_invite',id=1,mode='reverse4',password=pw))]:
                channel.makefile.return_value=io.BytesIO(b'{"error":"update first","installer":"missing"}\n')
                response=api(endpoint,rev=1,**request)
                assert response.status_code==400 and response.json==dict(error='update first',installer='missing')
                assert pw.encode() not in channel.sendall.call_args.args[0]
        with patch.object(W,'send_control',return_value=dict(ok=True)) as update:
            assert api('manage',op='update_install',rev=1,url='elsewhere').status_code==400
            assert not update.called
            assert api('manage',op='installer_check',rev=1,kind='exit',url='elsewhere').status_code==400
            assert api('manage',op='installer_check',rev=1,kind='other').status_code==400
            assert not update.called
            for kind in ('exit','ipv6'):
                assert api('manage',op='installer_check',rev=1,kind=kind).status_code==200
                assert update.call_args.args[0]==dict(op='installer_check',rev=1,kind=kind)
            assert api('manage',op='update_check',rev=1,url='elsewhere').status_code==400
            assert api('manage',op='update_check',rev=1,refresh='yes').status_code==400
            assert api('manage',op='update_check',rev=1,refresh=True).status_code==200
            assert update.call_args.args[0]==dict(op='update_check',rev=1,refresh=True)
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
            for action in ('ssh_store','ssh_test','ssh_forget','ssh_move','ssh_repair','channel_add'):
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
            with W.session_store() as con:con.execute('UPDATE sessions SET seen=?',(last,))
            assert api('manage',op='server_status',rev=1).status_code==200
            assert api('manage',op='server_status',rev=1,includeClients=True).status_code==200
            assert api('manage',op='state',rev=1,background=True).status_code==200
            assert stored_sessions() and all(s['seen']==last for s in stored_sessions())
            assert api('manage',op='state',rev=1).status_code==200
            assert any(s['seen']>last for s in stored_sessions())
        print('PASS автоматическое обновление требует входа и не продлевает сеанс')
        configured=(W.DB/'auth.json').read_bytes()
        assert not W.init(other) and change().status_code==401
        assert (W.DB/'auth.json').read_bytes()==configured
        with W.session_store() as con:con.execute('UPDATE sessions SET seen=?',(time.time()-1201,))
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
