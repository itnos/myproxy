"""Single-worker WSGI service. No VPN privileges, no generic proxy/command endpoint."""
from flask import Flask, request, jsonify, send_from_directory, abort, redirect
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import hashlib, json, os, re, secrets, socket, threading, time
from pathlib import Path
import ingress
os.umask(0o077)
DB=Path('/var/lib/myproxy-panel')
STATIC=Path(__file__).resolve().parent/'static'
ORIGIN='https://'+os.environ['MP_IP']
SOCKET='/run/myproxy-control/manage.sock'
app=Flask('myproxy',static_folder=None)
app.config['MAX_CONTENT_LENGTH']=12*1024*1024
ph=PasswordHasher(time_cost=3,memory_cost=65536,parallelism=2)
guard=threading.Lock()
sessions={}; failures={}; admin='__Host-mp'
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def read():
    return json.loads((DB/'auth.json').read_text())
def store(s):
    tmp=DB/'.auth-next'
    tmp.write_text(json.dumps(s))
    tmp.chmod(0o600); tmp.replace(DB/'auth.json')
def init(initial,rotate=False):
    if (DB/'auth.json').exists() and not rotate:
        current=read()
        if current.get('version')==2 and 'hash' in current:
            # An interrupted installation can commit the hash before the
            # operator sees the password. Only renew an explicit first login.
            if current.get('must_change') is not True:return False
        elif 'enrollment' not in current or 'hash' in current:
            raise SystemExit('Доступ уже настроен в прежней версии. Для замены используйте пункт 4.')
    if not re.fullmatch('[0-9]{10}',initial): raise ValueError('initial password format')
    store(dict(version=2,hash=ph.hash(initial),must_change=True,until=int(time.time())+86400))
    sessions.clear()
    return True
def valid_password(password):
    return isinstance(password,str) and 15<=len(password)<=192 and bool(password.strip())
def set_password(password):
    if not valid_password(password):raise ValueError('invalid password length')
    db=dict(version=2,hash=ph.hash(password),must_change=False)
    store(db)
    sessions.clear()
    return db
def err(text='Нет доступа.',code=403):
    return jsonify(error=text),code
def login_id(): return digest(request.host+'|'+request.cookies.get(admin,''))
def authorized():
    now=time.time()
    sid=login_id()
    with guard:
        s=sessions.get(sid)
        if not s or s['end']<=now or s['seen']<=now-1200:
            sessions.pop(sid,None)
            return False
        if s['scope']!='admin': return False
        s['seen']=now
        return True
def issue_session(now,db):
    # A setup cookie can only authorize the password change, never a panel request.
    limited=db['must_change']
    sessions.pop(login_id(),None)
    sid=secrets.token_urlsafe(36)
    sessions[digest(request.host+'|'+sid)]=dict(scope='change' if limited else 'admin',seen=now,
                               end=min(db['until'],now+600) if limited else now+28800)
    res=jsonify(ok=True,change_required=limited)
    res.set_cookie(admin,sid,httponly=True,secure=True,samesite='Strict',path='/')
    return res
@app.before_request
def check():
    if request.method=='POST':
        if request.mimetype!='application/json':return err()
        if request.path=='/api/enroll':
            if request.headers.get('Origin') or request.cookies or request.headers.get('X-MP-Enroll')!='1':return err()
        else:
            origin=request.headers.get('Origin')
            if origin!='https://'+request.host or request.headers.get('X-MP')!='1':return err()
            if origin!=ORIGIN:
                try:
                    if request.host!=ingress.site_name():return err()
                except (OSError,ingress.Stop):return err()
        limit=app.config['MAX_CONTENT_LENGTH'] if request.path=='/api/transfer' else 12288
        if request.content_length is None or request.content_length>limit: abort(413)
@app.after_request
def headers(response):
    response.headers['Cache-Control']='private, no-store'
    return response
@app.get('/private/<asset>')
def private_asset(asset):
    if asset not in ('admin.js','admin.html'):return err(code=401)
    if not authorized():
        # Only a browser navigation should receive an HTML login page.
        # Keep HTTP 401 for script requests, old installers and health checks.
        if request.headers.get('Sec-Fetch-Mode')=='navigate' or 'text/html' in request.headers.get('Accept','').lower():
            return redirect('/#login',code=302)
        return err(code=401)
    return send_from_directory(str(STATIC),asset,conditional=False)
@app.post('/api/login')
def login():
    q=request.get_json(silent=True)
    if not isinstance(q,dict): return err()
    addr=request.headers.get('X-Real-IP','local')
    with guard:
        now=time.time()
        for key,s in list(sessions.items()):
            if s['end']<=now or s['seen']<=now-1200: del sessions[key]
        for key in list(failures):
            if failures[key][1]<=now: del failures[key]
        attempts=failures.get(addr,(0,now+300))
        if attempts[0]>=6 or sum(v[0] for v in failures.values())>=75:
            return err('Слишком много попыток. Подождите пять минут.',429)
        def failed():
            failures[addr]=(attempts[0]+1,attempts[1])
            return err('Проверьте логин и пароль. Временный пароль действует 24 часа.',401)
        db=read()
        if db.get('version')!=2: return err('Требуется обновить доступ.',503)
        action=q.get('action','login')
        password=q.get('password','')
        if action=='change':
            pending=sessions.get(login_id())
            if not db['must_change'] or not pending or pending['scope']!='change' or now>=db['until']:
                return err('Сеанс смены пароля завершён. Войдите снова.',401)
            if not valid_password(password):
                return err('Введите новый пароль длиной от 15 до 192 символов.',400)
            if password!=q.get('confirm'): return err('Пароли не совпадают.',400)
            db=set_password(password)
        elif action=='login':
            if q.get('username')!='admin' or not isinstance(password,str) or not 10<=len(password)<=192:
                return failed()
            if db['must_change'] and now>=db['until']: return failed()
            try: ph.verify(db['hash'],password)
            except VerifyMismatchError: return failed()
        else: return err()
        failures.pop(addr,None)
        return issue_session(now,db)
@app.post('/api/logout')
def logout():
    with guard: sessions.pop(login_id(),None)
    res=jsonify(ok=True)
    res.delete_cookie(admin,path='/',secure=True,httponly=True,samesite='Strict')
    return res
@app.post('/api/manage')
def manage():
    if not authorized():
        res=err('Сеанс завершён. Войдите снова.',401)
        # Older admin tabs redirect to / on a 401 during a web restart.
        # This one-shot display hint contains no session or account data.
        if request.cookies.get(admin):
            res[0].set_cookie('__Host-mp-show-login','1',max_age=45,secure=True,samesite='Strict',path='/')
        return res
    q=request.get_json(silent=True)
    if not isinstance(q,dict) or q.get('op') not in ('state','default','rule','delete','probe','activate','remove','fingerprint','add','ssh_pin','invite','revoke','update_check','update_install','update_status',
                                                    'client_add','client_rename','client_pause','client_resume','client_rotate','client_issued'): return err()
    if q['op']=='client_issued' and set(q)!={'op','rev','ref','previous','address','endpoint'}:return err()
    if q['op'].startswith('update_'):
        allowed={'op','rev','target','token'} if q['op']=='update_install' else {'op','rev'}
        if set(q)!=allowed:return err('Неверный формат обновления.',400)
    return send_control(q)
@app.post('/api/enroll')
def enroll():
    q=request.get_json(silent=True)
    if not isinstance(q,dict) or set(q)!={'id','pub','token','used'} or any(not isinstance(q[k],str) for k in ('id','pub','token')):return err()
    return send_control(dict(q,op='enroll',**{'from':request.headers.get('X-Real-IP','')}))
@app.post('/api/transfer')
def transfer():
    if not authorized():return err('Нужен вход в панель.',401)
    q=request.get_json(silent=True)
    if isinstance(q,dict) and q.get('op') in ('domains','domain_preview'):
        # Bulk lists exceed the 12 KiB /api/manage limit. This path has the
        # same session, origin and CSRF checks. Never forward arbitrary ops.
        keys={'op','rev','config'}|({'allowDirect'} if q['op']=='domains' else {'host','ref'})
        if q['op']=='domain_preview' and 'destination' in q:keys.add('destination')
        if set(q)!=keys or (request.content_length or 0)>512000:return err('Проверьте размер списков.',400)
        return send_control(q)
    if not isinstance(q,dict) or q.get('op') not in ('export','preview','restore','clients_preview','clients_restore',
                                                    'settings_preview','settings_plan','settings_restore','settings_reset',
                                                    'addresses','client_delete','client_prepare','ssh_store','ssh_test','ssh_forget','ssh_move'):return err()
    password=q.pop('password',None)
    if not isinstance(password,str) or not 15<=len(password)<=192:return err('Укажите пароль администратора.')
    with guard:
        db=read()
        if db['must_change']:return err()
        try:ph.verify(db['hash'],password)
        except VerifyMismatchError:return err('Неверный пароль администратора.')
    if q['op'] in ('addresses','client_delete','client_prepare','ssh_store','ssh_test','ssh_forget','ssh_move'):return send_control(q)
    if q['op']=='settings_reset':
        if q.get('confirm')!='ОЧИСТИТЬ':return err('Введите ОЧИСТИТЬ для подтверждения.',400)
        return send_control(q)
    if q.get('format')=='json':
        if 'phrase' in q:return err('У открытой копии нет пароля архива.',400)
        return send_control(q)
    if q.get('format','encrypted')!='encrypted':return err('Выберите формат копии.',400)
    if not isinstance(q.get('phrase'),str) or q.get('phrase')==password:
        return err('Выберите отдельный пароль архива.')
    return send_control(q)
def send_control(q):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(440)
            s.connect(SOCKET)
            s.sendall(json.dumps(q,ensure_ascii=False).encode()+b'\n')
            for field in ('password','credential','keyPass'):q.pop(field,None)
            with s.makefile('rb') as stream: answer=json.loads(stream.readline(13*1024*1024 if q['op'] in ('export','restore','preview','clients_preview') else 500000))
        return jsonify(answer),400 if answer.get('error') else 200
    except Exception:
        return err('Служба маршрутов недоступна. Состояние можно проверить после обновления.',503)
if __name__=='__main__':
    import sys
    if sys.argv[1]=='init':
        print('PASSWORD-READY' if init(sys.stdin.readline().strip(),'--reset' in sys.argv) else 'ACCOUNT-PRESERVED')
    elif sys.argv[1]=='set-password':
        line=sys.stdin.readline(194)
        if not line.endswith('\n') or not valid_password(line[:-1]):
            raise SystemExit('MyProxy · Пароль не изменён. Введите от 15 до 192 символов.')
        set_password(line[:-1])
        print('PASSWORD-CHANGED')
