"""Single-worker WSGI service. No VPN privileges, no generic proxy/command endpoint."""
from flask import Flask, request, jsonify, send_from_directory, render_template_string, abort, redirect, g
from argon2 import PasswordHasher,extract_parameters
from argon2.exceptions import HashingError,VerificationError,VerifyMismatchError
import hashlib, ipaddress, json, os, re, secrets, socket, stat, threading, time
from contextlib import closing, contextmanager, nullcontext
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
# Only first-login challenges and emergency short sessions live in memory.
sessions={}; failures={}; admin='__Host-mp'
IDLE=20*60
NORMAL=8*60*60
REMEMBER=7*24*60*60
THEMES=('system','light','dark')

def panel_theme():
    # У панели одна учётная запись admin. Оформление хранится отдельно от пароля и маршрутов.
    try:
        profile=json.loads((DB/'admin-profile.json').read_text())
    except (OSError,ValueError,RecursionError):
        return 'system'
    if isinstance(profile,dict) and profile.get('theme') in THEMES:return profile['theme']
    return 'system'

def write_theme(theme):
    with guard:
        tmp=DB/'.admin-profile-next'
        tmp.write_text(json.dumps({'theme':theme}))
        tmp.replace(DB/'admin-profile.json')

def save_theme(q):
    if set(q)-{'rev'}!={'op','theme'} or q['theme'] not in THEMES:
        return err('Выберите тему панели.',400)
    try:write_theme(q['theme'])
    except OSError:return err('Не удалось сохранить тему в профиле.',503)
    return jsonify(theme=q['theme'])

def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def read():
    return json.loads((DB/'auth.json').read_text())
def login_account():
    # Тот же файл и права, что при входе. Не создаём сессию и не меняем пароль.
    try:
        account=read()
        if (not isinstance(account,dict) or account.get('version')!=2 or
                type(account.get('must_change')) is not bool or
                (account['must_change'] and (type(account.get('until')) not in (int,float) or
                                             not 0<=account['until']<float('inf'))) or
                not isinstance(account.get('hash'),str)):
            raise ValueError()
        extract_parameters(account['hash'])
        return account
    except (OSError,ValueError,TypeError,KeyError,IndexError,RecursionError) as exc:
        print('MyProxy: не удалось прочитать учётную запись admin, '+type(exc).__name__,flush=True)
        return None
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

@app.errorhandler(413)
def too_large(_):
    return err('Размер запроса превышает 12 МиБ. Уменьшите объём данных.' if request.endpoint=='transfer'
               else 'Запрос слишком большой. Уменьшите объём данных.',413)

def normalize_draft(q):
    if (set(q)-{'skipInvalidIPs'}!={'op','rev','domains','subdomains'} or type(q['domains']) is not list
            or type(q['subdomains']) is not bool or type(q.get('skipInvalidIPs',False)) is not bool):
        return err('Проверьте параметры списка.',400)
    return send_control(q)

def login_id():
    cookies=request.cookies.getlist(admin)
    if len(cookies)!=1 or not re.fullmatch('[a-zA-Z0-9_-]{48}',cookies[0]):return None
    return digest(request.host+'|'+cookies[0])

class SessionStoreError(Exception):pass
class ShareStoreError(Exception):pass

@contextmanager
def private_database(filename,create,error):
    # No migration at startup. The installer, health probe and public services
    # must not depend on a writable session database or a new system package.
    try:
        import sqlite3
    except ImportError as exc:
        raise error() from exc
    path=DB/filename
    try:
        if create:
            try:os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
            except FileExistsError:pass
        try:info=path.lstat()
        except FileNotFoundError:
            if create:raise
            yield None
            return
        if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.geteuid():
            raise error()
        with closing(sqlite3.connect(path,timeout=.3)) as con,con:
            con.row_factory=sqlite3.Row
            con.execute('PRAGMA trusted_schema=OFF')
            yield con
    except (OSError,sqlite3.Error) as exc:
        raise error() from exc

@contextmanager
def session_store(create=False):
    with private_database('sessions.sqlite3',create,SessionStoreError) as con:
        if create:
            con.execute('''CREATE TABLE IF NOT EXISTS sessions(
                sid TEXT PRIMARY KEY, ref TEXT NOT NULL UNIQUE, epoch TEXT NOT NULL,
                started REAL NOT NULL, seen REAL NOT NULL, end REAL NOT NULL,
                remember INTEGER NOT NULL, device TEXT NOT NULL, ip TEXT NOT NULL, host TEXT NOT NULL)''')
        yield con

@app.errorhandler(SessionStoreError)
def session_error(_):
    return err('Хранилище сеансов недоступно. Повторите позже или проверьте место на диске и права доступа.',503)

def epoch(account):
    # A password reset (including an older CLI with the worker stopped) replaces
    # the salted verifier atomically. Stale records immediately cease to match.
    return digest('sessions|'+account['hash'])

def client_ip():
    try:return str(ipaddress.ip_address(request.headers.get('X-Real-IP') or request.remote_addr))
    except ValueError:return ''

def client_device():
    ua=request.headers.get('User-Agent','')[:1024]
    browser=next((name for pattern,name in (
        ('Edg(?:e|A|iOS)?/','Edge'),('YaBrowser/','Яндекс Браузер'),('OPR/','Opera'),
        ('Firefox/|FxiOS/','Firefox'),('Chrome/|CriOS/','Chrome'),('Safari/','Safari')
    ) if re.search(pattern,ua)),'Браузер')
    platform=next((name for key,name in (
        ('iPhone','iPhone'),('iPad','iPad'),('Android','Android'),('Windows','Windows'),
        ('Macintosh','macOS'),('CrOS','ChromeOS'),('Linux','Linux')
    ) if key in ua),'')
    return browser+(' · '+platform if platform else '')

def expires(s):
    return s['end'] if s.get('remember') else min(s['end'],s['seen']+IDLE)

def prune(con,now,generation):
    con.execute('DELETE FROM sessions WHERE epoch<>? OR end<=? OR (remember=0 AND seen<=?)',
                (generation,now,now-IDLE))

def current_session(now,touch=False):
    # All mutations run under guard. Never cache an on-disk authorization
    # across requests: revocation must also apply to already open tabs.
    sid=login_id()
    if not sid:return None
    local=sessions.get(sid)
    if local and local['scope']!='admin':return None
    with (nullcontext() if local else session_store()) as con:
        if local:s=local
        else:
            if con is None:return None
            row=con.execute('SELECT * FROM sessions WHERE sid=?',(sid,)).fetchone()
            if not row:return None
            s=dict(row)
        account=login_account()
        if not account or account['must_change']:return None
        if s['epoch']!=epoch(account) or expires(s)<=now:
            if local:sessions.pop(sid,None)
            else:con.execute('DELETE FROM sessions WHERE sid=?',(sid,))
            return None
        if touch:
            s.update(seen=now,ip=client_ip())
            if not local:con.execute('UPDATE sessions SET seen=?,ip=? WHERE sid=?',(now,s['ip'],sid))
        return s

def authorized(touch=True):
    if not request.cookies.get(admin):return False
    with guard:
        try:s=current_session(time.time(),touch)
        except SessionStoreError:return False
        if not s:return False
        g.session=s
        return True

def issue_session(now,db,remember=False,until=None):
    # A setup cookie can only authorize the password change, never a panel request.
    limited=db['must_change']
    previous=login_id()
    sid=secrets.token_urlsafe(36)
    key=digest(request.host+'|'+sid)
    sessions.pop(previous,None)
    lifetime=None
    if limited:
        sessions[key]=dict(scope='change',seen=now,end=min(db['until'],now+600))
    else:
        end=now+REMEMBER if remember else now+NORMAL
        if until is not None:end=min(end,until)
        s=dict(sid=key,ref=secrets.token_hex(16),epoch=epoch(db),started=now,seen=now,end=end,
               remember=remember,device=client_device(),ip=client_ip(),host=request.host)
        try:
            with session_store(create=True) as con:
                prune(con,now,s['epoch'])
                con.execute('DELETE FROM sessions WHERE sid=?',(previous,))
                con.execute('''INSERT INTO sessions(sid,ref,epoch,started,seen,end,remember,device,ip,host)
                               VALUES(:sid,:ref,:epoch,:started,:seen,:end,:remember,:device,:ip,:host)''',s)
            if remember:lifetime=int(end-now)
        except SessionStoreError:
            # A valid password still permits recovery when SQLite is unavailable.
            # Do not issue a persistent cookie or accept any unreadable session.
            s.update(scope='admin',remember=False,end=now+NORMAL,temporary=True)
            sessions[key]=s
        g.session=s
    res=jsonify(ok=True,change_required=limited)
    res.set_cookie(admin,sid,httponly=True,secure=True,samesite='Strict',path='/',max_age=lifetime)
    return res
def request_object(*,public=False):
    # Один объект на запрос. Не допускаем разные трактовки одного и того же поля.
    def unique(pairs):
        obj=dict(pairs)
        if len(pairs)!=len(obj):raise ValueError()
        return obj
    def invalid(value):raise ValueError()
    def check_text(value):
        if '\x00' in value or re.search(r'[\ud800-\udfff]',value):raise ValueError()
    try:
        raw=request.get_data(cache=False).decode('utf-8')
        value=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid,parse_float=invalid)
        if type(value) is not dict:return None
        stack=[(value,1)]
        while stack:
            item,depth=stack.pop()
            if depth>(3 if public else 32):return None
            if type(item) is dict:
                for key,v in item.items():
                    check_text(key)
                    stack.append((v,depth+1))
            elif type(item) is list:
                stack.extend((v,depth+1) for v in item)
            elif isinstance(item,str):check_text(item)
        return value
    except (ValueError,OverflowError,RecursionError):
        return None

def allowed_origin():
    origin=request.headers.get('Origin')
    if origin!='https://'+request.host or request.headers.get('X-MP')!='1':return False
    if request.headers.get('Sec-Fetch-Site','same-origin')!='same-origin':return False
    if origin==ORIGIN:return True
    try:return request.host==ingress.site_name()
    except (OSError,ingress.Stop):return False

@app.before_request
def check():
    if request.method in ('POST','PUT'):
        if (request.mimetype!='application/json' or request.query_string or
                request.headers.get('Content-Encoding','identity').lower()!='identity'):return err()
        if request.endpoint=='enroll':
            # Установщик обращается по IPv4 и не использует браузерный сеанс.
            if ('https://'+request.host!=ORIGIN or 'Origin' in request.headers or
                    'Cookie' in request.headers or 'Sec-Fetch-Site' in request.headers or
                    request.headers.get('X-MP-Enroll')!='1'):return err()
        elif not allowed_origin():return err()
        limit={'transfer':app.config['MAX_CONTENT_LENGTH'],'login':6144,'enroll':2048,'open_once':2048,
               'logout':256}.get(request.endpoint,12288)
        if request.content_length is None or request.content_length>limit:abort(413)

@app.after_request
def headers(response):
    response.headers['Cache-Control']='private, no-store'
    session=getattr(g,'session',None)
    if session and response.status_code==200:
        response.headers['X-MP-Session-TTL']=str(max(0,int(expires(session)-time.time())))
        if session.get('temporary'):response.headers['X-MP-Session-Temporary']='1'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['Cross-Origin-Resource-Policy']='same-origin'
    return response
@app.get('/private/<asset>')
def private_asset(asset):
    if asset not in ('admin.js','admin.html'):return err(code=401)
    if not authorized():
        # Этим запросом установщик, в том числе старый, проверяет запуск сайта.
        # От nginx запросы приходят с публичным Host и X-Real-IP.
        probe=(asset=='admin.html' and request.remote_addr=='127.0.0.1' and
               request.host=='127.0.0.1:18787' and 'X-Real-IP' not in request.headers)
        if probe and (not ingress.RUNNING_VERSION or login_account() is None):
            return err('Служба входа не готова.',503)
        # Only a browser navigation should receive an HTML login page.
        # Keep HTTP 401 for script requests, old installers and health checks.
        if request.headers.get('Sec-Fetch-Mode')=='navigate' or 'text/html' in request.headers.get('Accept','').lower():
            return redirect('/#login',code=302)
        response,code=err(code=401)
        if probe:response.headers['X-MyProxy-Version']=ingress.RUNNING_VERSION
        return response,code
    if asset=='admin.html':
        # Выбираем тему до загрузки стилей, чтобы при входе не мигал фон.
        return render_template_string((STATIC/asset).read_text(),theme=panel_theme())
    return send_from_directory(str(STATIC),asset,conditional=False)
@app.post('/api/login')
def login():
    q=request_object(public=True)
    if not isinstance(q,dict): return err()
    addr=request.headers.get('X-Real-IP','local')
    with guard:
        now=time.time()
        for key,s in list(sessions.items()):
            if expires(s)<=now:del sessions[key]
        for key in list(failures):
            if failures[key][1]<=now: del failures[key]
        attempts=failures.get(addr,(0,now+300))
        if attempts[0]>=6 or sum(v[0] for v in failures.values())>=75:
            return err('Слишком много попыток. Подождите пять минут.',429)
        action=q.get('action','login')
        changing=action=='change_password'
        remember=q.get('remember',False)
        until=None
        if type(remember) is not bool:return err('Проверьте срок сеанса.',400)
        def failed():
            failures[addr]=(attempts[0]+1,attempts[1])
            if changing:return err('Неверный текущий пароль.',400)
            return err('Проверьте логин и пароль. Временный пароль действует 24 часа.',401)
        if changing:
            if set(q)!={'action','current','password','confirm'}:return err(code=400)
            active=current_session(now)
            if not active:
                return err('Сеанс завершён. Войдите снова.',401)
            remember=bool(active['remember'])
            if remember:until=active['end']
        db=login_account()
        if db is None:return err('Служба не может прочитать учётную запись. Проверьте журнал myproxy-web.',503)
        password=q.get('password','')
        if action=='change':
            if set(q)-{'remember'}!={'action','password','confirm'}:return err(code=400)
            pending=sessions.get(login_id())
            if not db['must_change'] or not pending or pending['scope']!='change' or now>=db['until']:
                return err('Сеанс смены пароля завершён. Войдите снова.',401)
        elif changing or action=='login':
            if changing:
                if db['must_change']:return err('Войдите с временным паролем.',401)
                current=q['current']
            else:
                if set(q)-{'action','username','password','remember'} or q.get('username')!='admin':return failed()
                current=password
            if not isinstance(current,str) or not 10<=len(current)<=192:return failed()
            if db['must_change'] and now>=db['until']:return failed()
            try: ph.verify(db['hash'],current)
            except VerifyMismatchError:return failed()
            except (VerificationError,ValueError,MemoryError) as exc:
                print('MyProxy: сбой при проверке пароля, '+type(exc).__name__,flush=True)
                return err('Служба не смогла проверить пароль. Проверьте журнал myproxy-web.',503)
        else:return err()
        if changing or action=='change':
            if not valid_password(password):
                return err('Введите новый пароль длиной от 15 до 192 символов.',400)
            if password!=q.get('confirm'): return err('Пароли не совпадают.',400)
            if changing and password==q['current']:return err('Новый пароль совпадает с текущим.',400)
            # Replace the password first. A failed write leaves all sessions
            # valid. On success the new epoch invalidates even offline cookies.
            try:db=set_password(password)
            except (OSError,HashingError,MemoryError) as exc:
                print('MyProxy: ошибка записи учётной записи, '+type(exc).__name__,flush=True)
                return err('Не удалось записать пароль. Проверьте журнал myproxy-web.',503)
        failures.pop(addr,None)
        return issue_session(now,db,remember,until)
@app.post('/api/logout')
def logout():
    sid=login_id()
    with guard:
        if sid and not sessions.pop(sid,None):
            with session_store() as con:
                if con is not None:con.execute('DELETE FROM sessions WHERE sid=?',(sid,))
    res=jsonify(ok=True)
    res.delete_cookie(admin,path='/',secure=True,httponly=True,samesite='Strict')
    return res

def manage_sessions(q):
    # ref is an independent random label for a row, never the cookie or its digest.
    op=q['op']
    # Resuming from the login page must succeed with the same write check
    # as loading admin.html. A read-only probe could cause a redirect loop.
    if op in ('session_check','session_resume'):
        return jsonify(ok=True) if set(q)-{'rev'}=={'op'} else err(code=400)
    fields={'op','ref'} if op=='session_end' else {'op'}
    if op=='session_list' and q.get('background') is True:fields.add('background')
    if set(q)-{'rev'}!=fields:return err(code=400)
    ref=q.get('ref')
    if op=='session_end' and (not isinstance(ref,str) or not re.fullmatch('[0-9a-f]{32}',ref)):
        return err('Проверьте выбранный сеанс.',400)
    with guard:
        now=time.time()
        active=current_session(now)
        if not active:return err('Сеанс завершён. Войдите снова.',401)
        if ref==active['ref']:return err('Для текущего сеанса нажмите «Выйти».',400)
        generation=active['epoch']
        def revoke(s):
            return s['ref']!=active['ref'] and (op=='session_end_others' or s['ref']==ref)
        with session_store() as con:
            rows=[]
            if con is not None:
                prune(con,now,generation)
                if op=='session_end_others':
                    con.execute('DELETE FROM sessions WHERE ref<>?',(active['ref'],))
                elif op=='session_end':
                    con.execute('DELETE FROM sessions WHERE ref=?',(ref,))
                rows=[dict(r) for r in con.execute('SELECT * FROM sessions WHERE epoch=?',(generation,))]
        for key,s in list(sessions.items()):
            if s['scope']!='admin':continue
            if s['epoch']!=generation or expires(s)<=now or revoke(s):sessions.pop(key,None)
            else:rows.append(s)
        rows.sort(key=lambda s:(s['ref']!=active['ref'],-s['seen']))
        return jsonify(now=int(now),sessions=[
            dict(ref=s['ref'],current=s['ref']==active['ref'],device=s['device'],ip=s['ip'],host=s['host'],
                 started=int(s['started']),seen=int(s['seen']),expires=int(expires(s)),remember=bool(s['remember']))
            for s in rows])

_release_slots=threading.BoundedSemaphore(2)
@app.post('/api/manage')
def manage():
    # Для анонимного обращения не разбираем тело и не вызываем контроллер.
    active=authorized(touch=False)
    q=request_object() if active else None
    # A visible dashboard must still time out when the administrator is away.
    poll=isinstance(q,dict) and (q.get('op') in ('server_status','keenetic_progress','keenetic_device','traffic','resources','telegram_result','session_check') or
                                 (q.get('op')=='update_check' and not q.get('refresh')) or
                                 (q.get('op') in ('state','session_list','share_status') and q.get('background') is True))
    if not active or (not poll and not authorized()):
        res=err('Сеанс завершён. Войдите снова.',401)
        # Older admin tabs redirect to / on a 401 during a web restart.
        # This one-shot display hint contains no session or account data.
        if request.cookies.get(admin):
            res[0].set_cookie('__Host-mp-show-login','1',max_age=45,secure=True,samesite='Strict',path='/')
        return res
    if isinstance(q,dict) and q.get('op') in ('session_check','session_resume','session_list','session_end','session_end_others'):
        return manage_sessions(q)
    if isinstance(q,dict) and q.get('op')=='set_theme':return save_theme(q)
    if isinstance(q,dict) and q.get('op') in ('share_status','share_revoke'):return manage_share(q)
    if isinstance(q,dict) and q.get('op') in ('telegram_save','telegram_test','telegram_result','telegram_delete'):
        field={'telegram_result':'id','telegram_delete':'confirm'}.get(q['op'],'config')
        if set(q)!={'op','rev',field}:return err('Проверьте параметры уведомлений Telegram.',400)
        return send_control(q)
    if isinstance(q,dict) and q.get('op')=='domain_keenetic':return router_count(q)
    if isinstance(q,dict) and q.get('op')=='domain_normalize':return normalize_draft(q)
    if isinstance(q,dict) and q.get('op') in ('catalog_index','catalog_read','catalog_previous','catalog_dns'):
        fields={'catalog_index':{'refresh'},'catalog_read':{'ids','version'},'catalog_previous':{'id'},
                'catalog_dns':{'ref','offset'}}[q['op']]
        if set(q)!={'op','rev'}|fields:return err('Проверьте параметры каталога.',400)
        return send_control(q)
    if isinstance(q,dict) and q.get('op')=='installer_check':
        if set(q)!={'op','rev','kind'} or q['kind'] not in ('exit','ipv6') or type(q['rev']) is not int:
            return err('Проверьте параметры команды.',400)
        return send_control(q)
    if isinstance(q,dict) and q.get('op')=='resources':
        if set(q)!={'op','rev','period'} or q['period'] not in ('now','hour','day'):return err()
        return send_control(q)
    if isinstance(q,dict) and q.get('op')=='traffic':
        if set(q)!={'op','rev','client','server','period'}:return err()
        return send_control(q)
    if isinstance(q,dict) and isinstance(q.get('op'),str) and q['op'] in ingress.KEENETIC_OPS:
        if not ingress.keenetic_fields(q):return err('Проверьте данные Keenetic.',400)
        return send_control(q)
    if not isinstance(q,dict) or q.get('op') not in ('state','server_status','default','rule','delete','exit_save','exit_delete','exit_cleanup','client_exit','probe','server_switch','server_edit','remove','fingerprint','add','ssh_pin','invite','revoke','update_check','update_install','update_status',
                                                    'xray_save','xray_pause','xray_resume','xray_remove','xray_rotate','xray_link','xray_original','xray_test',
                                                    'client_add','client_rename','client_pause','client_resume','client_rotate','client_issued','route_probe'): return err()
    if q['op']=='route_probe' and set(q)-{'destination'}!={'op','rev','ref','host','scheme','via'}:return err()
    if q['op']=='server_edit' and set(q)!={'op','rev','id','name','code'}:return err()
    if q['op']=='client_add' and set(q)-{'op','rev','name','exitId'}:return err()
    if q['op']=='client_issued' and set(q)!={'op','rev','ref','previous','address','endpoint'}:return err()
    if q['op']=='xray_test':
        reply,code=send_control(q)
        if code!=200:return reply,code
        if not _xray_slots.acquire(False):return err('Проверка занята. Повторите чуть позже.',503)
        try:
            relay=reply.get_json()
            try:rows,_,via=load_xray(relay)
            except Exception:return jsonify(sourceIssue=True,error='Не удалось получить совместимые профили Xray. Проверьте ссылку и серверы загрузки.'),400
            return jsonify(count=len(rows),automatic=sum('balancers' in v['routing'] for v in rows),via=via)
        finally:_xray_slots.release()
    if q['op'].startswith('update_'):
        allowed={'op','rev','target','token'} if q['op']=='update_install' else {'op','rev'}
        if q['op']=='update_check' and type(q.get('refresh')) is bool:allowed.add('refresh')
        if set(q)!=allowed:return err('Неверный формат обновления.',400)
        if q['op']=='update_check':
            # Leave web threads free for administration even during a GitHub timeout.
            if not _release_slots.acquire(False):return err('Проверка уже идёт. Повторите чуть позже.',503)
            try:return send_control(q)
            finally:_release_slots.release()
    return send_control(q)
_enroll_slot=threading.BoundedSemaphore(1)

def enrollment(q,source):
    import base64,ipaddress
    if not isinstance(q,dict):return None
    extra={}
    if q.get('stage')=='ports':
        extra=dict(stage='ports')
    elif q.get('stage')=='cancel_ports':
        if q.get('reason') not in ('no_reply','occupied','timeout','cancel'):return None
        extra=dict(stage='cancel_ports',reason=q['reason'])
    elif q.get('stage') in ('join','repair'):
        slot,proof=q.get('slot'),q.get('proof')
        if type(slot) is not int or not 1<=slot<=220:return None
        if not isinstance(proof,str) or not re.fullmatch('[0-9a-f]{64}',proof):return None
        extra=dict(stage=q['stage'],slot=slot,proof=proof)
    elif 'stage' in q:
        if q.get('stage') not in ('check','apply','status') or q.get('used')!=[]:return None
        v6=q.get('v6')
        if not isinstance(v6,str) or len(v6)>39 or '%' in v6:return None
        if v6:
            try:
                if str(ipaddress.IPv6Address(v6))!=v6:return None
            except ValueError:return None
        extra=dict(stage=q['stage'],v6=v6)
    if set(q)!={'id','pub','token','used'}|set(extra):return None
    for name,pattern in [('id','[0-9a-f]{20}'),('token','[a-zA-Z0-9_-]{32}'),('pub','[A-Za-z0-9+/]{43}=')]:
        if not isinstance(q[name],str) or not re.fullmatch(pattern,q[name]):return None
    used=q['used']
    if (not isinstance(used,list) or len(used)>220 or
        not all(type(n) is int and 1<=n<=220 for n in used) or len(set(used))!=len(used)):return None
    try:
        source=str(ipaddress.IPv4Address(source))
        key=base64.b64decode(q['pub'],validate=True)
    except ValueError:return None
    if len(key)!=32 or not any(key) or base64.b64encode(key).decode()!=q['pub']:return None
    return {'op':'enroll','from':source,'id':q['id'],'pub':q['pub'],'token':q['token'],'used':used,**extra}

@app.post('/api/enroll')
def enroll():
    q=enrollment(request_object(public=True),request.headers.get('X-Real-IP',''))
    if q is None:return err()
    if not _enroll_slot.acquire(False):return err(code=429)
    try:
        result=send_control(q)
        if isinstance(result,tuple) and result[1]!=200:return err()
        return result
    finally:_enroll_slot.release()

# A neutral GET shares the existing HTTPS location with the authenticated
# transfer API. It has no token lookup, cookies or side effects. Only a
# separate, credential-free PUT can redeem a delivery (never a link preview).
@app.get('/api/transfer')
def open_page():
    if request.query_string or request.content_length:return '',404
    return app.response_class('''<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive,nosnippet">
<meta name="referrer" content="no-referrer"><title>Доступ по паролю</title>
<link rel="stylesheet" href="/studio.css"><script defer src="/studio.js"></script></head>
<body><main id="mp-route-lab"><div class="mp-login">
<section class="mp-passbox mp-plate mp-access" id="mpl-access">
<div class="mp-access-heading"><svg width="24" height="24" viewBox="0 0 24 24" fill="none"
 stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="4.5" y="10" width="15" height="11" rx="2"/>
<path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/></svg><h1 id="mpl-title">Введите пароль</h1></div>
<form id="mpl-open" method="post" autocomplete="off">
<div class="mp-access-entry"><input type="password" id="mpl-pass" placeholder="Пароль" aria-label="Пароль"
 autocomplete="off" autocapitalize="none" spellcheck="false" data-bwignore="true" data-1p-ignore
 maxlength="128" required><button type="button" id="mpl-reveal">Показать</button></div>
<button type="submit" class="mp-mainbtn" id="mpl-go" disabled>Открыть</button></form>
<div role="alert" class="mp-error" id="mpl-error" hidden></div>
<noscript>Для продолжения включите JavaScript в браузере.</noscript>
</section></div></main></body></html>''',mimetype='text/html',headers={
        'X-Robots-Tag':'noindex, nofollow, noarchive, nosnippet','X-Frame-Options':'DENY',
        'Content-Security-Policy':"default-src 'none'; base-uri 'none'; script-src 'self'; style-src 'self'; "
                                  "connect-src 'self'; frame-ancestors 'none'; form-action 'none'"})

SHARE_TTLS=(900,3600,86400)
SHARE_TRIES=5
_share_slot=threading.BoundedSemaphore(1)

@app.errorhandler(ShareStoreError)
def share_error(_):
    return err('Временно недоступно. Попробуйте позже.',503)

@contextmanager
def share_store(create=False):
    # Independent of sessions, routes and both backup formats. Expired,
    # redeemed and revoked entries keep only the status for the admin card.
    with private_database('shares.sqlite3',create,ShareStoreError) as con:
        if con is not None:
            con.execute('PRAGMA secure_delete=ON')
            if create:
                con.execute('''CREATE TABLE IF NOT EXISTS shares(
                    kind TEXT NOT NULL, ref TEXT NOT NULL, handle TEXT NOT NULL UNIQUE,
                    token TEXT UNIQUE, host TEXT NOT NULL, epoch TEXT NOT NULL, stamp TEXT NOT NULL,
                    expires INTEGER NOT NULL, changed INTEGER NOT NULL, state TEXT NOT NULL,
                    failures INTEGER NOT NULL, packed BLOB, PRIMARY KEY(kind,ref))''')
            con.execute('BEGIN IMMEDIATE')
            now=int(time.time())
            con.execute("UPDATE shares SET token=NULL,packed=NULL,state='expired',changed=expires "
                        "WHERE state='pending' AND expires<=?",(now,))
            con.execute("DELETE FROM shares WHERE state!='pending' AND changed<=?",(now-7*86400,))
        yield con

def share_fields(row):
    return {k:row[k] for k in ('kind','ref','handle','state','expires','changed')} if row else None

def finish_share(con,row,state):
    con.execute("UPDATE shares SET state=?,changed=?,token=NULL,packed=NULL WHERE handle=? AND state='pending'",
                (state,int(time.time()),row['handle']))

def check_source(row):
    # On public requests the entire message comes from a password-verified
    # stored row. Neither the URL nor the request body can select a client.
    msg=dict(op='share_check',kind=row['kind'],ref=row['ref'],stamp=row['stamp'])
    if request.endpoint=='open_once':g.share_check=msg.copy()
    answer,code=send_control(msg)
    if code!=200:raise ShareStoreError()
    return answer.get_json().get('valid') is True

def share_cipher(secret,salt):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key=hashlib.scrypt(secret.encode(),salt=salt,n=65536,r=8,p=1,maxmem=128*1024*1024,dklen=32)
    return AESGCM(key)

def share_aad(row):
    return json.dumps([row[k] for k in ('kind','ref','host','epoch','stamp','handle','token','expires')],
                      separators=(',',':')).encode()

def share_hex(value,size=64):
    return isinstance(value,str) and len(value)==size and bool(re.fullmatch('[0-9a-f]+',value))

def manage_share(q):
    op=q['op']
    extra={'share_status':{'background'} if q.get('background') is True else set(),
           'share_revoke':{'handle'},'share_create':{'ttl','token','passcode','sealed','stamp'}}[op]
    linked=q.get('linked',[])
    if op=='share_status' and q.get('kind')=='amnezia' and 'linked' in q:
        if type(linked) is not list or len(linked)>128 or not all(share_hex(x,24) for x in linked):
            return err('Проверьте подписки клиента.',400)
        extra.add('linked')
    if (set(q)-{'rev'}!={'op','ref','kind'}|extra or not share_hex(q['ref'],24)
            or q['kind'] not in ('amnezia','xray')):return err('Проверьте выбранное подключение.',400)
    if op=='share_create':return create_share(q)
    with share_store() as con:
        if con is None:return jsonify(share=None)
        # One read on opening a client card, even with many subscriptions.
        # Prefer a waiting delivery, then the latest result. An explicit
        # selection and a revocation always address exactly one profile.
        query='SELECT kind,ref,handle,state,expires,changed,epoch FROM shares WHERE (kind=? AND ref=?)'
        if linked:query+=" OR (kind='xray' AND ref IN ("+','.join('?' for _ in linked)+"))"
        query+=" ORDER BY (state='pending') DESC,changed DESC,rowid DESC LIMIT 1"
        row=con.execute(query,(q['kind'],q['ref'],*linked)).fetchone()
        if row and row['state']=='pending' and row['epoch']!=g.session['epoch']:
            finish_share(con,row,'revoked')
            row=dict(row,state='revoked',changed=int(time.time()))
        if op=='share_revoke':
            if not row or row['handle']!=q['handle'] or row['state']!='pending':
                return err('Статус ссылки изменился. Откройте карточку ещё раз.',409)
            finish_share(con,row,'revoked')
            row=dict(row,state='revoked',changed=int(time.time()))
        return jsonify(share=share_fields(row))

def create_share(q):
    secret=q['passcode']
    if not isinstance(secret,str) or not 12<=len(secret)<=128 or secret!=secret.strip() or not secret.isprintable():
        return err('Введите отдельный пароль от 12 до 128 символов без пробелов по краям.',400)
    if (type(q['ttl']) is not int or q['ttl'] not in SHARE_TTLS or not share_hex(q['token'])
            or not share_hex(q['stamp']) or not isinstance(q['sealed'],str)
            or not 40<=len(q['sealed'])<=180000 or not re.fullmatch('[A-Za-z0-9_-]+',q['sealed'])):
        return err('Проверьте данные и срок действия ссылки.',400)
    if not _share_slot.acquire(False):return err('Подождите несколько секунд и повторите.',429)
    try:
        account=login_account()
        if not account or epoch(account)!=g.session['epoch']:return err(code=401)
        try:ph.verify(account['hash'],secret)
        except VerifyMismatchError:pass
        else:return err('Для ссылки нужен отдельный пароль. Пароль панели использовать нельзя.',400)
        if not check_source(q):return err('Подключение изменилось или приостановлено. Проверьте карточку клиента.',409)
        now=int(time.time())
        row=dict(kind=q['kind'],ref=q['ref'],stamp=q['stamp'],token=digest(q['token']),
                 host=request.host,epoch=g.session['epoch'],handle=secrets.token_hex(16),
                 state='pending',changed=now,expires=now+q['ttl'])
        # Only the sender and recipient have the browser key in the fragment.
        # Protect that ciphertext separately at rest with the delivery password.
        salt,nonce=os.urandom(16),os.urandom(12)
        row['packed']=salt+nonce+share_cipher(secret,salt).encrypt(nonce,q['sealed'].encode(),share_aad(row))
        if not authorized(touch=False) or g.session['epoch']!=row['epoch']:return err(code=401)
        with share_store(create=True) as con:
            con.execute("UPDATE shares SET token=NULL,packed=NULL,state='revoked',changed=? "
                        "WHERE state='pending' AND epoch<>?",(now,row['epoch']))
            if con.execute("SELECT 1 FROM shares WHERE state='pending' AND kind=:kind AND ref=:ref",row).fetchone():
                return err('Уже есть действующая ссылка. Сначала отзовите её.',409)
            if con.execute("SELECT 1 FROM shares WHERE token=:token",row).fetchone():return err(code=409)
            con.execute('DELETE FROM shares WHERE kind=:kind AND ref=:ref',row)
            con.execute("INSERT INTO shares VALUES(:kind,:ref,:handle,:token,:host,:epoch,:stamp,"
                        ":expires,:changed,'pending',0,:packed)",row)
        return jsonify(share=share_fields(row))
    except (ValueError,VerificationError,ImportError,MemoryError) as exc:
        raise ShareStoreError() from exc
    finally:_share_slot.release()

@app.put('/api/transfer')
def open_once():
    from cryptography.exceptions import InvalidTag
    def unavailable():return err('Ссылка недействительна. Попросите отправителя создать новую.',410)
    if 'Cookie' in request.headers:return err()
    q=request_object(public=True)
    if (not q or set(q)!={'token','passcode'} or not share_hex(q['token'])
            or not isinstance(q['passcode'],str) or not 1<=len(q['passcode'])<=128):return err(code=400)
    token=digest(q['token'])
    if not _share_slot.acquire(False):return err('Повторите чуть позже.',429)
    try:
        with share_store() as con:
            if con is None:return unavailable()
            row=con.execute("SELECT * FROM shares WHERE token=? AND host=? AND state='pending'",
                            (token,request.host)).fetchone()
            if not row:return unavailable()
        # Never hold a DB transaction during the KDF or the read-only check.
        packed=row['packed']
        try:sealed=share_cipher(q['passcode'],packed[:16]).decrypt(packed[16:28],packed[28:],share_aad(row))
        except InvalidTag:sealed=None
        valid=sealed is not None and check_source(row)
        with share_store() as con:
            # Repeat the lookup under a write lock. Revoke, expiry or a second
            # worker winning the race must prevent a second delivery.
            if con is None or not con.execute(
                    "SELECT 1 FROM shares WHERE handle=? AND token=? AND state='pending' AND expires>?",
                    (row['handle'],token,time.time())).fetchone():return unavailable()
            if sealed is None:
                con.execute('UPDATE shares SET failures=failures+1 WHERE handle=?',(row['handle'],))
                if con.execute('SELECT failures FROM shares WHERE handle=?',(row['handle'],)).fetchone()[0]>=SHARE_TRIES:
                    finish_share(con,row,'locked')
                    return unavailable()
                return err('Неверный пароль. Попробуйте ещё раз.',403)
            account=login_account()
            if not account:raise ShareStoreError()
            if not valid or epoch(account)!=row['epoch']:
                finish_share(con,row,'revoked')
                return unavailable()
            finish_share(con,row,'received')
        xray=row['kind']=='xray'
        return jsonify(sealed=sealed.decode('ascii'),title='Подписка Xray' if xray else 'Конфигурация Amnezia',
                       warning='Не закрывайте и не обновляйте страницу, пока не сохраните конфигурацию. '
                               'Повторно открыть её по этой ссылке нельзя.',
                       copy='Скопировать ссылку' if xray else 'Скопировать ключ',
                       hint='Вставьте ссылку в приложение для Xray.' if xray else 'Вставьте ключ в AmneziaVPN.')
    except (ValueError,MemoryError) as exc:
        raise ShareStoreError() from exc
    finally:_share_slot.release()

_admin_access=threading.Lock()
_admin_failures=[]
def amnezia_admin(q):
    # One panel account. Limit failed re-authentication and SSH attempts
    # together, independently of login, guest creation and normal backups.
    if (set(q)!={'op','rev','expectedIP','password','kind','credential','port','user'}
            or (request.content_length or 0)>16384 or type(q['rev']) is not int
            or q['expectedIP']!=os.environ['MP_IP'] or not isinstance(q['credential'],str)
            or not 0<len(q['credential'].encode())<=10240):
        return err('Проверьте данные администратора и адрес входного сервера.',400)
    if not _admin_access.acquire(False):return err('Проверка доступа уже выполняется.',409)
    try:
        now=time.monotonic()
        _admin_failures[:]=[t for t in _admin_failures if now-t<300]
        if len(_admin_failures)>=5:return err('Слишком много попыток. Подождите пять минут.',429)
        password=q.pop('password')
        if not valid_password(password):return err('Введите текущий пароль панели MyProxy.')
        _admin_failures.append(now)
        with guard:
            account=login_account()
            if not account or account['must_change']:return err()
            try:ph.verify(account['hash'],password)
            except VerifyMismatchError:return err('Неверный пароль панели MyProxy.')
            except (VerificationError,MemoryError):return err('Не удалось проверить пароль панели.',503)
        if q['credential']==password:return err('Для панели и SSH нужны разные пароли. Используйте отдельный SSH-ключ.',400)
        g.admin_request=q
        response,status=send_control(q)
        if not authorized(touch=False):return err('Войдите в панель заново.',401)
        if status==200:_admin_failures.clear()
        return response,status
    finally:
        q.pop('credential',None)
        _admin_access.release()

def router_count(q):
    if set(q)!={'op','rev','config','ref'}:return err('Проверьте параметры Keenetic.',400)
    return send_control(q)

@app.post('/api/transfer')
def transfer():
    if not authorized():return err('Нужен вход в панель.',401)
    q=request_object()
    if isinstance(q,dict) and q.get('op')=='amnezia_admin':return amnezia_admin(q)
    if isinstance(q,dict) and q.get('op')=='share_create':return manage_share(q)
    if isinstance(q,dict) and q.get('op')=='domain_normalize':return normalize_draft(q)
    if isinstance(q,dict) and isinstance(q.get('op'),str) and (q['op'] in ingress.OUTBOUND_REPAIR or
            q['op'] in ('outbound_preview','outbound_add','outbound_refresh','outbound_path','outbound_lookup')):
        fields={'outbound_preview':{'source'},'outbound_add':{'token','items'},'outbound_refresh':{'id'},
                'outbound_path':{'id','via'},'outbound_lookup':{'source'},**ingress.OUTBOUND_REPAIR}
        if q['op']=='outbound_preview' and 'via' in q:fields['outbound_preview'].add('via')
        if set(q)!={'op','rev'}|fields[q['op']]:return err('Проверьте параметры импорта.',400)
        if q['op']!='outbound_preview' and (request.content_length or 0)>65536:return err('Слишком большой запрос.',400)
        return send_control(q)
    if isinstance(q,dict) and q.get('op')=='domain_keenetic':return router_count(q)
    if isinstance(q,dict) and q.get('op') in ('domains','domain_preview'):
        # Bulk lists exceed the 12 KiB /api/manage limit. This path has the
        # same session, origin and CSRF checks. Never forward arbitrary ops.
        keys={'op','rev','config'}|({'allowDirect'} if q['op']=='domains' else {'host','ref'})
        if q['op']=='domain_preview' and 'destination' in q:keys.add('destination')
        if set(q)!=keys:return err('Проверьте параметры маршрутизации.',400)
        return send_control(q)
    if not isinstance(q,dict) or q.get('op') not in ('export','preview','restore','clients_preview','clients_restore',
                                                    'settings_preview','settings_plan','settings_restore','settings_reset',
                                                    'addresses','client_delete','client_prepare','ssh_store','ssh_test','ssh_forget','ssh_move','ssh_repair','transport_invite','channel_add'):return err()
    password=q.pop('password',None)
    if not isinstance(password,str) or not 15<=len(password)<=192:return err('Укажите пароль администратора.')
    with guard:
        db=read()
        if db['must_change']:return err()
        try:ph.verify(db['hash'],password)
        except VerifyMismatchError:return err('Неверный пароль администратора.')
    if q['op'] in ('addresses','client_delete','client_prepare','ssh_store','ssh_test','ssh_forget','ssh_move','ssh_repair','transport_invite','channel_add'):return send_control(q)
    if q['op']=='settings_reset':
        if q.get('confirm')!='ОЧИСТИТЬ':return err('Введите ОЧИСТИТЬ для подтверждения.',400)
        return send_control(q)
    if q.get('format')=='json':
        if 'phrase' in q:return err('У открытой копии нет пароля архива.',400)
    elif q.get('format','encrypted')!='encrypted':return err('Выберите формат копии.',400)
    elif not isinstance(q.get('phrase'),str) or q.get('phrase')==password:
        return err('Выберите отдельный пароль архива.')
    # В копию передаём только сохранённый режим, без данных входа в панель.
    if q['op']=='export':q['theme']=panel_theme()
    result=send_control(q)
    if q['op'] not in ('restore','settings_restore'):return result
    response=app.make_response(result)
    if response.status_code!=200:return response
    # Служба возвращает тему из проверенной копии только после подтверждённого восстановления.
    restored=response.get_json()
    if 'theme' not in restored:return response
    if restored['theme'] not in THEMES:return err('Неизвестная тема панели.',400)
    try:write_theme(restored['theme'])
    except OSError:
        if restored.get('themeOnly'):return err('Не удалось сохранить тему в профиле.',503)
        del restored['theme']
        restored['themeWarning']='Не удалось сохранить тему. Выберите её в настройках панели.'
        return jsonify(restored)
    return response

def send_control(q):
    # Проверяем границу привилегий ещё раз непосредственно перед отправкой.
    # Публичным обработчикам доступны только фиксированные сообщения.
    if q.get('op')=='amnezia_admin' and (request.endpoint!='transfer' or q is not getattr(g,'admin_request',None)):
        return err()
    if request.endpoint=='enroll':
        packet={k:v for k,v in q.items() if k not in ('op','from')}
        if q!=enrollment(packet,request.headers.get('X-Real-IP','')):return err()
    elif request.endpoint=='xray_sub':
        if q!={'op':'xray_sub','token':request.view_args.get('token')}:return err()
    elif request.endpoint=='open_once':
        if q.get('op')!='share_check' or q!=getattr(g,'share_check',None):return err()
    elif (request.endpoint not in ('manage','transfer') or not authorized(touch=False)
          or q.get('op') in ('enroll','xray_sub')):return err(code=401)
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout({'server_status':6,'traffic':6,'resources':5,'keenetic_device':22,
                          'xray_sub':8,'share_check':12,'enroll':80}.get(q['op'],440))
            s.connect(SOCKET)
            s.sendall(json.dumps(q,ensure_ascii=False).encode()+b'\n')
            for field in ('password','credential','keyPass','source'):q.pop(field,None)
            # Full lists and background snapshots with per-client traffic
            # can both exceed the small reply limit on a large installation.
            bulk=q['op'] in ('state','domains','domain_normalize','catalog_read','catalog_previous','catalog_dns','export','restore','preview','clients_preview')
            if q['op']=='server_status' and q.get('includeClients') is True:bulk=True
            with s.makefile('rb') as stream: answer=json.loads(stream.readline(13*1024*1024 if bulk else 500000))
        # Router-wide counts are for the local diagnostic tool only.
        if q['op'] in ('keenetic_test','keenetic_store'):
            answer.pop('lists',None)
            answer.pop('routes',None)
        return jsonify(answer),400 if answer.get('error') else 200
    except Exception:
        return err('Служба маршрутов недоступна. Состояние можно проверить после обновления.',503)

# Only an administrator can set the source. An unauthenticated request can
# select a stored subscription, never a URL, outbound, client or relay address.
_xray_slots=threading.BoundedSemaphore(2)

def xray_local(relay,**fields):
    # Only called with controller-generated metadata. No public API accepts
    # a provider URL, redirect, server ID, or feedback for this operation.
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(8)
        s.connect(SOCKET)
        fields.update(ref=relay['ref'],rev=relay['rev'],stamp=relay['stamp'])
        s.sendall(json.dumps(fields).encode()+b'\n')
        if fields['op']=='xray_feedback':
            s.recv(512)
            return
        payload,fds,_,_=socket.recv_fds(s,1,1,getattr(socket,'MSG_CMSG_CLOEXEC',0))
        if payload!=b'1' or len(fds)!=1:
            for fd in fds:os.close(fd)
            raise ConnectionError()
        return socket.socket(fileno=fds[0])

def load_xray(relay):
    started=time.monotonic_ns()
    deadline=time.monotonic()+25
    failed=True
    try:
        for n in relay.get('paths',[None]):
            if time.monotonic()>=deadline:break
            try:
                if n is None:source,usage=fetch_xray(relay['url'])
                else:
                    def dial(host,hop):
                        return xray_local(relay,op='xray_dial',host=host,hop=hop,server=n)
                    source,usage=fetch_xray(relay['url'],dial,deadline)
                rows=xray_profiles(source,relay)
                if len(json.dumps(rows,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode())>6000000:raise ValueError()
                failed=False
                return rows,usage,n
            except Exception:continue
        raise ValueError()
    finally:
        if 'stamp' in relay:
            try:xray_local(relay,op='xray_feedback',failed=failed,started=started)
            except (OSError,KeyError):pass

def fetch_xray(url,dial=None,deadline=None):
    import http.client,ipaddress,urllib.request as u,urllib.parse
    from http.cookiejar import CookieJar
    import exit_profile as profiles
    deadline=deadline or time.monotonic()+22
    class PublicHTTPS(u.HTTPSHandler):
        def https_open(self,req):
            target=ingress.xray_url(req.full_url)
            if dial is None:
                answers=socket.getaddrinfo(target.hostname,443,socket.AF_INET,socket.SOCK_STREAM)
                addresses=[ipaddress.IPv4Address(a[4][0]) for a in answers]
                if not addresses or any(not profiles._public(a) or str(a)==os.environ['MP_IP'] for a in addresses):
                    raise ValueError()
            # Connect to an already validated numeric address while keeping
            # the original TLS name for SNI and certificate verification.
            def pinned(*args,**kw):
                conn=http.client.HTTPSConnection(*args,**kw)
                def connect(address,timeout,source_address=None):
                    sock=dial(target.hostname,hop) if dial else socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                    try:
                        remaining=deadline-time.monotonic()
                        if remaining<=0:raise TimeoutError()
                        sock.settimeout(min(timeout,remaining))
                        if not dial:sock.connect((str(addresses[0]),443))
                        return sock
                    except Exception:
                        sock.close()
                        raise
                conn._create_connection=connect
                return conn
            return self.do_open(pinned,req)
    class ManualRedirect(u.HTTPErrorProcessor):
        # Не читаем тело перенаправления. Проверяем новый URL перед следующим запросом.
        def https_response(self,req,response):return response
    opener=u.build_opener(u.ProxyHandler({}),PublicHTTPS(),ManualRedirect(),u.HTTPCookieProcessor(CookieJar()))
    for hop in range(4):
        ingress.xray_url(url)
        profiles.subscription_url(url)
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError()
        req=u.Request(url,headers={'User-Agent':'Happ/3.0','Accept-Encoding':'identity'})
        with opener.open(req,timeout=min(10,remaining)) as r:
            if r.status in (301,302,303,307,308):
                targets=r.headers.get_all('Location',[])
                if hop==3 or len(targets)!=1:raise ValueError()
                dest=targets[0]
                if not (0<len(dest)<=4096 and dest.isascii() and dest.isprintable()):raise ValueError()
                url=urllib.parse.urljoin(url,dest)
                continue
            if r.status!=200 or r.headers.get('Content-Encoding','identity').lower()!='identity':raise ValueError()
            if r.length is not None and r.length>5_000_000:raise ValueError()
            raw=bytearray()
            while time.monotonic()<deadline:
                chunk=r.read1(65536)
                if not chunk:
                    if not raw or r.length not in (None,0):raise ValueError()
                    usage=r.headers.get('subscription-userinfo','')
                    return json.loads(raw),usage if re.fullmatch(r'[A-Za-z0-9=; ]{1,256}',usage) else ''
                raw.extend(chunk)
                if len(raw)>5_000_000:raise ValueError()
            raise TimeoutError()
    raise ValueError()


def xray_profile(src,relay):
    # Rebuild routing, do not inherit provider bypasses, local DNS, remote
    # control interfaces, files, chained outbounds or arbitrary listeners.
    def require(ok):
        if not ok:raise ValueError()
    allowed=('vless','vmess','trojan','shadowsocks','hysteria','hysteria2','socks','http')
    outs=[];tags=set()
    reserved={'mp-receiver','mp-loop','mp-hop','mp-deny','proxygpt','proxygpt-loop'}
    for o in src['outbounds']:
        if o.get('protocol') not in allowed or o.get('tag') in ('proxygpt','proxygpt-loop'):continue
        tag=o.get('tag')
        require(isinstance(tag,str) and 0<len(tag)<=256 and tag not in reserved and tag not in tags)
        require(not o.get('proxySettings') and not o.get('streamSettings',{}).get('sockopt',{}).get('dialerProxy'))
        tags.add(tag)
        outs.append({k:o[k] for k in ('tag','protocol','settings','streamSettings','mux') if k in o})
    require(0<len(outs)<=256)
    inbound=[]
    for item in src.get('inbounds',[]):
        if item.get('protocol') not in ('socks','http','mixed'):continue
        require(item.get('tag') not in reserved)
        entry={k:item[k] for k in ('tag','port','protocol','sniffing') if k in item}
        entry.update(listen='127.0.0.1',settings={'udp':True} if item['protocol']!='http' else {})
        inbound.append(entry)
    routes=src.get('routing',{})
    chosen=next((r['balancerTag'] for r in routes.get('rules',[]) if r.get('balancerTag')),None)
    config=dict(remarks=str(src.get('remarks','Xray'))[:128]+' · MyProxy',inbounds=inbound,
                log={'loglevel':'none'},routing={'domainStrategy':'AsIs'})
    if chosen:
        bal=next((b for b in routes['balancers'] if b['tag']==chosen),None)
        require(bal and chosen not in reserved and chosen not in tags)
        selectors=bal.get('selector')
        require(isinstance(selectors,list) and selectors and all(isinstance(s,str) and s for s in selectors))
        require(not any(t.startswith(s) for s in selectors for t in ('mp-receiver','mp-loop','mp-deny')))
        pool=[t for t in tags if any(t.startswith(s) for s in selectors)]
        require(pool and (not bal.get('fallbackTag') or bal['fallbackTag'] in tags))
        config['routing']['balancers']=[bal]
        hop={'balancerTag':chosen}
        for k in ('observatory','burstObservatory'):
            if src.get(k):config[k]=dict(src[k],subjectSelector=selectors)
    else:
        tag=next((r.get('outboundTag') for r in reversed(routes.get('rules',[]))
                  if r.get('outboundTag') in tags and not (set(r)-{'network','type','inboundTag','outboundTag'})),outs[0]['tag'])
        hop={'outboundTag':tag}
    host=relay['host']
    tls=dict(serverName=host,alpn=['http/1.1'])
    if host!=relay['address']:tls['fingerprint']='chrome'
    receiver=dict(protocol='vless',tag='mp-receiver',settings=dict(vnext=[
        dict(address=relay['address'],port=443,users=[dict(id=relay['uuid'],encryption='none')])]),
        streamSettings=dict(network='ws',security='tls',tlsSettings=tls,
                            wsSettings=dict(host=host,path='/xray/v1/connect'),sockopt=dict(dialerProxy='mp-loop')))
    config['outbounds']=[dict(protocol='blackhole',tag='mp-deny'),*outs,receiver,
                         dict(protocol='loopback',tag='mp-loop',settings=dict(inboundTag='mp-hop'))]
    config['routing']['rules']=[dict(type='field',inboundTag=['mp-hop'],**hop),
                                dict(type='field',network='tcp,udp',outboundTag='mp-receiver')]
    return config

def xray_profiles(source,relay):
    rows=source if isinstance(source,list) else [source]
    if not 1<=len(rows)<=256:raise ValueError()
    # Never pass a partially transformed or unrecognized profile through.
    return [xray_profile(row,relay) for row in rows]

@app.get('/xray/<token>/sub')
def xray_sub(token):
    import base64
    if (request.query_string or request.content_length or 'Transfer-Encoding' in request.headers or
            not re.fullmatch('[a-f0-9]{64}',token)):return '',404
    def read():
        reply,code=send_control(dict(op='xray_sub',token=token))
        return reply.get_json() if code==200 else None
    if not _xray_slots.acquire(False):return '',503
    try:
        relay=read()
        if not relay:return '',404
        output,usage,_=load_xray(relay)
        # A rename of an unrelated server may increment the global revision.
        # Still recheck access, credentials and download policy after the fetch.
        current=read()
        if not current or dict(current,rev=None)!=dict(relay,rev=None):return '',404
        body=json.dumps(output,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()
        if len(body)>6000000:raise ValueError()
        headers={'profile-title':'base64:'+base64.b64encode(('MyProxy · '+relay['name']).encode()).decode(),
                 'profile-update-interval':'6','X-Robots-Tag':'noindex, nofollow'}
        if usage:headers['subscription-userinfo']=usage
        return app.response_class(body,mimetype='application/json',headers=headers)
    except Exception:
        return 'Не удалось получить JSON-подписку Xray.',502
    finally:_xray_slots.release()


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
