"""Root-only operations behind a local Unix socket. Never accepts shell code."""
import base64, fcntl, hashlib, ipaddress as ip, json, os, pwd, re, secrets, socket, socketserver, tempfile, threading, subprocess as sp, time, sys
from pathlib import Path
from contextlib import ExitStack
import network as N
import exit_profile as E
import reverse as P
import transfer as T
import updater as U
import ingress as I
from network import R,ROOT,BASE,B,CONF,LEG,CT,cmd,put,path
SOCK='/run/myproxy-control/manage.sock'
lock=threading.RLock()
busy=threading.Lock()
_domain_waiter=threading.Lock()
DOMAIN_WAIT=20
class Reject(Exception): pass
class RouteConflict(Reject): pass
class SSHRouteUnavailable(Reject): pass
def require(ok,why):
    if not ok: raise Reject(why)
def code(s):
    require(isinstance(s,str) and (s=='' or re.fullmatch('[A-Z]{2}',s)),'Страна задаётся двумя латинскими буквами')
    return s
def prefix(s):
    require(isinstance(s,str) and re.fullmatch('[A-Z][A-Z0-9]{1,9}',s),'Префикс должен содержать 2–10 латинских букв или цифр и начинаться с буквы.')
    return s
def init():
    if CONF.exists(): return
    st=dict(routingVersion=2,default=None,nodes={},rules={},next=1,rev=1)
    if LEG.exists():
        c=json.loads(LEG.read_text())
        require(c['role']=='ru' and c['armed'] and c['container']==CT and ip.IPv4Address(c['exit4']).is_global,'Проверьте существующую связку.')
        st.update(default='0',nodes={'0':dict(name='IL-01',code='IL',ip=c['exit4'],v6=c['peer6'],builtIn=True)},rules={'IL':'0'})
    N.save(st)
def netparse(value,st):
    try: addr=ip.ip_address(value)
    except ValueError: raise Reject('Введите публичный IPv4 или IPv6 без скобок.')
    require(isinstance(value,str) and '%' not in value and addr.is_global and not addr.is_multicast and
            not addr.is_reserved and not addr.is_loopback and not addr.is_link_local and
            (addr.version==4 or (addr in ip.ip_network('2000::/3') and not addr.sixtofour and not addr.teredo)),
            'Нужен публичный IP нового VPS.')
    blocked={a['local'] for it in json.loads(cmd('ip','-j','addr')) for a in it['addr_info']}
    require(str(addr) not in blocked,'Это адрес входного сервера. Укажите другой VPS.')
    for row in st['nodes'].values():
        if str(addr) in (row['ip'],row.get('v6')):
            mode='обратный IPv4' if row.get('transport')=='reverse4' else 'IPv6'
            raise Reject('Адрес уже используется в «'+row['name']+'»'+('' if row.get('imported') else ' · '+mode)+'.')
    try:
        dev,_=R.route('-6' if addr.version==6 else '-4',str(addr))
        main,_=R.route('-6','2606:4700:4700::1111') if addr.version==6 else R.route('-4','1.1.1.1')
    except (RuntimeError,sp.TimeoutExpired,OSError,IndexError,KeyError) as exc:
        raise SSHRouteUnavailable(f'Не удалось определить маршрут IPv{addr.version} к серверу.') from exc
    require(dev==main,'Для SSH требуется публичный маршрут.')
    return str(addr)
# Service requests only ever use their own connected socket. Never edit
# routes, marks on other traffic or the global resolver to reach a provider.
def service_servers(st,via,exclude=()):
    T.validate_path(st,via,exclude)
    if via=='direct':return [None]
    return [n for n in (N.dns_order(st) if via=='auto' else via) if n not in exclude and not N.exit_off(st,n)]

def service_socket(st,n,host,port,timeout=5):
    # Public IPv4 only inside an existing tunnel. No libc DNS in this path.
    binding=N.xray_binding(n)
    host=E._host(host)
    try:addresses=[str(ip.ip_address(host))]
    except ValueError:addresses=N.probe_dns(host,binding)
    own=E._local_ips()
    if not addresses or any(not E._public(ip.IPv4Address(a)) or ip.IPv4Address(a) in own for a in addresses):
        raise ValueError()
    if not telegram_current(st,N.settings(),[n]) or T.journal().exists():raise ConnectionError()
    sock=N.probe_socket(binding,N.public_v4(addresses[0]),port,socket.SOCK_STREAM)
    sock.settimeout(timeout)
    return sock

# Persist failures, not links, access data, or remote errors. Stale results
# cannot overwrite a newer request or follow a reused server slot.
_issue_lock=threading.Lock()
_issue_latest={}
def service_stamp(st,key,identity):
    return hashlib.sha256(json.dumps([key,T.path_for(st,key),identity],sort_keys=True).encode()).hexdigest()
def service_issues():
    try:
        rows=json.loads((N.ROOT/'service-issues.json').read_text())
        return rows if type(rows) is dict else {}
    except (ValueError,OSError):return {}

def service_issue(key,stamp,started=None,failed=False):
    with _issue_lock:
        rows=service_issues()
        if started is None:return rows.get(key)==stamp
        if started<_issue_latest.get(key,0):return
        _issue_latest[key]=started
        if len(_issue_latest)>512:_issue_latest.pop(next(iter(_issue_latest)))
        before=rows.get(key)
        if failed:rows[key]=stamp
        else:rows.pop(key,None)
        if before!=rows.get(key):
            while len(rows)>256:rows.pop(next(iter(rows)))
            try:N.put(N.ROOT/'service-issues.json',json.dumps(rows),0o600)
            except OSError:pass

def repair_worker(args,options,payload,confirm):
    # One authenticated SSH connection. An isolated worker can submit a
    # single UDP receipt, never a new host, node, command or credential.
    with ExitStack() as stack:
        parent,worker=socket.socketpair()
        stack.enter_context(parent)
        stack.enter_context(worker)
        parent.settimeout(385)
        with sp.Popen(args,stdin=worker,stdout=worker,**options) as proc:
            worker.close()
            try:
                parent.sendall(json.dumps(payload).encode()+b'\n')
                with parent.makefile('rb') as pipe:
                    def read():
                        line=pipe.readline(4097)
                        require(line.endswith(b'\n') and len(line)<=4096,'Нет ответа SSH при восстановлении.')
                        return json.loads(line)
                    result=read()
                    if result.get('ready') is True:
                        require(set(result)=={'ready','slot','proof','pub'},'Неверное подтверждение UDP.')
                        try:decision=confirm(result)
                        except Exception:
                            parent.sendall(b'{"applied":false}\n')
                            proc.wait(timeout=70)
                            raise
                        parent.sendall(json.dumps(decision).encode()+b'\n')
                        parent.settimeout(75)
                        result=read()
                        require(result.get('ok') is True and 'retry' not in result,'Нет подтверждения от выхода.')
                    require(proc.wait(timeout=6)==0,'Ошибка SSH.')
                    return result
            finally:
                if proc.poll() is None:proc.kill()

def ssh_attempt(payload,connected=None,*,confirm=None):
    args=['/usr/bin/python3','-B',str(BASE/'sshops.py')]
    fds=() if connected is None else (connected.fileno(),)
    if fds:args.append(str(fds[0]))
    uid=pwd.getpwnam('myproxy')
    options=dict(pass_fds=fds,cwd=str(BASE),user=uid.pw_uid,group=uid.pw_gid,extra_groups=(),
                 stderr=sp.DEVNULL,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    if confirm is None:
        p=sp.run(args,**options,input=json.dumps(payload),stdout=sp.PIPE,text=True,
                 timeout=40 if payload['op']=='verify_admin' else 410)
        require(p.returncode==0 and len(p.stdout)<=4096,'Ошибка запуска SSH.')
        result=json.loads(p.stdout)
    else:result=repair_worker(args,options,payload,confirm)
    if 'error' in result: raise Reject(result['error'][:180])
    return result
def saved_ssh_path(node,entry,via):
    # open_ssh authenticates both the login and this VPS's IPv4. Relays
    # only use IPv4. A missing IPv6 route affects this attempt only.
    if via in ('direct',T.SSH_AUTO):
        try:return netparse(entry['host'],{'nodes':{}}),via
        except SSHRouteUnavailable:
            if via!=T.SSH_AUTO or ip.ip_address(entry['host']).version!=6:raise
            via='auto'
    return netparse(node['ip'],{'nodes':{}}),via

def user_ssh(payload,*,confirm=None,saved_ipv4=None,requested_via=None):
    options={'confirm':confirm} if confirm is not None else {}
    if 'via' not in payload:payload=dict(payload,via=T.SSH_AUTO)
    via=payload['via']
    if via=='direct':return ssh_attempt(payload,**options)
    first=via==T.SSH_AUTO
    if first:
        # The SSH worker may ask for another path only before host-key
        # verification. Never retry credentials or repeat an installation.
        answer=ssh_attempt(payload,**options)
        if not answer.get('retry'):return answer
        via='auto'
    if saved_ipv4 and ip.ip_address(payload['host']).version==6:
        payload=dict(payload,host=saved_ipv4)
    require(ip.ip_address(payload['host']).version==4,
            'Нет связи по SSH через IPv6. Для подключения через серверы укажите публичный IPv4.' if first else
            'Для SSH через сервер укажите IPv4 нового VPS. Туннель по-прежнему может работать по IPv6.')
    st=N.settings()
    excluded=set(payload.get('exclude',()))
    if via=='auto':
        excluded.update(int(k) for k,row in st['nodes'].items() if row.get('ip')==payload['host'])
    deadline=time.monotonic()+35
    for n in service_servers(st,via,excluded):
        if time.monotonic()>=deadline:break
        try:stream=service_socket(st,n,payload['host'],payload['port'],9)
        except (ValueError,OSError,RuntimeError,N.DomainError,sp.TimeoutExpired):continue
        with stream:answer=ssh_attempt(payload,stream,**options)
        if not answer.get('retry'):
            return dict(answer,viaName=st['nodes'][str(n)]['name'])
    if first:raise Reject('Нет связи по SSH напрямую и через доступные серверы. Проверьте адрес и порт SSH.')
    if requested_via==T.SSH_AUTO and via=='auto':
        raise Reject('Не удалось определить маршрут IPv6. Подключиться по SSH к IPv4 этого VPS через другие серверы тоже не удалось.')
    raise Reject('Не удалось установить соединение SSH через выбранные серверы. Проверьте адрес, порт и способ подключения.')

def pinned(request,st):
    reverse=request.get('reverse4',False)
    require(type(reverse) is bool,'Проверьте способ подключения.')
    scope=P.address_scope(st,'reverse4' if reverse else 'ssh6')
    host=netparse(request.get('host',''),scope); port=request.get('port')
    require(not reverse or ip.ip_address(host).version==4,'Для обратного подключения нужен IPv4.')
    require(type(port)==int and 1<=port<=65535,'Проверьте порт SSH.')
    result={'host':host,'port':port,'op':request['op'],'via':T.SSH_AUTO}
    if 'via' in request:
        require(request.get('rev')==st['rev'],'Настройки изменились. Повторите проверку SSH.')
        result['via']=T.validate_path(st,request['via'],ssh=True)
    if result['via'] in ('auto',T.SSH_AUTO):
        # Do not try the VPS itself as a relay for its second channel.
        result['exclude']=[int(k) for k,node in st['nodes'].items() if node['ip']==host]
    return result
def ssh_login(q):
    value=q.pop('credential',q.pop('password',''))
    phrase=q.pop('keyPass','')
    require(isinstance(q.get('user'),str) and re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',q['user'])
            and isinstance(value,str) and 0<len(value.encode())<=10240 and isinstance(phrase,str) and len(phrase)<=512
            and isinstance(q.get('fingerprint'),str) and re.fullmatch('SHA256:[A-Za-z0-9+/]{43}',q['fingerprint']),
            'Проверьте пользователя, пароль или ключ SSH и отпечаток.')
    return dict(user=q['user'],password=value,keyPass=phrase,fingerprint=q['fingerprint'])

def remember(node,ssh,kind):
    T.store_ssh(node,dict(host=ssh['host'],port=ssh['port'],user=ssh['user'],fingerprint=ssh['fingerprint'],
                          secret=ssh['password'],locked=bool(ssh['keyPass']),kind=kind))

def manage_ssh(q):
    op=q['op']
    with lock:
        st=N.settings()
        require(q.get('rev')==st['rev'],'Обновите данные. Настройки изменились.')
        require(type(q.get('id')) is int and q['id']>0 and str(q['id']) in st['nodes'],'Выберите выходной сервер.')
        node=st['nodes'][str(q['id'])]
        require(not node.get('imported'),'SSH недоступен для импортированного профиля.')
        service='ssh:'+str(q['id'])
        via=T.validate_path(st,q.get('via',T.path_for(st,service)),[q['id']],ssh=True)
        if op=='ssh_forget':
            require(q.get('confirm')==node['name'],'Подтвердите удаление сохранённого доступа.')
            node.pop('sshAccess',None)
            T.set_path(st,service,None)
            st['rev']+=1;N.save(st)
            return {'ok':True}
        if op in ('ssh_test','ssh_move'):
            require('sshAccess' in node,'Доступ SSH ещё не сохранён.')
            if op=='ssh_move':
                via=T.path_for(st,service)
                require(q.get('confirm')==node['name'] and node.get('relocated') is True
                        and P.paired(q['id'],node),'Подтвердите имя переносимого выхода.')
                cfg=json.loads((path(q['id'])/'settings.json').read_text())
                require(cfg['transport']==node['transport'],'Проверьте транспорт канала.')
                move=dict(n=q['id'],pair=node.get('portPair',q['id']),transport=cfg['transport'],gateway=P.gateway(),owner=node['ownerKey'],
                          peer=cfg['v6'] if cfg['transport']=='ssh6' else P.gateway(),exit=node['ip'])
            entry=T.open_ssh(node)
            # Never allow a request to redirect the saved credential or override its host pin.
            host,attempt_via=saved_ssh_path(node,entry,via)
            ssh=dict(op='check',host=host,port=entry['port'],via=attempt_via)
            q=dict(id=q['id'],user=entry['user'],credential=entry['secret'],
                   fingerprint=entry['fingerprint'],keyPass=q.get('keyPass','') if entry['locked'] else '')
        else:
            require(q.get('host') and q['host'] in (node['ip'],node.get('v6')),'Выберите адрес этого сервера.')
            ssh=pinned(dict(host=q['host'],port=q.get('port'),op='fingerprint' if op=='ssh_pin' else 'check'),{'nodes':{}})
            ssh['via']=via
        ssh['exclude']=[q['id']]
        if op!='ssh_pin':ssh.update(ssh_login(q))
        if op=='ssh_move':ssh.update(op='move',payload=move)
    started=time.monotonic_ns()
    stored_login=op in ('ssh_test','ssh_move')
    saved=stored_login and via==T.path_for(st,service)
    try:result=user_ssh(ssh,saved_ipv4=node['ip'] if stored_login else None,requested_via=via)
    except Exception:
        if saved:service_issue(service,service_stamp(st,service,node['sshAccess']),started,True)
        raise
    if op=='ssh_pin':return result
    if saved:service_issue(service,service_stamp(st,service,node['sshAccess']),started)
    require(result.get('kind') in ('key','certificate','password'),'Проверка SSH не пройдена.')
    if op=='ssh_test' and not saved:
        with lock:
            require(N.settings()['rev']==st['rev'],'Настройки изменились.')
            T.set_path(st,service,via)
            st['rev']+=1
            N.save(st)
            service_issue(service,service_stamp(st,service,node['sshAccess']),started)
    if op=='ssh_move':
        require(result.get('moved') is True,'Переезд не подтверждён. Проверьте выход.')
        with lock:
            require(N.settings()['rev']==st['rev'],'Настройки изменились. Проверьте состояние выхода.')
            node.pop('relocated',None)
            st['rev']+=1;N.save(st)
    if op=='ssh_store':
        with lock:
            require(N.settings()['rev']==st['rev'],'Обновите данные и повторите проверку.')
            remember(node,ssh,result['kind'])
            T.set_path(st,service,via)
            st['rev']+=1;N.save(st)
    return dict(ok=True,viaName=result['viaName']) if 'viaName' in result else {'ok':True}

def local_ssh_pins(host,port):
    # Only the local ingress sshd. No DNS, arbitrary target, trust-on-first-use
    # or fallback to one of the exits. Never read an SSH private host key.
    # _local_ips also includes the configured MP_IP even if it was removed.
    interfaces=json.loads(cmd('ip','-j','-4','addr','show',timeout=4))
    require(E._public(ip.IPv4Address(host)) and
            any(a.get('local')==host for dev in interfaces for a in dev.get('addr_info',[])),
            'Входной IPv4 должен принадлежать этому серверу.')
    config=cmd('/usr/sbin/sshd','-T',timeout=5,masked=True)
    ports=re.findall(r'^port (\d+)$',config,re.M)
    require(str(port) in ports,'Этот порт не указан в настройках SSH входного VPS.')
    pins=[]
    for name in re.findall(r'^hostkey (/etc/ssh/[A-Za-z0-9_.-]+)$',config,re.M):
        pub=Path(name+'.pub')
        if pub.is_symlink() or not pub.is_file():continue
        meta=pub.stat()
        if meta.st_uid!=0 or meta.st_mode&0o022 or meta.st_size>16384:continue
        fields=pub.read_bytes().split()
        if len(fields)<2:continue
        try:raw=base64.b64decode(fields[1],validate=True)
        except ValueError:continue
        pins.append('SHA256:'+base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('='))
    require(pins,'Не удалось проверить публичный ключ SSH входного VPS.')
    return pins

_admin_probe=threading.Lock()
def amnezia_admin(q):
    require(set(q)=={'op','rev','expectedIP','port','user','kind','credential'} and
            type(q['rev']) is int and type(q['port']) is int and 1<=q['port']<=65535 and
            isinstance(q['user'],str) and re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',q['user']) and
            q['kind'] in ('key','password') and isinstance(q['credential'],str) and
            0<len(q['credential'].encode())<=10240,'Проверьте данные для входа по SSH.')
    def snapshot():
        require(not (busy.locked() or U.running() or T.journal().exists()),'Дождитесь завершения текущей операции.')
        st=N.settings()
        require(q['rev']==st['rev'] and q['expectedIP']==P.gateway(),'Данные сервера изменились. Обновите страницу.')
        return st
    require(_admin_probe.acquire(False),'Проверка доступа уже выполняется.')
    try:
        with lock:
            snapshot()
            host=P.gateway()
        try:pwd.getpwnam(q['user'])
        except KeyError:raise Reject('Проверьте имя пользователя SSH на входном VPS.') from None
        try:pins=local_ssh_pins(host,q['port'])
        except (OSError,ValueError,RuntimeError,sp.TimeoutExpired):
            raise Reject('Не удалось проверить настройки SSH входного VPS.') from None
        # The short-lived worker receives the secret over stdin. Do not use
        # user_ssh, retry, remember, or hold the routing lock across SSH.
        try:
            answer=ssh_attempt(dict(op='verify_admin',host=host,port=q['port'],user=q['user'],
                                    password=q.pop('credential'),kind=q['kind'],hostPins=pins))
        except sp.TimeoutExpired:raise Reject('Время проверки SSH истекло. Профиль не создан.') from None
        require(answer=={'adminVerified':True},'Проверка прав администратора не пройдена.')
        with lock:
            template=T.admin_template(snapshot())
            require(template['hostName']==host,'Входной IP изменился. Обновите страницу.')
        return dict(template,userName=q['user'],port=q['port'])
    finally:
        q.pop('credential',None)
        _admin_probe.release()

def probe_keenetic(access):
    # Pinning, TLS and parsing of external input run without root. Pass the
    # token over stdin only. Return counts and optional device details.
    user=pwd.getpwnam('myproxy')
    try:
        p=sp.run(['/usr/bin/python3','-B',str(BASE/'ingress.py'),'--keenetic-test'],
                 cwd=str(BASE),user=user.pw_uid,group=user.pw_gid,extra_groups=(),
                 input=json.dumps(access),stdout=sp.PIPE,stderr=sp.DEVNULL,text=True,timeout=16,
                 env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    except sp.TimeoutExpired:
        raise Reject('Роутер не ответил вовремя. Проверьте доступ по HTTPS.') from None
    error='Не удалось проверить подключение к Keenetic.'
    require(p.returncode==0 and len(p.stdout)<=2048,error)
    data=json.loads(p.stdout)
    require(type(data) is dict,error)
    if 'error' in data:raise Reject(data['error'][:180])
    device=I.ks_device_fields(data.pop('device',None))
    require(set(data)=={'lists','routes'} and all(type(n) is int and n>=0 for n in data.values()),error)
    if device:data['device']=device
    return data

# Serialize writes with panel edits, but leave the panel and routing watchdog
# available during the periodic HTTPS check. No RCI commands come from the UI.
_ks_status={}
_ks_device_requests={}
_ks_device_slots=threading.BoundedSemaphore(2)
_ks_estimate_slots=threading.BoundedSemaphore(2)
_ks_changed=threading.Event()
_ks_writer=threading.Lock()
# DNS progress is operational state, deliberately separate from routes.json.
# A batch checkpoint never bumps rev, changes an export or rewrites the router.
_ks_requests={}
_ks_results={}
_ks_retry={}
_ks_writing={}
_ks_live={}

# Last known model and firmware are local to a particular router binding.
# Never change the routing revision or include this cache in a transfer.
def ks_device_path(ref):
    require(T.valid_ref(ref),I.KS_BAD)
    return N.ROOT/('keenetic-device-'+ref+'.json')

def ks_device_binding(ref,record):
    return I.ks_hash([ref,record['url'],record['box']])

def ks_device_read(ref,record):
    try:
        data=json.loads(ks_device_path(ref).read_text())
        if isinstance(data,dict) and data.get('binding')==ks_device_binding(ref,record):
            return I.ks_device_fields(data)
    except (OSError,ValueError,RecursionError):pass
    return {}

def ks_device_save(ref,record,info):
    device=I.ks_device_fields(info)
    if not device:return
    _ks_device_requests.pop(ref,None)
    prior=ks_device_read(ref,record)
    if 'model' not in device or device['model']==prior.get('model'):
        device=dict(prior,**device)
    if device==prior:return
    data=dict(device,binding=ks_device_binding(ref,record))
    try:N.put(ks_device_path(ref),json.dumps(data,separators=(',',':'))+'\n')
    except OSError:pass  # Optional metadata must never interrupt a sync.

def ks_dns_path(ref):
    require(T.valid_ref(ref),I.KS_BAD)
    return N.ROOT/('keenetic-dns-'+ref+'.json')

def ks_dns_read(record,ref):
    sync=record.get('sync',{})
    if not sync.get('parts') or sync['hold'] or sync['pending']:return None
    try:
        data=json.loads(ks_dns_path(ref).read_text())
        if (data.get('scope')==sync['scope'] and type(data['known']) is list and
                type(data['batch']) is dict and all(v in ('new','retry','ok','missing') for v in data['batch'].values())):
            return data
    except (OSError,ValueError,KeyError,TypeError,AttributeError):pass
    return None

def ks_dns_write(ref,data):
    path=ks_dns_path(ref)
    if data is None:path.unlink(missing_ok=True)
    else:N.put(path,json.dumps(data,separators=(',',':'))+'\n')

def ks_dns_domains(sources):
    return {I.ks_hash(name):name for group in sources for name in group['domains'] if not N.is_ipv4_item(name)}

def ks_dns_force(st,ref):
    """Queue an explicit read-only pass without changing sync settings or rev."""
    record=st['keenetic'][ref]
    sync=record.get('sync',{})
    require(sync.get('parts') and not sync['hold'] and not sync['pending'] and
            any(I.ks_kind(k)=='d' for k in sync['parts']),'Сначала синхронизируйте доменные списки с Keenetic.')
    require(ref not in st.get('paused',[]) and N.domain_enabled(st),'Включите клиента и маршрутизацию.')
    previous=ks_dns_read(record,ref)
    require(ref not in _ks_requests and (not ks_dns_ready(previous) or ref in _ks_retry),
            'Синхронизация или обновление DNS уже выполняется.')
    names=ks_dns_domains(ks_sources(st,ref))
    known=set(previous['known']) if previous else set(names)
    batch={k:'new' for k in names if k in known}
    require(batch,'Нет общих доменов. Сначала синхронизируйте списки с Keenetic.')
    data=dict(scope=sync['scope'],known=sorted(known),batch=batch)
    if not previous or previous.get('inventory'):data['inventory']=True
    ks_dns_write(ref,data)
    _ks_retry.pop(ref,None)
    _ks_changed.set()
    return dict(ok=True,status=ks_status(st,ref))

def ks_dns_accept(record,ref,job,manual):
    """Called under lock only after a verified apply (including no-op sync)."""
    sync=record.get('sync',{})
    if not sync.get('parts'):
        ks_dns_write(ref,None)
        return
    if not job['rulesEnabled']:return
    current=ks_dns_domains(job['sources'])
    previous=ks_dns_read(record,ref)
    # A restore is allowed to use different hardware. Start afresh only
    # after the administrator has checked and confirmed the binding.
    if (job.get('sync') or {}).get('hold'):previous=None
    previous=previous or {}
    known=set(previous.get('known',()))
    batch={k:'new' for k in current if k not in known}
    added=bool(batch)
    # Keep progress stable when a user adds a name halfway through a run.
    # Once complete, the next counter describes just the newly added names.
    old=previous.get('batch',{})
    if not added or any(k in current and v in ('new','retry') for k,v in old.items()):
        batch.update((k,v) for k,v in old.items() if k in current)
    if not current:
        ks_dns_write(ref,None)
        return
    data=dict(previous,scope=sync['scope'],known=sorted(current),batch=batch)
    data.pop('inventory',None)
    if manual or added:
        data.pop('stopped',None)
        data.pop('failures',None)
        data.pop('after',None)
    if data!=previous:ks_dns_write(ref,data)

def ks_dns_ready(data):
    return data and not data.get('stopped') and any(v in ('new','retry') for v in data['batch'].values())

def ks_dns_status(data):
    values=list(data['batch'].values())
    done=values.count('ok')
    missed=values.count('missing')
    return dict(total=len(values),processed=done+missed,confirmed=done,missing=missed,
                stopped=bool(data.get('stopped')),waiting=bool(data.get('failures')),
                checking=bool(data.get('inventory')))

def ks_dns_checkpoint(record,ref,job,manual):
    try:
        ks_dns_accept(record,ref,job,manual)
        _ks_retry.pop(ref,None)
    except OSError:
        # Configuration was already acknowledged. Never report a failed
        # router commit or attempt a second write because the disk is full.
        _ks_retry[ref]='Не удалось сохранить очередь DNS.'

def ks_dns_step(st,ref):
    """Bound each slice so saves, new names and other routers have priority."""
    record=st['keenetic'][ref]
    data=ks_dns_read(record,ref)
    if not ks_dns_ready(data):return
    try:
        names=ks_dns_domains(ks_sources(st,ref))
        inventory=data.get('inventory',False)
        keys=[k for state in ('new','retry') for k,v in data['batch'].items()
              if v==state and k in names]
        if not inventory:keys=keys[:I.KS_DNS_BATCH]
        # Removed names may be absent before a manual apply. Drop them from
        # the work queue rather than issuing a diagnostic for stale settings.
        dropped=[k for k,v in data['batch'].items() if v in ('new','retry') and k not in names]
        if keys:
            peers=[a for a,(_,key) in N.read_peers().items() if key==ref]
            require(len(peers)==1,I.KS_CHANGED)
            job=ks_job(st,ref,peers[0],False)
            with lock:
                if not ks_dns_current(st,ref,data):return
            reply=ks_worker(dict(job,warm=[names[k] for k in keys],inventory=inventory))
            result=reply['eligible' if inventory else 'confirmed']
            require(type(result) is list and len(result)==len(keys) and
                    all(type(x) is bool for x in result),I.KS_BAD)
        else:result=[]
    except Exception:
        result=None
    with lock:
        # A simultaneous edit of the sources does not invalidate DNS results
        # for the same confirmed router. The next apply reconciles removals.
        if not ks_dns_current(st,ref,data,finished=True):return
        if result is None:
            # A transport error is not a negative DNS response. Do not loop
            # on an unavailable router or a firmware without diagnostics.
            n=data.get('failures',0)+1
            data.update(failures=n,after=int(time.time())+(15,60,180,300)[min(n-1,3)])
            if n>=4:data['stopped']=True
        elif inventory:
            data.pop('inventory')
            data['batch']={k:'new' for k,eligible in zip(keys,result) if eligible}
            data['known']=sorted(data['batch'])
            data.pop('failures',None)
            data.pop('after',None)
            if not data['batch']:_ks_retry[ref]='Сначала синхронизируйте списки с Keenetic.'
        else:
            for k in dropped:data['batch'].pop(k)
            for k,ok in zip(keys,result):
                data['batch'][k]='ok' if ok else 'missing' if data['batch'][k]=='retry' else 'retry'
            data.pop('failures',None)
            data.pop('after',None)
            if 'new' not in data['batch'].values() and 'retry' in data['batch'].values():
                data['after']=time.time()+3
        try:ks_dns_write(ref,data)
        except OSError:_ks_retry[ref]='Не удалось сохранить прогресс DNS.'

def ks_dns_current(st,ref,data,*,finished=False):
    fresh=N.settings()
    return (not U.running() and not T.journal().exists() and
            ref not in fresh.get('paused',[]) and fresh.get('keenetic',{}).get(ref)==st['keenetic'][ref]
            and (finished or ref not in _ks_requests and fresh.get('domainRouting')==st.get('domainRouting')) and
            ks_dns_read(st['keenetic'][ref],ref)==data)

def ks_start(q,st):
    ref=q['ref']
    record=st['keenetic'][ref]
    require(ref not in _ks_requests and ref not in _ks_writing,'Запрос уже принят. Дождитесь завершения синхронизации.')
    if q['op']=='keenetic_rollback':
        require(record.get('sync',{}).get('rollback') and q['ticket']==ks_rollback_ticket(ref,record),I.KS_CHANGED)
        request=dict(q)
    else:
        require(type(q['auto']) is type(q['exclusive']) is bool and
                isinstance(q['ticket'],str) and re.fullmatch('[0-9a-f]{64}',q['ticket']) and
                not (q.get('clear') and q['auto']),I.KS_BAD)
        request=dict(q,op='keenetic_apply',clear=q.get('clear',False))
    _ks_results.pop(ref,None)
    _ks_requests[ref]=(record['box'],request)
    _ks_changed.set()
    return dict(ok=True,status=ks_status(st,ref))

def ks_submit(ref):
    with lock:
        if ref not in _ks_requests:return
        box,q=_ks_requests[ref]
    try:
        result=manage_keenetic(q,queued=True)
        if result is False:return
        completion=dict(appliedRev=result['rev'])
        if q['op']=='keenetic_rollback':completion['recovered']=True
    except Exception as e:
        completion=dict(applyError=str(e)[:200] if isinstance(e,(I.Stop,Reject)) else
                        'Проверьте списки Keenetic. Применение не подтверждено.')
    with lock:
        if _ks_requests.get(ref)==(box,q):
            del _ks_requests[ref]
            _ks_results[ref]=(box,completion)

def ks_synced(record,info=None):
    """Only display the two verified counters. Missing metadata must not block a sync."""
    totals=(record if info is None else info).get('synced')
    sync=record.get('sync')
    if not sync or sync['hold'] or sync['pending'] or not isinstance(totals,dict):return {}
    if set(totals)!={'domains','ips'}:return {}
    for key,kind in (('domains','d'),('ips','i')):
        parts=sum(I.ks_kind(k)==kind for k in sync['parts'])
        limit=sync.get('coverage',{}).get('limit',I.ks_ip_limit(record)) if kind=='i' else I.KS_LIMIT
        if type(totals[key]) is not int or not parts<=totals[key]<=parts*limit:return {}
    return dict(synced=totals)

def ks_status(st,ref):
    record=st['keenetic'][ref]
    sync=record.get('sync',{})
    status=dict(ipLimit=I.ks_ip_limit(record),auto=sync.get('auto',False),exclusive=sync.get('exclusive',True),hold=sync.get('hold',False),updated=sync.get('updated',0),
                count=len(sync.get('parts',{})),pending=bool(sync.get('pending')))
    device=ks_device_read(ref,record)
    if device:status['device']=device
    last=_ks_status.get(ref)
    if not status['hold'] and last and last[0]==record['box']:
        if status['auto'] or last[1].get('ipError') or 'synced' in last[1]:status.update(last[1])
    if _ks_requests.get(ref,(None,))[0]==record['box'] or _ks_writing.get(ref)==record['box']:status['applying']=True
    live=_ks_live.get(ref)
    if live and _ks_writing.get(ref)==record['box']:
        status['progress']=live['progress']
        if live['stop']:status['stopping']=True
        elif not live['undo'] and live['progress'].get('stage') not in ('save','undo'):
            status['run']=live['id']
    if not status.get('applying') and sync.get('rollback'):
        status['rollback']=ks_rollback_ticket(ref,record)
    if _ks_results.get(ref,(None,))[0]==record['box']:status.update(_ks_results[ref][1])
    if any(status.get(k) for k in ('hold','pending','applying','error','applyError')):
        status.pop('synced',None)
    elif 'synced' not in status:status.update(ks_synced(record))
    if 'synced' in status and sync.get('coverage',{}).get('rows')==status['synced']['ips']:
        status['coverage']=sync['coverage']
    data=ks_dns_read(record,ref)
    if data and data['batch']:
        status['dns']=dict(ks_dns_status(data),paused=not N.domain_enabled(st) or ref in st.get('paused',[]))
    status['canRefreshDns']=bool(not status['hold'] and not status['pending'] and not status.get('applying') and
        N.domain_enabled(st) and ref not in st.get('paused',[]) and any(I.ks_kind(k)=='d' for k in sync.get('parts',{})))
    if ref in _ks_retry:status['dnsError']=_ks_retry[ref]
    return status

def ks_sources(st,ref,*,validated=None):
    # Keenetic выбирает трафик для входа в VPN. Режим выхода применяется
    # только после входа на сервер и не удаляет общие списки с роутера.
    if not N.domain_enabled(st):return []
    d=validated if validated is not None else N.domain_settings(st['domainRouting'])
    groups={x['id']:x for x in d['lists']}
    chosen={}
    for rule in N.domain_order(d):
        key=rule['list']
        if rule['client'] not in ('',ref) or key in chosen:continue
        group=groups[key]
        chosen[key]=dict(id=key,name=group['name'],domains=group['domains'],personal=bool(rule['client']),
                         subdomains=group['subdomains'])
        if 'catalog' in group:
            # Presence of this key is meaningful, even with no pins. Its
            # indices were checked against signed data in domain_settings.
            chosen[key]['manual']=group['catalog']['manual']
    return list(chosen.values())

def ks_job(st,ref,address,clear,*,sources=None):
    record=st['keenetic'][ref]
    pair=N._named_peers().get(address)
    require(pair and N._ref(pair[1])==ref,'Не найден исходный клиент Amnezia.')
    server=cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'public-key',masked=True,timeout=5).strip()
    require(len(server)==len(pair[1])==44,'Не удалось проверить ключи туннеля.')
    require(clear or ref not in st.get('paused',[]),'Клиент приостановлен. Его маршруты на роутере сохранены.')
    hosts={I.preferences(st)['domain'],I.site_name()}
    gateway=P.gateway()
    ips={gateway}
    endpoint=st.get('clientEntries',{}).get(ref,'').partition(':')[0]
    if endpoint:
        try:ips.add(str(ip.IPv4Address(endpoint)))
        except ValueError:hosts.add(I.domain_name(endpoint))
    if sources is None:sources=[] if clear else ks_sources(st,ref)
    protect=set()
    if any('manual' in s for s in sources):
        active={s['id'] for s in sources}
        for group in st['domainRouting']['lists']:
            if group['id'] not in active:
                protect.update(v for v in group['domains'] if N.is_ipv4_item(v))
        protect.update(str(n) for n in N.NON_PUBLIC_V4)
        protect.add('192.0.0.0/24')
        for value in [*(n.get('ip') for n in st['nodes'].values()),*st.get('clientEntries',{}).values()]:
            if not value:continue
            try:protect.add(str(ip.IPv4Address(value.partition(':')[0])))
            except ValueError:pass
    return dict(**T.open_keenetic(st,ref),ref=ref,address=address,gateway=gateway,peer=pair[1],server=server,rev=st['rev'],
                sync=record.get('sync'),scope=I.ks_hash([ref,record['box']])[:16],clear=clear,ipLimit=I.ks_ip_limit(record),
                resize='ipLimit' not in record and bool(record.get('sync',{}).get('parts')),
                rulesEnabled=N.domain_enabled(st),sources=sources,protect=sorted(protect),
                hosts=sorted(h for h in hosts if h),ips=sorted(ips))

def ks_estimate(q):
    """A passive counter for the active rules, never a writer or a ticket."""
    require(set(q)=={'op','rev','config','ref'} and T.valid_ref(q['ref']),I.KS_BAD)
    ref=q['ref']
    def current():
        st=N.settings()
        require(not U.running() and not T.journal().exists() and q['rev']==st['rev'],I.KS_CHANGED)
        record=st.get('keenetic',{}).get(ref)
        require(record,'Выберите подключённый Keenetic.')
        return st,record
    require(_ks_estimate_slots.acquire(False),'Проверка Keenetic занята.')
    try:
        with lock:
            st,record=current()
            sync=record.get('sync',{})
            if ref in st.get('paused',[]) or sync.get('hold'):return dict(status='paused')
            if ref in _ks_writing or ref in _ks_requests:return dict(status='applying')
            if sync.get('pending'):return dict(status='pending')
        saved=st.get('domainRouting',{})
        config=saved if q['config'] is None else q['config']
        # A list ID in a preview refers strictly to the same panel revision.
        # Never accept this short form on the save path.
        if isinstance(config,dict) and isinstance(config.get('lists'),list):
            known={g['id']:g for g in saved.get('lists',[])}
            require(len(config['lists'])<=64,I.KS_CHANGED)
            def expand(g):
                if isinstance(g,str):
                    require(g in known,I.KS_CHANGED)
                    return known[g]
                if not isinstance(g,dict) or set(g)!={'reuse','manual'}:return g
                # Only the manual pins changed. Reuse the authenticated
                # catalog in settings, including frozen/offline revisions.
                key,pins=g['reuse'],g['manual']
                require(isinstance(key,str) and key in known and 'catalog' in known[key] and
                        isinstance(pins,list) and len(pins)<=N.DOMAIN_ENTRIES and
                        all(isinstance(v,str) for v in pins),I.KS_CHANGED)
                old=known.pop(key)
                return N.catalog_group(old,pins,N.catalog_parts(old)[1],old['catalog']['auto'])
            config=dict(config,lists=[expand(g) for g in config['lists']])
        draft=N.domain_settings(config)
        if not draft['enabled']:return dict(status='paused')
        st=dict(st,domainRouting=draft)
        sources=ks_sources(st,ref,validated=draft)
        # Manual rows never change size. No router traffic for these lists.
        ips={v for s in sources for v in s['domains'] if I.ks_is_ip(v)}
        if not ips or not any('manual' in s for s in sources):
            return dict(source=len(ips),rows=len(ips))
        peers=[a for a,(_,client) in N.read_peers().items() if client==ref]
        require(len(peers)==1,'Не найден однозначный клиент Amnezia.')
        job=ks_job(st,ref,peers[0],False,sources=sources)
        report=ks_worker(job)['report']
        with lock:
            require(current()[1]==record and N.read_peers().get(peers[0],(None,None))[1]==ref,I.KS_CHANGED)
        return dict(source=len(ips),rows=report['ips'])
    finally:_ks_estimate_slots.release()

def ks_pipe(sock,notify):
    # The unprivileged worker can only report counters. Never reflect arbitrary
    # worker text, router responses or tokens into client status.
    try:
        with sock.makefile('rb') as events:
            while line:=events.readline(512):
                row=json.loads(line)
                if (set(row)!={'stage','done','total','cpu','mem','free','ms'} or row['stage'] not in I.KS_STAGES or
                        not all(type(row[k]) is int and 0<=row[k]<=2**40 for k in ('done','total','cpu','free','ms')) or
                        not 0<=row['done']<=row['total']<=4*I.KS_JOURNAL_PARTS or row['cpu']>100 or
                        type(row['mem']) not in (int,float) or not 0<=row['mem']<=100):break
                sock.sendall(b'1' if notify(row) else b'0')
    except (TypeError,ValueError,KeyError,OSError):pass
    finally:sock.close()

def ks_launch(job,run):
    if 'notify' not in job:return run(job,())
    inputs=dict(job)
    notify=inputs.pop('notify')
    parent,child=socket.socketpair()
    with parent,child:
        listener=threading.Thread(target=ks_pipe,args=(parent,notify),daemon=True)
        listener.start()
        try:return run(dict(inputs,meter=child.fileno()),(child.fileno(),))
        finally:
            child.close()
            listener.join(timeout=1)

def ks_guarded(job,box,steps):
    ref=job['ref']
    live=dict(id=secrets.token_hex(12),stop=False,progress={},undo=bool(job.get('rollback')))
    def notify(row):
        with lock:
            if _ks_live.get(ref) is not live:return False
            live['progress']=row
            return not live['stop']
    with lock:
        _ks_live[ref]=live
        _ks_writing[ref]=box
    try:
        # Allow a slow write, two complete reads and settling per step.
        # Keep time for a reversal even on small one-group updates.
        extra=180+steps*120+2*I.ks_ip_wait(len((job.get('sync') or {}).get('parts',{})))
        return ks_worker(dict(job,notify=notify,batchTime=extra))
    finally:
        with lock:
            _ks_live.pop(ref,None)
            _ks_writing.pop(ref,None)

def ks_rollback_ticket(ref,record):
    return I.ks_hash([ref,record['box'],record['sync']])

def ks_recovered(current,ref,journal,result,*,explicit=False):
    restored=I.ks_validate(result['state'])
    require(result.get('rolledBack') is True and not restored['auto'] and not restored['hold'] and
            not restored['pending'] and restored['scope']==journal['scope'] and
            restored['interface']==journal['interface'] and restored['parts'].keys()<=journal['parts'].keys(),I.KS_BAD)
    for k,p in restored['parts'].items():
        require(p['hashes'][0] in journal['parts'][k]['hashes'] and
                p['exclusive']==journal['parts'][k]['exclusive'],I.KS_BAD)
    with lock:
        st=current()
        record=st['keenetic'][ref]
        require(record.get('sync')==journal,I.KS_CHANGED)
        record.pop('synced',None)
        if restored['parts']:
            record['sync']=restored
            record.update(ks_synced(record,result))
        else:record.pop('sync',None)
        if explicit:st['rev']+=1
        N.save(st)
        _ks_retry.pop(ref,None)
        _ks_status.pop(ref,None)
        _ks_results.pop(ref,None)
        data=ks_dns_read(record,ref)
        if ks_dns_ready(data):
            data['stopped']=True
            try:ks_dns_write(ref,data)
            except OSError:_ks_retry[ref]='Не удалось приостановить очередь DNS.'
        _ks_changed.set()
        return dict(ok=True,rev=st['rev'],status=ks_status(st,ref))

def ks_rollback(q,current):
    ref=q['ref']
    with _ks_writer:
        if _domain_waiter.locked() or not busy.acquire(False):return False
        try:
            with lock:
                st=current()
                record=st['keenetic'][ref]
                journal=I.ks_validate(record['sync'])
                require(journal.get('rollback') and q['ticket']==ks_rollback_ticket(ref,record),I.KS_CHANGED)
            # Recovery does not depend on today's rules fitting on the device.
            job=ks_job(st,ref,q['address'],True)
            result=ks_guarded(dict(job,rollback=True),record['box'],3*len(journal['parts']))
            return ks_recovered(current,ref,journal,result,explicit=True)
        finally:busy.release()

def ks_worker(job):
    user=pwd.getpwnam('myproxy')
    # Allow one bounded FQDN read per distinct group in a DNS batch.
    timeout=95+job.get('batchTime',0)
    if job.get('verifyIps') and not job.get('ticket'):
        timeout+=4*sum(I.ks_kind(k)=='i' for k in (job.get('sync') or {}).get('parts',{}))
    if job.get('deviceOnly'):timeout=16
    elif job.get('warm') and not job.get('inventory'):
        timeout+=(len(job['warm'])-1)*I.KS_FQDN_TIMEOUT
    def run(inputs,descriptors):
        return sp.run(['/usr/bin/python3','-B',str(BASE/'ingress.py'),'--keenetic-sync'],
                 cwd=str(BASE),user=user.pw_uid,group=user.pw_gid,extra_groups=(),pass_fds=descriptors,
                 input=json.dumps(inputs),stdout=sp.PIPE,stderr=sp.DEVNULL,text=True,timeout=timeout,
                 env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    try:p=ks_launch(job,run)
    except sp.TimeoutExpired:
        raise Reject('Истекло время ожидания Keenetic. Снова проверьте состояние в карточке.') from None
    require(p.returncode==0 and len(p.stdout)<=400000,'Не удалось получить план Keenetic.')
    data=json.loads(p.stdout)
    require(isinstance(data,dict),I.KS_BAD)
    if 'error' in data:raise Reject(data['error'][:200])
    return data

def ks_device(ref,current):
    # Bootstrap clients connected before device information was available.
    # Most cards already have the result from the last probe or sync.
    with lock:
        st=current()
        record=st.get('keenetic',{}).get(ref)
        require(record,I.KS_CHANGED)
        device=ks_device_read(ref,record)
        if device or record.get('sync',{}).get('hold'):return dict(device=device)
        now=time.monotonic()
        binding=ks_device_binding(ref,record)
        last=_ks_device_requests.get(ref)
        if last and last[0]==binding and last[1]>now:return dict(device={})
        access=T.open_keenetic(st,ref)
        if not _ks_device_slots.acquire(False):return dict(device={})
        # Coalesce concurrent requests and back off briefly after failure.
        pending=(binding,now+60)
        _ks_device_requests[ref]=pending
    try:
        device=I.ks_device_fields(ks_worker(dict(access,deviceOnly=True)))
        with lock:
            fresh=current().get('keenetic',{}).get(ref)
            require(fresh and ks_device_binding(ref,fresh)==binding,I.KS_CHANGED)
            if _ks_device_requests.get(ref) is not pending:return dict(device=ks_device_read(ref,fresh))
            ks_device_save(ref,fresh,device)
            return dict(device=device)
    finally:
        _ks_device_slots.release()

def ks_execute(q,current,background=False,queued=False):
    ref=q['ref']
    clear=q.get('clear',False)
    require(type(clear) is bool,I.KS_BAD)
    if q['op']=='keenetic_apply':
        require(type(q.get('auto')) is type(q.get('exclusive')) is bool and (not clear or not q['auto']) and
                (background or isinstance(q.get('ticket'),str) and re.fullmatch('[0-9a-f]{64}',q['ticket'])),I.KS_BAD)
    with lock:
        st=current()
        require(ref in st.get('keenetic',{}),'Сначала сохраните токен Keenetic.')
        before=st['keenetic'][ref]
        previous=before.get('sync')
        if previous:I.ks_validate(previous)
        require(not clear or previous,'Нет сохранённых списков MyProxy.')
        if background:
            require(previous and previous['auto'] and not previous['hold'] and
                    (not previous['pending'] or I.ks_relink_candidate(previous)),I.KS_BAD)
    job=ks_job(st,ref,q['address'],clear)
    if 'ipLimit' in q:
        limit=I.ks_ip_limit(q)
        job.update(ipLimit=limit,resize=job['resize'] or limit!=job['ipLimit'])
    if background and previous['pending']:job['relink']=True
    last=_ks_status.get(ref)
    if (last and last[0]==before['box'] and last[1].get('ipError') or
        previous and previous['hold'] and q['op']=='keenetic_apply' and not clear):
        job['verifyIps']=True
    if q['op']=='keenetic_compare':
        result=ks_worker(dict(job,compare=True))
        with lock:
            require(current()['keenetic'][ref]==before,I.KS_CHANGED)
        return dict(ok=True,matches=result['matches'],total=result['total'])
    job['exclusive']=q.get('exclusive',(previous or {}).get('exclusive',True))
    preview=ks_worker(dict(job,alternatives=q['op']=='keenetic_preview'))
    # A user can edit rules or pause automatic updates during a slow read.
    # Only reserve the writer when a change is actually needed. Revalidate
    # the revision, client and ownership state under the lock below.
    reserve=queued or (background and preview['report']['changed'] and preview['report']['canApply'])
    if not reserve:return ks_commit(q,current,job,before,preview,background)
    with _ks_writer:
        # Give a pending panel save priority over the next router. A skipped
        # write is replanned from current settings by ks_background.
        if _domain_waiter.locked() or not busy.acquire(False):return False
        try:return ks_commit(q,current,job,before,preview,background)
        finally:busy.release()

def ks_commit(q,current,job,before,preview,background):
    ref=q['ref']
    clear=q['clear']
    previous=before.get('sync')
    report=preview['report']
    journal=I.ks_validate(preview['journal'])
    with lock:
        st=current()
        record=st['keenetic'][ref]
        require(record==before,I.KS_CHANGED)
        ks_device_save(ref,record,preview.get('device'))
        if 'ipError' in preview:
            _ks_status[ref]=(record['box'],dict(checked=int(time.time()),ipError=preview['ipError']))
        if q['op']=='keenetic_preview':
            # Older bindings have only hashes. Keep the verified counts in
            # memory after a read, without saving settings or applying the plan.
            counts=ks_synced(record,preview)
            if counts and not ks_synced(record):
                last=_ks_status.get(ref)
                info=last[1] if last and last[0]==record['box'] else {}
                _ks_status[ref]=(record['box'],dict(info,**counts))
            return dict(ok=True,plan=report,status=ks_status(st,ref),rev=st['rev'])
        require(background or q['ticket']==report['ticket'],I.KS_CHANGED)
        require(not report.get('confirmExpansion') or not background and q.get('allowExpansion') is True,
                'Нужны дополнительные IP. В карточке Keenetic откройте «Синхронизация» и подтвердите расширение. На роутере всё без изменений.')
        require(not background or not report['load']['review'],
                'Большое изменение списков. Проверьте объём в разделе «Синхронизация» и подтвердите вручную.')
        require(report['canApply'],'Маршрутизация в MyProxy выключена. Списки на роутере сохранены.')
        if background and not report['changed']:
            info=dict(checked=int(time.time()),**ks_synced(record,preview))
            if 'ipError' in preview:info['ipError']=preview['ipError']
            _ks_status[ref]=(record['box'],info)
            ks_dns_checkpoint(record,ref,job,False)
            return
        if report['changed']:
            # Durable allowlist of only the old, intermediate and intended
            # versions. A dropped response cannot turn an unknown list into ours.
            if not q['auto']:journal['auto']=False
            record['sync']=journal
            N.save(st)
    work=dict(job,ticket=report['ticket'],auto=q['auto'])
    if report['changed']:
        result=ks_guarded(work,before['box'],report['load']['steps'])
        if result.get('recoveryNeeded'):
            # A blocked rollback must not restart as an automatic relink.
            with lock:
                st=current()
                record=st['keenetic'][ref]
                require(record.get('sync')==journal,I.KS_CHANGED)
                record['sync']['auto']=False
                if result.get('baselineLost'):record['sync'].pop('rollback',None)
                N.save(st)
                _ks_results[ref]=(record['box'],dict(applyError=result['reason'][:200]))
            raise Reject(result['reason'][:200])
        if result.get('untouched'):
            with lock:
                st=current()
                require(st['keenetic'][ref].get('sync')==journal,I.KS_CHANGED)
                st['keenetic'][ref]=before
                msg=result['reason'][:146]+' Изменения не записаны.'
                if result.get('cancelled'):
                    if previous:previous['auto']=False
                    _ks_results[ref]=(before['box'],dict(applyError=msg))
                N.save(st)
            raise Reject(msg)
        if result.get('rolledBack'):
            ks_recovered(current,ref,journal,result)
            msg=result['reason'][:112]+' Откат выполнен. Автосинхронизация на паузе.'
            _ks_results[ref]=(before['box'],dict(applyError=msg))
            raise Reject(msg)
    else:result=ks_worker(work)
    finished=I.ks_validate(result['state'])
    require(not finished['pending'] and finished['scope']==journal['scope'] and
            finished['interface']==journal['interface'] and finished['auto']==q['auto'] and
            not finished['hold'] and finished['exclusive']==q['exclusive'] and finished['parts'].keys()<=journal['parts'].keys() and
            bool(finished['parts'])!=bool(clear or report['waiting']),I.KS_BAD)
    with lock:
        st=current()
        record=st['keenetic'][ref]
        require(record.get('sync')==(journal if report['changed'] else previous),I.KS_CHANGED)
        # A preview, cancellation or rollback must keep the last committed limit.
        # It belongs to the client, even when its managed groups are cleared.
        if not clear:record['ipLimit']=job['ipLimit']
        record.pop('synced',None)
        if clear or (report['waiting'] and not q['auto']):
            record.pop('sync',None)
        else:
            record['sync']=finished
            record.update(ks_synced(record,result))
        if result.get('ipError'):_ks_status[ref]=(record['box'],dict(checked=int(time.time()),ipError=result['ipError']))
        else:_ks_status.pop(ref,None)
        if not background:st['rev']+=1
        N.save(st)
        _ks_results.pop(ref,None)
        _ks_retry.pop(ref,None)
        ks_dns_checkpoint(record,ref,job,not background)
        _ks_changed.set()
        return dict(ok=True,rev=st['rev'],status=ks_status(st,ref),plan=report)

def ks_due(st,schedule,now):
    """Changed clients are due immediately. The periodic check catches drift."""
    live=set()
    for ref,record in st.get('keenetic',{}).items():
        sync=record.get('sync',{})
        if not sync.get('auto') or sync['hold'] or ref in st.get('paused',[]):continue
        if sync['pending'] and not (I.ks_relink_candidate(sync) and N.domain_enabled(st)):continue
        live.add(ref)
        # Only saved, relevant rule changes reset this timer.
        signature=I.ks_hash([ks_sources(st,ref),I.ks_ip_limit(record),N.domain_enabled(st),st.get('endpoint'),
                             st.get('clientEntries',{}).get(ref),record['box'],sync.get('exclusive',True),sync['pending']])
        if ref not in schedule or schedule[ref][0]!=signature:
            schedule[ref]=(signature,now)
    for ref in set(schedule)-live:schedule.pop(ref)
    for ref,(_,due) in sorted(schedule.items(),key=lambda row:row[1][1]):
        if due<=now:return ref

def ks_background(st,ref):
    record=st['keenetic'][ref]
    retry=300
    try:
        peers=[(addr,name) for addr,(name,key) in N.read_peers().items() if key==ref]
        require(len(peers)==1,'Не найден однозначный клиент Amnezia.')
        addr,name=peers[0]
        def current():
            fresh=N.settings()
            require(not U.running() and not T.journal().exists() and fresh['rev']==st['rev'] and
                    fresh.get('clientEntries',{}).get(ref)==st.get('clientEntries',{}).get(ref) and
                    N.read_peers().get(addr)==(name,ref),I.KS_CHANGED)
            return fresh
        q=dict(op='keenetic_apply',address=addr,ref=ref,auto=True,
               exclusive=record['sync'].get('exclusive',True),clear=False)
        if ks_execute(q,current,True) is False:retry=1
        elif _ks_status.get(ref,(None,{}))[1].get('ipError'):retry=30
    except Exception as exc:
        with lock:
            if N.settings()['rev']!=st['rev']:return time.monotonic()
        msg=str(exc) if isinstance(exc,(Reject,I.Stop)) else 'Проверка Keenetic не завершена.'
        last=_ks_status.get(ref)
        prior=last[1].get('ipError') if last and last[0]==record['box'] else None
        _ks_status[ref]=(record['box'],dict(error=msg[:200],checked=int(time.time()),ipError=prior))
        retry=60
    return time.monotonic()+retry

def ks_tick(schedule,pool=None,running=None,*,jobs=False,deadlines=None):
    if busy.locked():return
    with lock:
        if U.running() or T.journal().exists():return
        st=N.settings()
    now=time.monotonic()
    ks_due(st,schedule,now)
    # Keep only the latest version per client. A response for an older
    # version cannot postpone a new change by five minutes.
    for url,(ref,signature,future) in list((running or {}).items()):
        if not future.done():continue
        del running[url]
        if signature is None:
            if future.exception() is not None:_ks_retry[ref]='Не удалось завершить задание Keenetic.'
            continue
        if ref in schedule and schedule[ref][0]==signature:
            schedule[ref]=(signature,future.result() if not future.exception() else now+60)
    if jobs:
        # Confirmed requests have priority over automatic writes and DNS.
        with lock:
            for ref,(box,q) in list(_ks_requests.items()):
                record=st.get('keenetic',{}).get(ref)
                if not record or record['box']!=box:
                    _ks_requests.pop(ref,None)
                    continue
                url=record['url']
                if url in running:continue
                future=pool.submit(ks_submit,ref)
                running[url]=(ref,None,future)
                future.add_done_callback(lambda done:_ks_changed.set())
    for ref,(signature,due) in sorted(schedule.items(),key=lambda item:item[1][1]):
        if due>now:continue
        if pool is None:
            schedule[ref]=(signature,ks_background(st,ref))
            continue
        url=st['keenetic'][ref]['url']
        if url in running:continue
        future=pool.submit(ks_background,st,ref)
        running[url]=(ref,signature,future)
        schedule[ref]=(signature,float('inf'))
        future.add_done_callback(lambda done:_ks_changed.set())
    if jobs and N.domain_enabled(st):
        for ref,record in st.get('keenetic',{}).items():
            url=record['url']
            if url in running or ref in _ks_retry or ref in st.get('paused',[]):continue
            data=ks_dns_read(record,ref)
            if not ks_dns_ready(data):continue
            if data.get('after',0)>time.time():
                if deadlines is not None:deadlines.append(data['after'])
                continue
            future=pool.submit(ks_dns_step,st,ref)
            running[url]=(ref,None,future)
            future.add_done_callback(lambda done:_ks_changed.set())
    return True

def watch_keenetic():
    from concurrent.futures import ThreadPoolExecutor
    schedule={}
    running={}
    last=None
    retry=float('inf')
    with ThreadPoolExecutor(max_workers=4,thread_name_prefix='keenetic') as pool:
        while True:
            if _ks_changed.is_set():
                _ks_changed.clear()
                last=None  # Manual DNS requests don't touch routes.json.
            try:
                # Do not parse every list and DNS checkpoint on idle ticks.
                stat=N.CONF.stat()
                stamp=(stat.st_ino,stat.st_mtime_ns)
                due=any(due<=time.monotonic() for _,due in schedule.values())
                if (last!=stamp or due or _ks_requests or time.time()>=retry or
                        any(f.done() for _,_,f in running.values())):
                    deadlines=[]
                    if ks_tick(schedule,pool,running,jobs=True,deadlines=deadlines):
                        last=stamp
                        retry=min(deadlines,default=float('inf'))
            except Exception:
                _ks_changed.wait(15)
                continue
            _ks_changed.wait(2)


def manage_keenetic(q,queued=False):
    require(I.keenetic_fields(q) and T.valid_ref(q['ref']) and isinstance(q['address'],str),
            'Проверьте данные клиента Keenetic.')
    op,ref=q['op'],q['ref']
    def current():
        st=N.settings()
        require(not U.running() and not T.journal().exists() and st['rev']==q['rev'] and
                N.read_peers().get(q['address'])==(q['previous'],ref),
                'Клиент или настройки изменились. Откройте карточку заново.')
        return st
    if op=='keenetic_device':return ks_device(ref,current)
    if op=='keenetic_rollback' and queued:return ks_rollback(q,current)
    if op in ('keenetic_preview','keenetic_apply','keenetic_compare'):return ks_execute(q,current,queued=queued)
    with lock:
        st=current()
        if op=='keenetic_store':
            access=dict(url=I.keenetic_url(q['url']),token=I.keenetic_token(q.pop('credential')))
            prior=st.get('keenetic',{}).get(ref,{})
            require(not prior.get('sync') or prior['url']==access['url'],
                    'Для смены адреса сначала отключите привязку старого роутера.')
        else:
            require(ref in st.get('keenetic',{}),'Для этого клиента токен Keenetic не сохранён.')
            if op in ('keenetic_start','keenetic_rollback'):return ks_start(q,st)
            if op=='keenetic_dns':return ks_dns_force(st,ref)
            if op=='keenetic_pause':
                record=st['keenetic'][ref]
                require(record.get('sync'),'Синхронизация ещё не настроена.')
                record.update(ks_synced(record,ks_status(st,ref)))
                record['sync']['auto']=False
                if not record['sync']['parts'] and not record['sync']['pending']:
                    record.pop('sync')
                    record.pop('synced',None)
                _ks_status.pop(ref,None)
                st['rev']+=1
                N.save(st)
                data=ks_dns_read(record,ref)
                if ks_dns_ready(data):
                    data['stopped']=True
                    ks_dns_write(ref,data)
                return dict(ok=True,rev=st['rev'],status=ks_status(st,ref))
            if op=='keenetic_forget':
                require(q['confirm']==q['previous'],'Подтвердите удаление доступа Keenetic.')
                _ks_status.pop(ref,None)
                _ks_device_requests.pop(ref,None)
                del st['keenetic'][ref]
                if not st['keenetic']:st.pop('keenetic')
                st['rev']+=1
                N.save(st)
                try:ks_device_path(ref).unlink(missing_ok=True)
                except OSError:pass
                _ks_results.pop(ref,None)
                _ks_retry.pop(ref,None)
                ks_dns_write(ref,None)
                return dict(ok=True,rev=st['rev'])
            access=T.open_keenetic(st,ref)
    # A failed or timed out check must never replace a working credential.
    # Never hold the routing lock while waiting on the remote router.
    counts=probe_keenetic(access).copy()
    device=counts.pop('device',None)
    with lock:
        st=current()
        if op=='keenetic_store':
            counts=ks_synced(prior,ks_status(st,ref)) if prior.get('sync') else {}
            T.store_keenetic(st,ref,**access)
            if 'ipLimit' in prior:st['keenetic'][ref]['ipLimit']=I.ks_ip_limit(prior)
            if prior.get('sync'):st['keenetic'][ref].update(sync=prior['sync'],**counts)
            _ks_status.pop(ref,None)
            st['rev']+=1
            N.save(st)
        _ks_device_requests.pop(ref,None)
        ks_device_save(ref,st['keenetic'][ref],device)
        return dict(ok=True,url=access['url'],rev=st['rev'],checkedAt=int(time.time()),
                    status=ks_status(st,ref),**counts)

def ingress6():
    try:
        addr=ip.IPv6Address(R.route('-6','2606:4700:4700::1111')[1])
        if addr.is_global and not addr.scope_id and addr in ip.ip_network('2000::/3'):
            return str(addr)
    except (RuntimeError,ValueError,KeyError,IndexError,OSError,sp.SubprocessError):pass

def ipv6_issue(request,status):
    require(request.get('checkIPv6') is True,'Подключение по IPv6 не удалось. Обновите страницу для диагностики или выберите обратное подключение по IPv4.')
    require(status in ('no_ingress','no_address','duplicate','tentative','missing_gateway','no_route',
                       'invalid_source','no_reply','no_ping','check_failed'),'Не удалось проверить IPv6.')
    return {'ipv6':{'status':status}}

def channel_request(q,st):
    """Use a saved login only on its own VPS and with its original SSH host key."""
    require(set(q)=={'op','rev','id','owner','name','code','reverse4','via','remember','keyPass','allowUnverified'}
            and type(q['id']) is int and q['id']>0 and type(q['reverse4']) is bool
            and isinstance(q['name'],str) and isinstance(q['keyPass'],str),'Проверьте параметры второго канала.')
    source=st['nodes'].get(str(q['id']))
    mode='reverse4' if q['reverse4'] else 'ssh6'
    require(q['rev']==st['rev'] and source and source.get('ownerKey') and source['ownerKey']==q['owner']
            and P.parallel(source,mode),
            'Исходное подключение изменилось. Откройте сервер заново.')
    require('sshAccess' in source,'На этом VPS нет сохранённого доступа SSH. Введите его вручную.')
    via=T.validate_path(st,q['via'],[q['id']],ssh=True)
    entry=T.open_ssh(source)
    require(bool(q['keyPass'])==entry['locked'],'Проверьте пароль закрытого ключа SSH.')
    # SSH may originally have used IPv6. The public IPv4 is bound to the
    # encrypted record too, and sshops checks the pin before authenticating.
    return dict(op='add',rev=st['rev'],host=source['ip'],port=entry['port'],user=entry['user'],
                fingerprint=entry['fingerprint'],credential=entry['secret'],keyPass=q['keyPass'],
                name=q['name'],code=q['code'],via=via,remember=q['remember'],reverse4=q['reverse4'],
                checkIPv6=not q['reverse4'],allowUnverified=q['allowUnverified'])

def add(request):
    with lock:
        st=N.settings()
        if request['op']=='channel_add':
            request=channel_request(request,st)
        reverse=request.get('reverse4',False)
        require(type(reverse) is bool,'Проверьте способ подключения.')
        mode='reverse4' if reverse else 'ssh6'
        if not reverse:
            local6=ingress6()
            if not local6:return ipv6_issue(request,'no_ingress')
        ssh=pinned(request,st)
        pending=P.pending()
        if pending:
            require(not (pending.get('change','reverse4')==mode and pending['ip']==ssh['host']) and
                    pending['name'].lower()!=request['name'].strip().lower(),
                    'Сначала завершите подключение по коду или отзовите код.')
        if reverse:
            require(ip.ip_address(ssh['host']).version==4 and not request.get('allowUnverified'),
                    'Для обратного подключения укажите публичный IPv4 выходного VPS.')
            peer=dict(peer4=P.route4(ssh['host'])[1])
        else:peer=dict(peer6=local6)
        title=request['name'].strip()
        require(P.valid_server_name(title) and all(x['name'].lower()!=title.lower() for x in st['nodes'].values()),'Укажите уникальное имя сервера.')
        target=code(request['code'])
        p=prefix(request['prefix']) if request.get('prefix') else None
        require(not p or p not in N.prefix_index(st),'Этот префикс уже используется.')
        login=ssh_login(request)
        require(type(request.get('remember',False)) is bool,'Проверьте выбор сохранения SSH.')
        allow=request.get('allowUnverified',False)
        require(type(allow) is bool and 'confirmIPv6' not in request,'Повторите проверку IPv6.')
        if allow:
            require(request.get('checkIPv6') is True and request.get('rev')==st['rev'],
                    'Настройки изменились. Обновите страницу и повторите проверку.')
        if request.get('remember'):T.vault_key(True)
        slots=P.candidates(st)
        private,pub=P.keypair()
        keys=P.shared()
        if not reverse:
            # The SSH host may only identify one of the two addresses. Keep
            # this set on the ingress and check both before installing.
            ssh['occupied']=[ip for row in P.address_scope(st,mode)['nodes'].values()
                             for ip in (row['ip'],row.get('v6')) if ip]
        ssh.update(**login,allowUnverified=allow,payload=dict(**peer,slots=slots,peerkey=pub,shared=keys))
    data=user_ssh(ssh)
    if 'ipv6' in data:return ipv6_issue(request,data['ipv6'])
    with lock:
        st=N.settings()
        scope=P.address_scope(st,mode)
        v4=netparse(data['v4'],scope)
        v6=None if reverse else netparse(data['v6'],scope)
        require(ip.ip_address(v4).version==4 and (reverse or ip.ip_address(v6).version==6)
                and netparse(request['host'],scope) in (v4,v6),'Проверьте адреса сервера.')
        n=data['n']
        require(type(n) is int and n in slots and str(n) not in st['nodes'],'Неверный номер канала.')
        if reverse:require(n in P.candidates(st),'Проверенный порт или подсеть уже заняты. Проверьте установку на выходном VPS.')
        if reverse:P.log_ports(E.pair_message(n))
        cfg=P.ingress(n,v4,mode,v6)
        if reverse:require(cfg['v4']==peer['peer4'],'Проверьте исходный IPv4.')
        else:require(cfg['v6']==local6,'Проверьте исходный IPv6.')
        try:
            P.configure(n,cfg,private,R.key(data['pub']),keys)
            P.start(n)
            node=dict(name=title,code=target,ip=v4,v6=v6,builtIn=False,suggest=p,transport=mode,ownerKey=P.fingerprint(pub),externalPort=cfg['peerport'])
            if reverse:node['fingerprint']=P.fingerprint(data['pub'])
            N.register_exit(st,n,node)
            if request.get('remember'):
                remember(st['nodes'][str(n)],ssh,data['kind'])
                T.set_path(st,'ssh:'+str(n),ssh['via'])
            st['rev']+=1
            N.save(st)
        except Exception:
            N.detach(n,None)
            P.clear(n)
            raise
    return {'added':n}
def repair_ssh(q):
    require(set(q)=={'op','rev','id','owner','keyPass'} and isinstance(q['keyPass'],str),
            'Проверьте параметры восстановления.')
    n,owner=q['id'],q['owner']
    with lock:
        st=N.settings()
        require(q['rev']==st['rev'] and not P.pending(),'Обновите страницу и завершите открытые приглашения.')
        if repair_check(st,n,owner):return dict(working=True)
        row=st['nodes'][str(n)]
        entry=T.open_ssh(row)
        require(bool(q['keyPass'])==entry['locked'],'Проверьте пароль ключа SSH.')
        requested_via=T.path_for(st,'ssh:'+str(n))
        host,via=saved_ssh_path(row,entry,requested_via)
        ssh=dict(op='repair',host=host,port=entry['port'],via=via,exclude=[n],
                 **ssh_login(dict(user=entry['user'],credential=entry['secret'],fingerprint=entry['fingerprint'],keyPass=q['keyPass'])))
        gateway=P.route4(row['ip'])[1]
        offer=E.PortOffer(gateway,row['ip'],repair_slots(st),390,P.log_ports)
    committed=None
    started=time.monotonic_ns()
    try:
        def confirm(packet):
            nonlocal committed
            with lock:
                index=packet['slot']
                require(offer.confirmed(index,packet['proof']),'Выход не подтвердил проверку UDP.')
                offer.close()
                committed=apply_pair(st,n,owner,index,packet['pub'])
                return committed
        ssh['payload']=dict(n=n,exit=row['ip'],gateway=gateway,owner=owner,previous=row['externalPort'],**offer.params())
        answer=user_ssh(ssh,confirm=confirm,saved_ipv4=row['ip'],requested_via=requested_via)
        require(committed and answer.get('ok') is True,'Выход не подтвердил изменение портов.')
        service='ssh:'+str(n)
        service_issue(service,service_stamp(st,service,row['sshAccess']),started)
        return committed
    finally:offer.close()

def repair_target(st,n,owner):
    row=st['nodes'].get(str(n))
    require(type(n) is int and 1<=n<=220 and row and owner and owner==row.get('ownerKey')
            and not row.get('imported') and row.get('transport')=='reverse4' and P.paired(n,row)
            and not row.get('relocated') and not N.exit_off(st,n) and row.get('fingerprint'),
            'Выберите включённый сервер с обратным подключением по IPv4.')
    require(cmd('systemctl','is-active',managed_unit(n),soft=True)=='active' and n not in N._broken_bridges,
            'Сначала проверьте службу туннеля и подключение Amnezia на входном VPS.')
    return row

def repair_check(st,n,owner):
    row=repair_target(st,n,owner)
    status=N.health.read(n,row)[0]
    if status in ('up','recovering'):return True
    require(status=='down','Дождитесь подтверждения недоступности выхода.')
    try:value=N.external_ip(n,row['ip'])
    except N.DomainError:
        # An Internet failure beyond a working tunnel is not a port failure.
        require(N.tunnel_unreachable(n),
                'Сам туннель отвечает. Проверьте выход в интернет на VPS. Порты не изменены.')
        return False
    require(value==row['ip'],'Проверьте внешний IPv4 выхода.')
    N.health.record(n,row,value)
    N.recheck.set()
    return True

def repair_slots(st):
    # No interface or /30 is allocated during a port change.
    taken=P.occupied_pairs(st)
    return [i for i in range(1,221) if i not in taken and str(i) not in st['nodes']]

def apply_pair(st,n,owner,index,pub):
    # The caller holds the controller lock and has verified the UDP receipt.
    row=repair_target(st,n,owner)
    require(E.pair_ok(index) and index in repair_slots(st) and P.fingerprint(pub)==row['fingerprint']
            and not T.journal().exists() and N.settings()['rev']==st['rev'],
            'Подключение изменилось. Повторите проверку.')
    folder=path(n)
    files={name:(folder/name).read_text() for name in T.LINK_FILES}
    old=json.loads(files['settings.json'])
    fields=T.fields(files['link.conf'])
    iface=N.ifname(n)
    tools=[B/'musl',B/'awg']
    def show(field):return cmd(*tools,'show',iface,field,masked=True,timeout=3)
    require(old['role']=='ru' and old['transport']=='reverse4' and old['local']==N.src(n)
            and old['other']==N.other(n) and old['peer4']==old['exit4']==row['ip']
            and P.route4(row['ip'])==(old['wan'],old['v4']) and old['peerport']==row['externalPort']
            and old['port']==53200+row.get('portPair',n) and str(old['port'])==fields['ListenPort']==show('listen-port')
            and fields['PublicKey']==pub==show('peers') and fields['PrivateKey']==files['private'].strip()
            and P.fingerprint(show('public-key'))==owner==P.fingerprint(T.public_key(files['private'].strip())),
            'Проверьте ключи, адреса и порты существующего туннеля.')
    fresh=E.pair(old,index)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        try:sock.bind(('0.0.0.0',fresh['port']))
        except OSError:raise Reject('Новый порт входа уже занят. Повторите проверку.') from None
    link,count=re.subn(r'(?m)^ListenPort[ \t]*=[ \t]*[0-9]+[ \t]*$',f"ListenPort = {fresh['port']}",files['link.conf'])
    require(count==1 and 'Endpoint' not in fields,'Проверьте профиль обратного подключения.')
    rules=N.outbound_guard(n,fresh)
    N.nft(rules,check=True)
    updated=dict(row,externalPort=fresh['peerport'],portPair=index)
    after=dict(st,rev=st['rev']+1,nodes={**st['nodes'],str(n):updated})
    put(T.journal(),json.dumps(dict(rev=st['rev'],undo={str(n):files})))
    try:
        N.nft(rules)
        cmd(*tools,'set',iface,'listen-port',str(fresh['port']),masked=True,timeout=5)
        # After a long outage AWG may wait 4–6 s before the next handshake.
        # Stop on the first reply, allowing two complete retry intervals.
        require(show('listen-port')==str(fresh['port']) and
                any(cmd('ping','-4','-n','-I',iface,'-c','1','-W','2',N.other(n),timeout=4,soft=True) is not None
                    for _ in range(6))
                and show('endpoints').split()==[pub,row['ip']+':'+str(fresh['peerport'])]
                and N.external_ip(n,row['ip'])==row['ip'],'Не удалось подтвердить подключение на новых портах.')
        put(folder/'link.conf',link)
        put(folder/'settings.json',json.dumps(fresh))
        N.save(after)
    except Exception:
        for name in ('settings.json','link.conf'):put(folder/name,files[name])
        cmd('systemctl','restart',managed_unit(n),timeout=55)
        T.journal().unlink()
        raise Reject('Проверка нового подключения не пройдена. На входе возвращены прежние порты.') from None
    T.journal().unlink()
    N.health.record(n,updated,row['ip'])
    N.recheck.set()
    P.log_ports(E.pair_message(index))
    return dict(applied=True,node=n,slot=index,ip=row['ip'])

def change_transport(q,st):
    """The installer can only switch the existing, pinned pair selected by the admin."""
    req=q.copy()
    stage=req.pop('stage')
    v6=req.pop('v6','')
    receipt=N.ROOT/'.transport-result.json'
    d=json.loads(receipt.read_text()) if stage=='status' and receipt.exists() else P.pending()
    pub=P.verify(req,d)
    require(d.get('change') and not req['used'] and stage in ('check','apply','status'),'Неверный код переключения.')
    n=d['node'];mode=d['change'];key=str(n)
    row=st['nodes'].get(key)
    require(row and row.get('ownerKey')==d['owner'] and row['ip']==d['ip'] and
            P.paired(n,row) and not row.get('imported'),'Привязка сервера изменилась.')
    folder=N.path(n)
    files={name:(folder/name).read_text() for name in T.LINK_FILES}
    old=json.loads(files['settings.json'])
    values=T.fields(files['link.conf'])
    require(pub==values['PublicKey'] and P.fingerprint(T.public_key(files['private'].strip()))==d['owner']
            and old['transport']==row['transport'] and old['local']==N.src(n) and old['peerport']==row['externalPort']
            and old['port']==53200+row.get('portPair',n) and old['exit4']==row['ip'],'Проверьте принадлежность туннеля.')
    result=dict(node=n,mode=mode,peer=d['peer'],ip=row['ip'],owner=d['owner'])
    if stage=='status':
        require(d.get('ready')==v6 and d.get('attempted'),'Нет результата переключения.')
        return dict(result,applied=row['transport']==mode and (not v6 or old.get('peer6')==v6))
    require(st['rev']==d['rev'] and not N.exit_off(st,n) and P.parallel(row,mode),
            'Настройки изменились. Создайте новый код.')
    scope=P.address_scope(st,mode)
    addr=netparse(row['ip'],scope)
    if mode=='ssh6':
        require(netparse(v6,scope)==v6 and ip.ip_address(v6).version==6,'Проверьте IPv6 выхода.')
    else:require(v6=='','Проверьте способ подключения.')
    fresh=P.ingress(n,addr,mode,v6 or None)
    if 'portPair' in row:fresh=E.pair(fresh,row['portPair'])
    require(fresh.get('v6',fresh['v4'])==d['peer'],'Изменился адрес входа.')
    updated=dict(row,transport=mode,v6=v6 or None)
    if mode=='reverse4':
        updated['fingerprint']=P.fingerprint(pub)
        if row.get('sshAccess',{}).get('host')==row.get('v6'):updated['v6']=row.get('v6')
    else:updated.pop('fingerprint',None)
    if 'sshAccess' in row:T.open_ssh(updated)
    unit=f'mp-tunnel@{n}.service'
    require(cmd('systemctl','is-active',unit,soft=True)=='active','Включите туннель.')
    rules=N.outbound_guard(n,fresh)
    N.nft(rules,check=True)
    if stage=='check':
        P.store(dict(d,ready=v6))
        return dict(result,ready=True)
    require(d.get('ready')==v6,'Повторите проверку параметров.')
    # Never accept a replay as a second switch. A lost reply can be checked
    # with the same credential, but cannot authorize any further action.
    put(receipt,json.dumps(dict(d,attempted=True,until=int(time.time())+600)))
    P.store(None)
    endpoint=('['+v6+']' if v6 else addr)+':'+str(fresh['peerport'])
    link=re.sub(r'(?m)^Endpoint\s*=.*\n?', '', files['link.conf'])
    if mode=='ssh6':link=link.rstrip()+'\nEndpoint = '+endpoint+'\n'
    after=dict(st,rev=st['rev']+1,nodes={**st['nodes'],key:updated})
    # This is the same journal as a selective restore. The controller lock
    # protects the short trial and routes.json is the atomic commit point.
    put(T.journal(),json.dumps(dict(rev=st['rev'],undo={key:files})))
    try:
        N.nft(rules)
        awg=[B/'musl',B/'awg']
        cmd(*awg,'set',N.ifname(n),'peer',pub,'endpoint',endpoint,masked=True,timeout=5)
        require(N.external_ip(n,addr)==addr and
                cmd(*awg,'show',N.ifname(n),'endpoints',masked=True,timeout=3).split()==[pub,endpoint],
                'Выход не подтвердил новый маршрут.')
        put(folder/'link.conf',link)
        put(folder/'settings.json',json.dumps(fresh))
        N.save(after)
    except Exception:
        for name in ('settings.json','link.conf'):put(folder/name,files[name])
        cmd('systemctl','restart',unit,timeout=55)
        T.journal().unlink()
        raise
    T.journal().unlink()
    N.health.record(n,updated,addr)
    N.recheck.set()
    return dict(result,applied=True)

def probe_issue(n,row):
    # A failed HTTPS probe alone does not prove a disconnected VPN.
    # Never send raw command output, profile fields or key material to a browser.
    if row.get('imported')=='xray':
        return 'Не удалось проверить выход через Xray. Проверьте срок подписки и адрес сервера.'
    try:
        def read(key):
            answer=cmd(B/'musl',B/'awg','show',N.ifname(n),key,soft=True,masked=True,timeout=2)
            if not answer or len(answer.splitlines())!=1:raise ValueError()
            return answer.split()[1:]
        last,=read('latest-handshakes')
        last=int(last)
        if last>0:
            age=max(0,int(time.time())-last)
            if age<210:
                return 'Туннель недавно отвечал, но внешний IPv4 не подтверждён. Проверьте доступ в интернет через этот сервер.'
            return 'Последний обмен ключами был '+str(age//60)+' мин назад. Сейчас подтвердить выход не удалось.'
        if last==0:
            rx,tx=map(int,read('transfer'))
            label='Сервер'
            if row.get('imported')=='awg':
                endpoint,=read('endpoints')
                host,_,port=endpoint.rpartition(':')
                if str(ip.ip_address(host.strip('[]')))==row.get('ip') and port.isdecimal() and 0<int(port)<65536:
                    label=host+' (UDP '+str(int(port))+')'
            if tx>0 and rx==0:
                hint='Проверьте, действует ли конфиг и не используется ли он на другом устройстве.' if row.get('imported') else 'Проверьте адрес и доступность UDP на обоих серверах.'
                return label+' · AmneziaWG отправляет пакеты. С запуска туннеля принято 0 байт, обмена ключами ещё не было. '+hint
            return label+' · AmneziaWG ещё не завершила обмен ключами. Проверьте параметры подключения.'
    except (OSError,RuntimeError,ValueError,IndexError,TypeError,sp.SubprocessError):
        pass
    return 'Не удалось подтвердить внешний IPv4 и проверить состояние туннеля.'

def probe(n,st):
    row=st['nodes'][str(n)]
    require(not N.exit_off(st,n),'Сервер выключен. Сначала включите его.')
    suffix=' Назначения не изменены.'
    if n:
        try:
            if row.get('imported'):N.start_import(n,row)
            pid,ns,_,_=N.namespace()
            N.attach(n,pid,ns)
        except Exception:
            raise Reject('Не удалось подготовить туннель. Проверьте сервер и подключение Amnezia.'+suffix) from None
    try:
        value=N.external_ip(n,None if row.get('imported') else row['ip'])
        N.health.record(n,row,value)
        N.recheck.set()
        return value
    except N.DomainError:
        N.health.record(n,row,None)
        N.recheck.set()
        raise Reject(probe_issue(n,row)+suffix) from None
    except Exception:
        raise Reject('Не удалось выполнить проверку внешнего IPv4.'+suffix) from None


def managed_unit(n):
    return f'mp-tunnel@{n}.service' if n else 'awg-link.service'

# The saved switch is the desired state. A fresh controller also retries
# a managed start interrupted between saving that state and starting the unit.
_start_due={}
def start_missing(st):
    now=time.monotonic()
    for k,row in st['nodes'].items():
        n=int(k)
        if row.get('imported') or N.exit_off(st,n):continue
        if not n:
            try:
                if not (row.get('builtIn') and LEG.is_file() and (LEG.parent/'.owner').read_text()==R.OWNER):continue
            except (OSError,UnicodeError):continue
        if (Path('/sys/class/net')/N.ifname(n)).exists():
            _start_due.pop(n,None)
            continue
        if now<_start_due.get(n,0):continue
        _start_due[n]=now+N.CHECK_SECONDS
        try:cmd('systemctl','enable','--now','--no-block',managed_unit(n),timeout=10)
        except (OSError,RuntimeError,sp.TimeoutExpired):
            N.health.record(n,row,None)

def apply_edit(st,old):
    # Занятый порт уже неработающего входа не должен лишать администратора
    # возможности исправить маршрут. Ошибку новых правил не подавляем.
    already_down=bool(old.get('xray')) and not N.xray_ready(old)
    try:N.apply(st)
    except N.XrayPortBusy:
        if not already_down:raise
        N.recheck.set()
        return 'Маршруты Amnezia сохранены. Порт Xray занят. Служба повторит запуск с новыми правилами.'

def switch_server(st,n,enabled):
    """The administrator controls the switch. Tests only control eligibility."""
    require(type(enabled) is bool,'Укажите, включить сервер или выключить.')
    require(enabled==N.exit_off(st,n),'Состояние сервера уже изменилось. Обновите данные.')
    row=dict(st['nodes'][str(n)])
    if enabled:row.pop('disabled',None)
    else:row['disabled']=True
    new=dict(st,nodes={**st['nodes'],str(n):row},rev=st['rev']+1)
    if not n:
        require(row.get('builtIn') and LEG.is_file() and (LEG.parent/'.owner').read_text()==R.OWNER,
                'Не удалось проверить исходный туннель.')
    if enabled:
        # Do not wait for systemd, HTTPS or DNS here. The monitor starts the
        # tunnel, and the watchers independently admit successful exits.
        with N.health.lock,N.dns_health.lock:
            N.save(new)
            N._retry_import.pop(n,None)
            N.health.forget(n)
            N.dns_health.forget(n)
        _start_due.pop(n,None)
        N.recheck.set()
    else:
        # Withdraw every assignment before stopping a managed tunnel.
        N.check_targets(st)
        touched=False
        previous=N._applied
        try:
            apply_edit(new,st)
            if not row.get('imported'):
                touched=True
                cmd('systemctl','disable','--now',managed_unit(n),timeout=55)
            N.save(new)
        except Exception as exc:
            try:
                if touched:cmd('systemctl','enable','--now',managed_unit(n),timeout=55)
                N.rollback(N.runtime_routes(st),previous,force=True)
            except Exception:
                raise Reject('Не удалось вернуть прежнее состояние. Проверьте туннель и маршруты.') from None
            if isinstance(exc,(Reject,N.DomainError)):raise
            raise Reject('Не удалось выключить сервер. Прежние настройки сохранены.') from None
        N.health.forget(n)
        N.dns_health.forget(n)
        _start_due.pop(n,None)
    result=dict(ok=True,enabled=enabled,rev=new['rev'])
    gateway_status(result,new)
    return result


def xray_mark(st,ref,record):
    return service_stamp(st,'xray:'+ref,record)

def xray_public(st):
    rows=T.open_xray(st)
    issues=service_issues()
    return [dict(ref=k,name=v['name'],client=v.get('client'),paused=v['paused'],
                 via=T.path_for(st,'xray:'+k),sourceIssue=issues.get('xray:'+k)==xray_mark(st,k,v))
            for k,v in sorted(rows.items(),key=lambda pair:pair[1]['name'].casefold())]

def xray_host():
    return I.site_name() or P.gateway()

def app_link(record):
    return 'https://'+xray_host()+'/xray/'+record['token']+'/sub'

def share_check(q):
    # A one-time delivery is bound to the active device or subscription. Never
    # return keys, subscription URLs, peer data or the provider's address here.
    ref=q.get('ref')
    require(set(q)=={'op','kind','ref','stamp'} and T.valid_ref(ref)
            and q['kind'] in ('amnezia','xray') and isinstance(q['stamp'],str)
            and re.fullmatch('[0-9a-f]{64}',q['stamp']),'Неверная проверка ссылки.')
    with lock:
        require(not T.journal().exists(),'Дождитесь завершения восстановления.')
        st=N.settings()
        peers={key:address for address,(_,key) in N.read_peers().items()}
        if q['kind']=='xray':
            record=T.open_xray(st).get(ref)
            if not record or record['paused']:return dict(valid=False)
            owner=record.get('client')
            value=app_link(record)
        else:
            owner=ref
            a=I.endpoint(st)
            if not a['ready']:return dict(valid=False)
            value=f"{ref}\n{peers.get(ref)}\n{a['host']}:{a['port']}"
        return dict(valid=owner in peers and owner not in st.get('paused',()) and
                    secrets.compare_digest(q['stamp'],hashlib.sha256(value.encode()).hexdigest()))

def xray_source(st,ref,record,name):
    return dict(host=xray_host(),address=P.gateway(),uuid=record['uuid'],url=record['url'],
                name=name+' · '+record['name'],ref=ref,stamp=xray_mark(st,ref,record),
                paths=service_servers(st,T.path_for(st,'xray:'+ref)),rev=st['rev'])

def xray_transport(q,channel):
    # Unix socket only. Web workers keep TLS, cookies and profile parsing
    # unprivileged. They receive a connected TCP socket, never CAP_NET_RAW.
    import hmac
    st=N.settings()
    ref=q['ref']
    row=T.open_xray(st).get(ref)
    require(row and not T.journal().exists() and q['rev']==st['rev'] and
            hmac.compare_digest(q['stamp'],xray_mark(st,ref,row)),'Источник изменился.')
    key='xray:'+ref
    if q['op']=='xray_feedback':
        require(type(q['failed']) is bool and type(q['started']) is int and
                0<=time.monotonic_ns()-q['started']<=120_000_000_000,'Проверьте время ответа.')
        service_issue(key,q['stamp'],q['started'],q['failed'])
        return dict(ok=True)
    n=q['server']
    require(type(n) is int and n in service_servers(st,T.path_for(st,key)) and
            type(q['hop']) is int and 0<=q['hop']<=3 and
            (q['hop'] or I.xray_url(row['url']).hostname==q['host']),'Проверьте путь загрузки.')
    with service_socket(st,n,q['host'],443) as stream:
        socket.send_fds(channel,[b'1'],[stream.fileno()])
    return None

def xray_sub(token):
    import hmac
    require(isinstance(token,str) and re.fullmatch('[0-9a-f]{64}',token),'Нет доступа.')
    with lock:
        st=N.settings()
        for ref,row in T.open_xray(st).items():
            if hmac.compare_digest(row['token'],token):
                active=N.xray_access(st,{ref:row},N.read_peers())
                if ref in active:return xray_source(st,ref,row,active[ref][0])
                break
    raise Reject('Нет доступа.')

def xray_manage(q):
    import uuid
    op=q['op']
    with lock:
        st=N.settings()
        require(q.get('rev')==st['rev'],'Настройки изменились. Обновите данные.')
        rows=T.open_xray(st)
        ref=q.get('ref','')
        create=op=='xray_save' and ref==''
        rotate=op=='xray_rotate'
        if create:
            require(len(rows)<128,'Можно сохранить до 128 подписок Xray.')
            ref=secrets.token_hex(12)
            rows[ref]=dict(paused=False)
        require(isinstance(ref,str) and ref in rows,'Подписка Xray не найдена.')
        record=rows[ref]
        if op=='xray_original':
            require(set(q)=={'op','ref','rev'},'Неверный запрос ссылки.')
            return dict(url=record['url'])
        owner=record.get('client')
        if op in ('xray_save','xray_test','xray_link'):
            clients={key:name for name,key in N.read_peers().values()}
            if op=='xray_test':
                require(owner in clients,'Сначала привяжите подписку к клиенту.')
                return xray_source(st,ref,record,clients[owner])
            if op=='xray_link':
                require(owner in clients,'Сначала привяжите подписку к клиенту.')
                return dict(link=app_link(record))
        if op=='xray_save':
            client=q.get('client')
            require(T.valid_ref(client) and client in clients and client not in rows,
                    'Выберите существующего клиента. Если его нет в списке, обновите данные.')
            if not create and owner!=client:
                require(q.get('confirmBinding') is True,'Подтвердите привязку подписки к выбранному клиенту.')
                # Preserve a 1.5.0 link on its first explicit binding. Never
                # grant the previous owner's credentials another user's access.
                rotate=owner is not None
            record['client']=client
            label=q.get('name','')
            require(isinstance(label,str),'Проверьте название подписки.')
            if not label.strip():
                used={v.get('name') for k,v in rows.items() if k!=ref and v.get('client')==client}
                label=next('Подписка '+str(i) for i in range(1,130) if 'Подписка '+str(i) not in used)
            record['name']=label.strip()
            url=q.get('url','')
            require(isinstance(url,str),'Проверьте ссылку.')
            record['url']=url.strip() or record.get('url','')
            I.xray_url(record['url'])
            if 'via' in q:T.set_path(st,'xray:'+ref,T.validate_path(st,q['via']))
        elif op=='xray_remove':
            del rows[ref]
            T.set_path(st,'xray:'+ref,'direct')
        elif op in ('xray_pause','xray_resume'):
            record['paused']=op=='xray_pause'
        else:require(rotate,'Неизвестная операция.')
        if not create and owner is None and op in ('xray_save','xray_remove') and 'domainRouting' in st:
            # Retire only the old standalone identity. Client rules are never
            # copied, overwritten or removed when a subscription changes.
            d=st['domainRouting']
            d['rules']=[r for r in d['rules'] if r['client']!=ref]
        if create or rotate:
            record.update(token=secrets.token_hex(32),uuid=str(uuid.uuid4()))
        if not create and op=='xray_save' and T.open_xray(st)==rows:
            # A download-only edit must not re-key the client or restart Xray.
            st['rev']+=1
            N.save(st)
            return dict(ref=ref,rotated=False)
        T.save_xray(st,rows)
    if rows and op not in ('xray_pause','xray_remove'):
        N.domain_binary(download=True)
        N.check_xray_port()
        I.ensure_xray()
    with lock:
        old=N.settings()
        require(old['rev']==st['rev'] and not T.journal().exists(),'Обновите данные и повторите.')
        peers=N.read_peers()
        if op=='xray_save':
            require((clients[client],client) in peers.values(),'Клиент изменился в Amnezia. Обновите данные.')
        try:
            N.sync_xray(st,peers)
            st['rev']+=1
            N.save(st)
        except Exception:
            N.stop_xray()
            try:N.sync_xray(old)
            except Exception:pass
            raise Reject('Не удалось применить настройки Xray. Проверьте sing-box, сетевые интерфейсы и локальный порт 18789.') from None
        return dict(ref=ref,rotated=rotate)

def client_policy(d,links):
    # Old standalone links are never candidates for personal rules.
    config=N.separate_routes(d)
    return dict(config,rules=[r for r in config['rules'] if r['client'] not in links])


def gateway_status(result,st):
    result['reloadOnSwitch']=bool((N.domain_enabled(st) and N.domain_running() and
                                  (not N._domain_plan or N._domain_plan.limited)) or
                                 (st.get('xray') and N._xray_proc and N.xray_ready(st) and
                                  (not N._xray_plan or N._xray_plan.limited)))
    if st.get('xray'):result['xrayReady']=N.xray_ready(st)
    # Даже одиночный выход нужно обновлять после восстановления моста.
    # Резерв DNS может переключаться независимо от обычного выхода.
    result['gatewayExits']=N.applied_gateways(st)
    result['byPrefix']=N.applied_assignments(st)
    if N.dns_policy(st):
        result['dnsByPrefix']=dns={}
        result['gatewayDns']=legacy={}
        targets=N.destinations(st)
        for p,n in result['byPrefix'].items():
            key=targets[p]
            ids=N.gateway_ids(key)
            if not N.configured(st,key):
                dns[p]=None
                continue
            primary=int(n) if n is not None else (None if N.skip_common(st,p) else ids[0])
            dns[p]=N.applied_dns(st,primary,p)
            if len(ids)>1 and legacy.setdefault(key,dns[p])!=dns[p]:legacy[key]=None

def server_status(st,only=None,*,routes=None):
    """Read the existing measurements. Polling must never start an exit test."""
    watching=N.checked_exits(st)
    dns_watching=N.dns_nodes(st)
    nodes={}
    with lock:
        checking=set(_subscription_checks)
        issues=service_issues()
    # Keep the recovery screen reachable on a panel rolled back to an older
    # release. The real transport functions still reject ambiguous bindings.
    try:N.server_numbers(st);ambiguous=False
    except N.DomainError:ambiguous=True
    imports=T.import_members(st)
    by_node={k:key for key,group in imports.items() for k in group}
    for k,row in st['nodes'].items():
        n=int(k)
        if only is not None and only!=n:continue
        age=handshake=None
        if not row.get('imported') and not row.get('disabled'):
            try:age=N.status(n)
            except (OSError,ValueError,IndexError,sp.TimeoutExpired):pass
            if age is not None:handshake=int(time.time())-max(0,age)
        item=dict(age=age,usage=N.exit_usage.describe(n,row))
        if 'sshAccess' in row:
            key='ssh:'+k
            item['sshIssue']=ambiguous or issues.get(key)==service_stamp(st,key,row['sshAccess'])
        if row.get('subscription'):
            key=by_node.get(k)
            item['subscriptionIssue']=ambiguous or not key or issues.get(key)==service_stamp(st,key,key)
            item['subscriptionChecking']=key in checking
            if key:
                item['subscriptionVia']=[] if ambiguous else T.path_for(st,key)
                item['subscriptionMembers']=sorted(map(int,imports[key]))
            else:item['subscriptionVia']=[]
        with N.health.lock:
            item['health'],item['exitIp']=N.health.read(n,row) if n in watching else (None,None)
            item['downSeconds']=N.health.downtime(n,row) if n in watching else None
            item.update(N.health.history(n,row,handshake=handshake))
            if n in watching and n in N._broken_bridges:item['health']='bridge'
            if row.get('transport')=='reverse4':
                item['tunnelDown']=item['health']=='down' and N.health.rows.get(n,{}).get('tunnel_down',False)
        if n in dns_watching:
            item['dnsHealth']=N.dns_health.read(n,row,N.dns_policy(st)['delay'])[0]
        nodes[k]=item
    result=dict(rev=st['rev'],observedAt=int(time.time()),nodes=nodes)
    if ambiguous:result['numberConflict']=True
    if not ambiguous and only is None and st.get('xray'):
        result['xrayIssues']=[]
        if any(k.startswith('xray:') for k in issues):
            try:
                result['xrayIssues']=[k for k,v in T.open_xray(st).items() if issues.get('xray:'+k)==xray_mark(st,k,v)]
            except P.PairError:result.pop('xrayIssues')
    if routes is None:gateway_status(result,st)
    else:result.update(routes)
    return result

def public(st):
    out=json.loads(json.dumps(st))
    out.pop('servicePaths',None)
    if 'telegram' in out:out['telegram']=telegram.public(st)
    routers=out.pop('keenetic',{})
    out.pop('xray',None)
    try:
        out['xray']=xray_public(st)
        out['xrayReady']=N.xray_ready(st)
    except Exception:
        out['xray']=[]
        out['xrayReady']=False
    out.pop('paused',None)
    out.pop('clientEntries',None)
    out['exitProfiles']=N.exit_profiles(st)
    out['dnsOrder']=N.dns_order(st)
    if 'domainRouting' in out:
        out['domainRouting']=client_policy(out['domainRouting'],{x['ref'] for x in out['xray']})
        if any('catalog' in g for g in out['domainRouting']['lists']):
            out['catalogStatus']=catalog_status(out['domainRouting'])
    try:out['endpoint']=I.endpoint(st)
    except (I.Stop,OSError,ValueError):out['endpoint']=None
    out['pending']=P.view()
    out['update']=U.status()
    try:out['version']=json.loads((N.BASE/'repository.json').read_text())['ref']
    except (OSError,ValueError,KeyError,TypeError):out['version']=None
    out['ingress6']=ingress6()
    try:out['ipv6Command']=P.ipv6_command(out['ingress6']) if out['ingress6'] else None
    except (P.PairError,OSError,ValueError,TypeError,KeyError):out['ipv6Command']=None
    status=server_status(st)
    out['observedAt']=status['observedAt']
    out['gatewayExits']=status.get('gatewayExits',{})
    out['byPrefix']=status.get('byPrefix',{})
    out['reloadOnSwitch']=status.get('reloadOnSwitch',False)
    runtime=N.runtime_routes(st)
    if runtime is not st:
        issues=[]
        missing=N.missing_exits(st)
        if missing:
            issues.append('Не найдены назначенные выходы. Назначений без доступа — '+str(len(missing))+
                          '. Выберите выход в строке клиента. Для удалённых клиентов откройте «Настройки → Назначения без клиента».')
        affected=runtime.get('_suspended',[])
        if affected:
            names=['«'+out['exitProfiles'][p]['name']+'»' if p else '«По умолчанию»' for p in affected]
            issues.append('Проверьте серверы. Заблокированные выходы — '+', '.join(names)+'.')
        if '_suspended' in runtime and not affected:issues.append('Проверьте серверы в правилах сайтов и DNS.')
        out['routeIssue']=' '.join(issues)
    if status.get('numberConflict'):
        out['routeIssue']=(out.get('routeIssue','')+' Совпадают номера серверов. Откройте «Восстановить настройки» с копией этого входа и уточните номера.').strip()
    dns_watching=N.dns_nodes(st)
    for k,v in out['nodes'].items():
        v.pop('outboundBox',None)
        v.update(status['nodes'][k])
        entry=v.pop('sshAccess',None)
        if entry:
            v['ssh']={f:entry[f] for f in ('host','port','user','fingerprint','kind','locked')}
            v['ssh']['via']=[] if status.get('numberConflict') else T.path_for(st,'ssh:'+k)
        v['sshHosts']=[x for x in (v['ip'],v.pop('v6',None)) if x]
        if v.get('imported'):v['sshHosts']=[]
        if v.get('ownerKey') and P.paired(int(k),v):
            v['cleanup']=P.command('leave',v['ownerKey'])
        if v.get('relocated'):
            cfg=json.loads((path(int(k))/'settings.json').read_text())
            v['move']=P.command('move',k,cfg['transport'],cfg.get('v6') or cfg['v4'],v['ownerKey'],v.get('portPair',int(k)))
    try:
        clients=N.client_rows(st)
        for client in clients:
            if client['ref'] in routers:
                client['keenetic']=routers[client['ref']]['url']
                client['keeneticSync']=ks_status(st,client['ref'])
        if dns_watching:
            for c in clients:
                primary=None if c.get('paused') else N.dns_primary(st,c['name'],N.gateway(st,c.get('serverId')),c['ref'])
                c['dnsExit']=N.applied_dns(st,primary,N.client_exit(c['name'],st,c['ref']))
        pid,ns,paths,port=N.namespace()
        N.guard_legacy(st,paths,port)
        live=cmd(*ns,'nft','list','table','inet','mp_select',soft=True)
        out['clients']=clients
        out['sync']=bool(live and (not N.domain_enabled(st) or N.domain_ready(ns)) and (ROOT/'sync').exists() and time.time()-(ROOT/'sync').stat().st_mtime<35)
    except Exception:
        out.update(sync=False,clients=[])
    return out
def update(st,rename=None,*,repair=False):
    old=N.settings()
    previous=N._applied
    try:
        pending=N.runtime_routes(st) if repair else st
        if rename:
            prior=dict(previous)
            for kind in ('base','resolver'):
                prior[kind,rename[1]]=prior.pop((kind,rename[0]),None)
            pending=N.snapshot(st,previous=prior)
        warning=apply_edit(pending,old)
        st['rev']+=1; N.save(st)
        return warning
    except Exception as error:
        try:N.rollback(N.runtime_routes(old),previous)
        except Exception:
            N.recheck.set()
            raise Reject('Не удалось сразу вернуть все маршруты. Служба повторит применение сохранённых настроек.') from None
        if isinstance(error,N.DomainError):raise
        raise Reject('Изменения не применены. Проверьте Amnezia, сеть и состояние туннелей.')
def edit_server(st,n,q):
    require(set(q)=={'op','rev','id','name','code'} and isinstance(q['name'],str),
            'Укажите имя и страну сервера.')
    name=q['name'].strip()
    require(P.valid_server_name(name),
            'До 32 символов. Разрешены буквы, цифры, пробел, точка, дефис, подчёркивание и круглые скобки.')
    region=code(q['code'])
    row=st['nodes'][str(n)]
    if name!=row['name']:
        pending=P.pending()
        require(not pending or pending['name'].casefold()!=name.casefold(),'Это имя занято приглашением.')
        require(all(k==str(n) or node['name'].casefold()!=name.casefold() for k,node in st['nodes'].items()),
                'Такое имя сервера уже используется.')
    if name!=row['name'] or region!=row['code']:
        row.update(name=name,code=region)
        st['rev']+=1
        N.save(st)
    return dict(saved=True,rev=st['rev'])

def retire(st,n,alternative):
    require(all(n not in ids for ids in N.gateway_groups(st).values()),
            'Сначала уберите этот сервер из списка приоритетов выхода.')
    if n not in N.gateways(st):
        require(alternative is None,'Сервер не назначен ни одному выходу.')
        return
    if alternative is not None:
        require(type(alternative) is int and alternative!=n and str(alternative) in st['nodes'] and
                not N.exit_off(st,alternative),'Выберите другой включённый сервер.')
        probe(alternative,st)
    key=str(n)
    require(alternative is not None or key not in st['rules'].values(),
            'Сервер используется в выходах. Выберите замену или сначала измените эти выходы.')
    replacement=str(alternative) if alternative is not None else None
    if st['default']==key:st['default']=replacement
    if replacement is not None:
        st['rules']={p:(replacement if v==key else v) for p,v in st['rules'].items()}

def selected_server(q,st):
    n=q.get('id')
    require(type(n) is int and str(n) in st['nodes'],'Выберите сервер. Если страница устарела, обновите её.')
    node=st['nodes'][str(n)]
    if n not in N.gateways(st) and node.get('fingerprint'):
        require(q.get('confirm')==node['fingerprint'],'Сверьте отпечаток выходного сервера.')
    return n

def selected_gateway(q,st,*,default=False,existing=None):
    error='Выберите разные серверы и задержку от 1 до 30 минут.'
    if 'servers' not in q:
        require('delay' not in q and 'confirmations' not in q and 'id' in q,error)
        if default and q['id'] is None:return None
        n=selected_server(q,st)
        if default and existing!=str(n):probe(n,st)
        return str(n)
    ids=q['servers']
    wait=q.get('delay')
    confirms=q.get('confirmations',{})
    require('id' not in q and 'confirm' not in q and isinstance(ids,list) and 2<=len(ids)<=32 and
            all(type(n) is int and 0<=n<=220 for n in ids) and len(set(ids))==len(ids) and
            type(wait) is int and wait in N.DELAYS and isinstance(confirms,dict) and
            set(confirms)<=set(map(str,ids)),error)
    for n in ids:selected_server(dict(id=n,confirm=confirms.get(str(n))),st)
    if existing==N.gateway_value(ids,wait):return existing
    # Проверки идут в фоне. Не удерживаем блокировку на время обхода всех серверов.
    require(any(not N.exit_off(st,n) and n not in N._broken_bridges and
                N.health.read(n,st['nodes'][str(n)],wait)[0] in ('up','recovering') for n in ids),
            'Нет проверенного выхода. Проверьте IP хотя бы одного сервера и повторите сохранение.')
    return N.gateway_value(ids,wait)

def edit_exit(q,st):
    op=q['op']
    if op=='exit_cleanup':
        refs=q.get('removed')
        pins=st.get('clientExits',{})
        require(isinstance(refs,list) and refs and all(T.valid_ref(r) and r in pins for r in refs),
                'Проверьте список назначений.')
        T.confirm_removed(set(refs))
        fresh=dict(st,clientExits={r:k for r,k in pins.items() if r not in refs},rev=st['rev']+1)
        N.check_exits(N.isolate_missing(fresh))
        N.save(fresh)
        return dict(ok=True)
    require('exitId' in q,'Укажите выход или автоматический выбор.')
    key=q['exitId']
    if op=='client_exit':
        ref=q.get('ref')
        require(T.valid_ref(ref) and isinstance(q.get('address'),str) and
                N.read_peers().get(q['address'])==(q.get('previous'),ref),
                'Клиент изменился. Обновите данные.')
        fresh=N.with_exit(st,ref,key)
        # Можно исправлять несколько потерянных привязок по одной.
        N.check_exits(N.isolate_missing(fresh))
        warning=update(fresh,repair=True)
        return dict(ok=True,warning=warning)

    N.check_exits(st)
    profiles=N.exit_profiles(st).copy()
    fresh=dict(st,exitProfiles=profiles,rules=st['rules'].copy())
    creating=key is None and op=='exit_save'
    if creating:
        key='e'+secrets.token_hex(8)
        require(key not in profiles,'Не удалось создать выход. Повторите попытку.')
    require(creating or isinstance(key,str) and key and key in profiles,'Выберите существующий выход. Общий выход удалить нельзя.')
    old=profiles.get(key,{})
    if op=='exit_delete':
        require(q.get('confirm')==old['name'],'Подтвердите удаление выхода.')
        peers=N.read_peers()
        used={ref for name,ref in peers.values() if N.client_exit(name,st,ref)==key}
        pins=st.get('clientExits',{}).copy()
        removed={ref for ref,p in pins.items() if p==key}-used
        require(q.get('affected')==sorted(used) and q.get('removed',[])==sorted(removed),
                'Состав клиентов изменился. Проверьте список ещё раз.')
        if removed:
            T.confirm_removed(removed)
            for ref in removed:del pins[ref]
        if used:
            replacement=q.get('replacement')
            require(isinstance(replacement,str) and replacement!=key and replacement in N.destinations(st),
                    'Выберите выход для всех затронутых клиентов.')
            # Удаляется и префикс. Явно сохраняем согласованную замену у всех владельцев.
            pins.update(dict.fromkeys(used,replacement))
        if used or removed:fresh['clientExits']=pins
        fresh=N.with_skip_common(fresh,key,False)
        del profiles[key],fresh['rules'][key]
    else:
        p=q.get('prefix')
        if p!='':prefix(p)
        if p and old.get('prefix')!=p:
            require(p!=(P.pending() or {}).get('prefix'),'Префикс зарезервирован в открытом приглашении.')
        profiles[key]=dict(name=q.get('name'),prefix=p)
        fresh['rules'][key]=selected_gateway(q,st,existing=st['rules'].get(key))
        fresh=N.with_skip_common(fresh,key,q.get('skipCommonRules',N.skip_common(st,key)))
        N.check_exits(fresh)
        if p!=old.get('prefix',''):
            changed=sorted(ref for name,ref in N.read_peers().values()
                           if N.client_exit(name,st,ref)!=N.client_exit(name,fresh,ref))
            require(q.get('affected')==changed,'Состав клиентов изменился. Обновите данные и проверьте назначения.')
        if (not creating and old['prefix']==p and fresh['rules']==st['rules']
                and N.skip_common(st,key)==N.skip_common(fresh,key)):
            fresh['rev']+=1
            N.save(fresh)
            return dict(ok=True,exitId=key)
    # Выбранный сервер уже проверен в selected_gateway. При исправлении
    # существующего выхода остальные повреждённые маршруты остаются закрыты.
    repair=not creating and not N.configured(st,st['rules'][key])
    if repair:N.check_exits(fresh)
    else:N.check_targets(fresh)
    warning=update(fresh,repair=repair)
    return dict(ok=True,exitId=key,warning=warning)

def remove_node(q,st,n):
    require(n not in N.referenced_nodes(st),'Сначала удалите этот сервер из правил и списков приоритетов.')
    row=st['nodes'][str(n)]
    require(q.get('confirm')==row['name'],'Введите имя удаляемого сервера.')
    if q.get('replacement') is not None:
        other=st['nodes'].get(str(q['replacement']),{})
        require(not other.get('fingerprint') or q.get('confirmKey')==other['fingerprint'],'Сверьте отпечаток резервного сервера.')
    if not n:
        require(row.get('builtIn') and LEG.is_file() and (LEG.parent/'.owner').read_text()==R.OWNER,'Не удалось проверить исходный туннель.')
    after=dict(st,servicePaths=dict(st.get('servicePaths',{})))
    T.unneeded_paths(after,{str(n)})
    old=n in N.gateways(st) or n in N.dns_nodes(st)
    retire(st,n,q.get('replacement'))
    if old:
        # Сначала выводим сервер из автоматического DNS. При сбое
        # удаления оставляем отключённый узел, исключённый из выбора.
        row['disabled']=True
        update(st)
    if n:
        try:ns=N.namespace()[1]
        except Exception:ns=None
        N.detach(n,ns)
        if not row.get('imported'):P.clear(n)
    else:
        # Keep the independent Docker guard at boot even after the original exit is gone.
        _,_,paths,port=N.namespace()
        contents=N.host_block(paths,port)
        put(ROOT/'fresh.nft',contents)
        N.nft(contents)
        cmd('systemctl','enable','--now','myproxy-fresh.service')
        cmd('systemctl','disable','--now','awg-link.service')
        for file in ('private','link.conf','shared'):(LEG.parent/file).unlink(missing_ok=True)
    del st['nodes'][str(n)]
    T.telegram_removed(st,{str(n)})
    if after.get('servicePaths'):st['servicePaths']=after['servicePaths']
    else:st.pop('servicePaths',None)
    if 'dnsOrder' in st:st['dnsOrder']=N.dns_order(st)
    st['rev']+=1
    N.save(st)
    return {'ok':True}
_previews={}
_repairs={}
def import_list(source,st=None,via='direct',exclude=(),expected=()):
    require(isinstance(source,str) and 0<len(source.encode())<=4_000_000,'Выберите конфигурацию до 4 МБ.')
    source=source.strip()
    try:
        url=E.subscription_url(source) if source.lower().startswith('https://') else ''
        if via!='direct':
            require(url and st,'Выберите HTTPS-подписку.')
            deadline=time.monotonic()+35
            mismatch=None
            for n in service_servers(st,via,exclude):
                if time.monotonic()>=deadline:break
                try:
                    def dial(host,timeout):
                        return service_socket(st,n,host,443,min(5,timeout))
                    records=E.parse_outbounds(E.subscription_text(url,dial,deadline))
                    if not records:continue
                    if expected:refreshed_profiles(st,expected,{r['uid']:r for r in records})
                    return url,{r['uid']:r for r in records}
                except Reject as error:mismatch=str(error)
                except Exception:continue
            if mismatch:raise Reject(mismatch)
            raise Reject('Не удалось получить совместимую подписку через выбранные серверы. Проверьте ссылку и способ загрузки.')
        records=E.parse_outbounds(E.subscription_text(url) if url else source)
    except ValueError as e:raise Reject(str(e)) from None
    return url,{r['uid']:r for r in records}

def test_subscription(st,prepared,*,check_dns=False):
    # A profile from a subscription may have changed keys or transport.
    # Test it on an unused slot. No rule can reference this temporary ID.
    slot=next((n for n in P.candidates(st,trial=True) if str(n) not in st['nodes']),None)
    require(slot is not None,'Нет свободного номера для проверки подписки.')
    results={}
    for n,node in prepared:
        with lock:
            P.check_slot({'nodes':{}},slot)
            pid,ns,_,_=N.namespace()
            N._trials.add(slot)
        try:
            N.start_import(slot,node)
            N.attach(slot,pid,ns)
            results[n]=(N.external_ip(slot),N.dns_probe(slot) if check_dns or n in N.dns_nodes(st) else None)
        except Exception:
            raise Reject('Обновлённый профиль не прошёл проверку. Прежние настройки сохранены.') from None
        finally:
            with lock:
                try:N.detach(slot,ns)
                finally:N._trials.discard(slot)
    return results

def put_imports(st,prepared,*,tested=None):
    # Bring up eligible tunnels before committing metadata. No change to
    # defaults, prefixes or direct routing. Recover existing imports on error.
    old=N.settings()
    require(st['rev']==old['rev'] and not U.running() and not T.journal().exists(),
            'Настройки изменились. Откройте список серверов заново.')
    changed=[]
    try:
        for n,node in prepared:
            if tested is None:P.check_slot(st,n)
            changed.append(n)
            if tested is not None and old['nodes'][str(n)]==node:N.stop_import(n)
            N.start_import(n,node)
            if tested is None:N.register_exit(st,n,node)
            else:st['nodes'][str(n)]=node
        if changed:
            if tested is None:
                pid,ns,_,_=N.namespace()
                for n in changed:N.attach(n,pid,ns)
            st['rev']+=1
            with N.health.lock,N.dns_health.lock:
                N.save(st)
                if tested is not None:
                    for n in changed:
                        node=st['nodes'][str(n)]
                        address,dns_ok=tested[n]
                        N.health.record(n,node,address)
                        if dns_ok is not None:N.dns_health.record(n,node,dns_ok)
            N.recheck.set()
        return dict(added=changed,ok=True)
    except Exception:
        for n in reversed(changed):
            try:
                if tested is not None:N.start_import(n,old['nodes'][str(n)])
                else:N.detach(n,N.namespace()[1])
            except Exception:N.stop_import(n)
        raise Reject('Не удалось запустить или проверить выбранные выходы. Прежние настройки сохранены.') from None

def subscriptions(st):
    grouped={}
    for k,row in st['nodes'].items():
        if row.get('imported') and row.get('subscription') and not N.exit_off(st,k):
            try:profile,url=T.open_outbound(row)
            except P.PairError:continue
            grouped.setdefault(url,[]).append((int(k),row,profile))
    return grouped

def same_xray_settings(original,rec):
    # Providers may rotate the browser fingerprint and labels on each fetch.
    # Only permit keeping the *stored* settings, never take keys from a guess.
    if original['kind']!='xray' or any(rec[k]!=original[k] for k in ('kind','host','port')):return False
    def comparable(cfg):
        tls=cfg.get('tls',{})
        utls=tls.get('utls',{})
        if not utls.get('fingerprint'):return cfg
        return dict(cfg,tls=dict(tls,utls=dict(utls,fingerprint=None)))
    return comparable(original['config'])==comparable(rec['config'])

def refreshed_profiles(st,rows,records):
    used={v.get('uid') for v in st['nodes'].values()}
    matched={}
    for n,row,original in rows:
        rec=records.get(row['uid'])
        if not rec:
            matches=[v for uid,v in records.items() if uid not in used and
                     all(v[k]==original[k] for k in ('kind','host','port','config'))]
            if len(matches)==1:rec=matches[0]
            elif original['kind']=='xray':
                candidates=[v for v in records.values() if v['kind']=='xray' and
                            (v['host'],v['port'])==(original['host'],original['port'])]
                if candidates and all(v['uid'] not in used and same_xray_settings(original,v) for v in candidates):
                    rec=original
        require(rec and rec['kind']==row['imported'] and rec['uid'] not in matched,
                'Не удалось однозначно найти сервер «'+row['name']+'» в подписке. Откройте «Восстановить подключение» и выберите локацию. Прежние настройки сохранены.')
        matched[rec['uid']]=(n,row,original,rec)
    return matched.values()

def subscription_scope(st,key):
    # A repair may finish while another administrator edits the routing table.
    # Only changes to the subscription, its members or its path invalidate it.
    numbers=N.server_numbers(st)
    group={int(k):(numbers[int(k)],N._identity(int(k),st['nodes'][k]),N.exit_off(st,k))
           for k in T.import_members(st).get(key,())}
    return service_stamp(st,key,key),group

def verify_repaired_subscription(st,key,n,group):
    # Check the provider after committing the tested profile. Never run a
    # second import, move a DNS route or restart a sibling from this check.
    _,url=T.open_outbound(st['nodes'][str(n)])
    rows=[]
    for slot in group:
        if slot!=n and N.exit_off(st,slot):continue
        node=st['nodes'][str(slot)]
        profile,_=T.open_outbound(node)
        rows.append((slot,node,profile))
    _,records=import_list(url,st,T.path_for(st,key),set(group),rows)
    resolved={}
    for _,node,original,rec in refreshed_profiles(st,rows,records):
        if not same_xray_settings(original,rec) and any(
                original[k]!=rec[k] for k in ('kind','host','port','config')):return False
        host=rec['host']
        # A provider can shuffle A/AAAA records between the trial and the
        # read-only check. A still valid, tested IP must not raise an alarm.
        if host not in resolved:resolved[host]={str(a) for a in E.outbound_addresses(host)}
        if node['ip'] not in resolved[host]:return False
    return True

# One worker per subscription. A second repair replaces the pending job.
# The network request holds neither the configuration lock nor the writer.
_subscription_checks={}
def check_after_repair(key):
    while True:
        with lock:
            job=_subscription_checks[key]
        started,n,scope=job
        stamp,group=scope
        current=False
        try:
            st=N.settings()
            current=not T.journal().exists() and subscription_scope(st,key)==scope
            ok=current and verify_repaired_subscription(st,key,n,group)
        except Exception:ok=False
        with lock:
            if _subscription_checks[key] is not job:continue
            del _subscription_checks[key]
            try:
                if current and not T.journal().exists() and subscription_scope(N.settings(),key)==scope:
                    service_issue(key,stamp,started,failed=not ok)
            except Exception:
                print('MyProxy: could not record subscription check',flush=True)
            return

def schedule_subscription_check(st,key,n):
    # Called under lock only after a successful save. A failure to start the
    # check cannot undo the repair or acknowledge a previous warning.
    running=key in _subscription_checks
    try:
        scope=subscription_scope(st,key)
        if n not in scope[1]:return
        _subscription_checks[key]=(time.monotonic_ns(),n,scope)
        if not running:
            threading.Thread(target=check_after_repair,args=(key,),daemon=True,name='subscription-check').start()
    except Exception:
        if not running:_subscription_checks.pop(key,None)
        print('MyProxy: could not start subscription check',flush=True)

def repair_subscription(q,st):
    # Never accept a URL, IP, credentials or a node object from this UI.
    # A location list and a tested replacement have different, short-lived tickets.
    op=q['op']
    n=q.get('id')
    require(set(q)=={'op','rev'}|I.OUTBOUND_REPAIR[op] and type(n) is int and type(q['rev']) is int,
            'Проверьте параметры восстановления.')
    row=st['nodes'].get(str(n),{})
    require(row.get('imported') and row.get('subscription'),'Выберите сервер из подписки.')
    original,url=T.open_outbound(row)
    key=T.subscription_key(url)
    stamp=service_stamp(st,key,key)
    scope=(st['rev'],n,N.server_numbers(st)[n],N._identity(n,row),stamp)
    def ticket(stage,ttl,data):
        token=secrets.token_urlsafe(32)
        # Going back to try another location invalidates the previous result
        # without pushing the original location list out of the cache.
        for previous,item in list(_repairs.items()):
            if item[1:3]==(scope,stage):_repairs.pop(previous)
        while len(_repairs)>=6:_repairs.pop(next(iter(_repairs)))
        _repairs[token]=(time.monotonic()+ttl,scope,stage,data)
        return token
    def read(stage):
        token=q['token']
        item=_repairs.get(token) if isinstance(token,str) else None
        require(item and item[1:3]==(scope,stage) and time.monotonic()<item[0],
                'Проверка устарела. Откройте восстановление заново.')
        if stage=='tested':_repairs.pop(token)
        return item[3]
    def caption(rec):
        # A provider's display label can itself contain a link.
        return rec['host'] if '://' in rec['label'] or url in rec['label'] else rec['label']
    if op=='outbound_locations':
        group=T.import_members(st)[key]
        _,records=import_list(url,st,T.path_for(st,key),{int(k) for k in group})
        # Equivalent labels need only one row. Preserve the current UID when possible.
        used={r.get('uid') for k,r in st['nodes'].items() if k!=str(n)}
        others=[T.open_outbound(st['nodes'][k])[0] for k in group if k!=str(n)]
        variants={}
        for rec in records.values():
            if rec['kind']!=row['imported']:continue
            identity=(rec['host'],rec['port'],json.dumps(rec['config'],sort_keys=True))
            variants.setdefault(identity,[]).append(rec)
        items=[]
        choices={}
        for copies in variants.values():
            rec=next((v for v in copies if v['uid']==row['uid']),copies[0])
            already=any(v['uid'] in used for v in copies) or any(same_xray_settings(v,rec) for v in others)
            if not already:choices[rec['uid']]=rec
            items.append(dict(uid=rec['uid'],label=caption(rec),host=rec['host'],port=rec['port'],
                              current=rec['uid']==row['uid'] or same_xray_settings(original,rec),
                              already=already,copies=len(copies)))
        require(items,'В подписке нет совместимых профилей для этого сервера.')
        items.sort(key=lambda r:not r['current'])
        return dict(token=ticket('locations',600,choices),items=items)
    if op=='outbound_replace':
        require(q['confirm'] is True,'Подтвердите замену профиля.')
        node,tested=read('tested')
        with lock:
            require(st==N.settings() and not U.running() and not T.journal().exists(),
                    'Настройки изменились. Проверьте подключение заново.')
            if N.exit_off(st,n):
                st['nodes'][str(n)]=node
                st['rev']+=1
                N.save(st)
            else:put_imports(st,[(n,node)],tested=tested)
            schedule_subscription_check(st,key,n)
            return dict(ok=True,rev=st['rev'],subscriptionIssue=service_issue(key,stamp),
                        subscriptionChecking=key in _subscription_checks)
    if op=='outbound_verify_profile':
        choices=read('locations')
        require(isinstance(q['uid'],str) and q['uid'] in choices,'Выберите свободную локацию из этой подписки.')
        rec=choices[q['uid']]
    else:rec=original
    node=dict(row,ip=E.resolve_outbound(rec['host']),uid=rec['uid'])
    if rec!=original:T.store_outbound(node,rec,url)
    if node['imported']=='xray':
        N.domain_binary(download=True)
    else:
        # A second WireGuard handshake with the same peer keys can move the
        # remote endpoint before the administrator confirms the replacement.
        def peer_keys(record):
            cfg=record['config']
            return cfg['interface']['PrivateKey'],cfg['peer']['PublicKey']
        for slot,other in st['nodes'].items():
            if other.get('imported')!='awg' or N.exit_off(st,slot):continue
            active,_=T.open_outbound(other)
            require(peer_keys(active)!=peer_keys(rec),
                    'Эти ключи уже использует «'+other['name']+'». Сначала выключите этот сервер, чтобы проверка не прервала его соединение.')
    tested=test_subscription(st,[(n,node)],check_dns=True)
    address,dns_ok=tested[n]
    require(st==N.settings(),'Настройки изменились. Проверьте подключение заново.')
    return dict(token=ticket('tested',120,(node,tested)),label=caption(rec),
                oldIp=row['ip'],ip=node['ip'],host=rec['host'],port=rec['port'],external=address,
                dns=dns_ok,disabled=N.exit_off(st,n),same=node==row)

def outbound(q):
    if q['op']!='outbound_refresh':return outbound_action(q)
    st=N.settings()
    n=q.get('id')
    require(type(n) is int and q.get('rev')==st['rev'],'Выберите сервер и обновите данные.')
    key=next((k for k,ids in T.import_members(st).items() if str(n) in ids),None)
    require(key,'Выберите сервер из подписки.')
    started=time.monotonic_ns()
    stamp=service_stamp(st,key,key)
    try:result=outbound_action(q)
    except Exception:
        service_issue(key,stamp,started,True)
        raise
    service_issue(key,stamp,started)
    return result

def outbound_action(q):
    with lock:
        st=N.settings()
        require(q.get('rev')==st['rev'] and not T.journal().exists(),'Обновите список серверов.')
    op=q['op']
    now=time.monotonic()
    expire_imports(now)
    if op in I.OUTBOUND_REPAIR:return repair_subscription(q,st)
    if op=='outbound_path':
        require(type(q.get('id')) is int,'Выберите сервер.')
        key,group=next(((k,ids) for k,ids in T.import_members(st).items() if str(q['id']) in ids),(None,set()))
        require(key,'Выберите сервер из подписки.')
        via=T.validate_path(st,q.get('via'),{int(k) for k in group})
        T.set_path(st,key,via)
        st['rev']+=1
        with lock:
            require(N.settings()['rev']==q['rev'] and not T.journal().exists(),'Обновите список серверов.')
            N.save(st)
        return dict(ok=True,rev=st['rev'],count=len(group))
    if op in ('outbound_preview','outbound_lookup'):
        source=q.get('source')
        require(isinstance(source,str),'Проверьте источник.')
        url=E.subscription_url(source.strip()) if source.strip().lower().startswith('https://') else ''
        key=T.subscription_key(url) if url else None
        group=T.import_members(st).get(key,set()) if key else set()
        require(not key or group or key not in st.get('servicePaths',{}),
                'Не удалось прочитать профиль этой подписки. Восстановите его из копии перед импортом.')
        if op=='outbound_lookup':
            require(url,'Укажите ссылку подписки.')
            return dict(via=T.path_for(st,key),members=sorted(map(int,group)))
        via=T.path_for(st,key) if group else q.get('via','direct')
        require(not group or q.get('via',via)==via,'Способ загрузки уже сохранён. Измените его в карточке сервера этой подписки.')
        T.validate_path(st,via,{int(k) for k in group})
        url,records=import_list(source,st,via,{int(k) for k in group})
        token=secrets.token_urlsafe(32)
        while len(_previews)>=3:_previews.pop(next(iter(_previews)))
        _previews[token]=(time.monotonic()+600,st['rev'],url,records,via)
        return dict(token=token,subscription=bool(url),
                    items=[dict({k:r[k] for k in ('uid','label','kind','host','port')},
                                already=any(v.get('uid')==r['uid'] for v in st['nodes'].values())) for r in records.values()])
    prepared=[]
    if op=='outbound_refresh':
        require(type(q.get('id')) is int,'Выберите сервер.')
        group=next(((url,rows) for url,rows in subscriptions(st).items()
                    if any(n==q['id'] for n,_,_ in rows)),None)
        require(group,'Выберите сервер из подписки.')
        url,rows=group
        key=T.subscription_key(url)
        _,records=import_list(url,st,T.path_for(st,key),{int(k) for k in T.import_members(st)[key]},rows)
        for n,row,original,rec in refreshed_profiles(st,rows,records):
            addr=E.resolve_outbound(rec['host'])
            if rec==original and row['ip']==addr:continue
            node=dict(row,ip=addr,uid=rec['uid'])
            T.store_outbound(node,rec,url)
            prepared.append((n,node))
    else:
        token=q.get('token')
        preview=_previews.get(token) if isinstance(token,str) else None
        require(preview and preview[1]==st['rev'],'Предпросмотр устарел. Откройте конфигурацию заново.')
        _,_,url,records,via=preview
        if url:T.set_path(st,T.subscription_key(url),via)
        items=q.get('items')
        require(isinstance(items,list) and 1<=len(items)<=32-len(st['nodes']),'Можно подключить до 32 серверов.')
        slots=P.candidates(st)
        require(len(slots)>=len(items),'Нет свободных адресов туннелей.')
        taken={node.get('uid') for node in st['nodes'].values()}
        names={node['name'].lower() for node in st['nodes'].values()}
        for item,n in zip(items,slots):
            require(isinstance(item,dict) and set(item)=={'uid','name','code'} and
                    all(isinstance(v,str) for v in item.values()),'Проверьте выбранные серверы.')
            uid=item['uid'];name=item['name'].strip()
            require(uid in records and uid not in taken,'Этот профиль уже добавлен или отсутствует в списке.')
            require(P.valid_server_name(name) and name.lower() not in names,
                    'Проверьте имя сервера. Имена должны отличаться.')
            taken.add(uid);names.add(name.lower())
            rec=records[uid]
            node=dict(code=code(item['code']),name=name,builtIn=False,suggest=None,transport='import',
                      v6=None,ip=E.resolve_outbound(rec['host']),imported=rec['kind'],uid=uid,subscription=bool(url))
            T.store_outbound(node,rec,url)
            prepared.append((n,node))
    if any(row['imported']=='xray' for _,row in prepared):N.domain_binary(download=True)
    tested=test_subscription(st,prepared) if op=='outbound_refresh' and prepared else None
    with lock:
        result=put_imports(st,prepared,tested=tested)
        if op=='outbound_add':_previews.pop(token,None)
        return result

def expire_imports(now):
    for cache in (_previews,_repairs):
        for key in list(cache):
            if cache[key][0]<=now:cache.pop(key)

def refresh_subscriptions():
    path=ROOT/'subscription-checks.json'
    while True:
        time.sleep(60)
        if not busy.acquire(False):continue
        try:
            expire_imports(time.monotonic())
            if U.running() or T.journal().exists():continue
            st=N.settings()
            try:due=json.loads(path.read_text())
            except (OSError,ValueError):due={}
            tick=time.time()
            for url,group in subscriptions(st).items():
                key=hashlib.sha256(url.encode()).hexdigest()
                if key not in due:
                    due[key]=tick+86400
                    continue
                if due[key]>tick:continue
                try:
                    outbound(dict(op='outbound_refresh',rev=st['rev'],id=group[0][0]))
                    due[key]=tick+86400
                except Exception:
                    # В панели показываем только факт ошибки, без адреса
                    # подписки, реквизитов или текста ответа провайдера.
                    due[key]=tick+3600
                    print('MyProxy: subscription update postponed',flush=True)
                break
            if due:put(path,json.dumps(due))
        except Exception:pass
        finally:busy.release()


def probe_plan(st,peers,source,via):
    """Отдаём для проверки только правила с отпечатком работающего экземпляра."""
    ref=peers[source][1]
    panel=N.panel_address()
    if via=='amnezia':
        pid,ns,_,_=N.namespace()
        raw,permitted,_=N.domain_config(st,peers)
        model=json.loads(raw)
        if panel and N.panel_routes(model,panel):raw=json.dumps(model,sort_keys=True,separators=(',',':'))
        key=(pid,R.hashof(raw.encode()),tuple(sorted((a,peers[a][1]) for a in permitted)))
        process=N._domain_proc
        def fresh():return process is N._domain_proc and key==N._domain_key and N.domain_ready(ns)
        identity=source+'/32'
        bindings={str(n):(N.b(n),N.stub(n),int(N.mark(n))) for n in [*map(int,st['nodes']),N.DIRECT] if n}
        table=[*ns,'nft','list','table','inet','mp_select']
    else:
        ns=[]
        rows=T.open_xray(st)
        raw,interfaces=N.xray_config(st,rows,peers,panel)
        require(raw,'У клиента нет активной подписки Xray.')
        model=json.loads(raw)
        owners={u['name']:rows[u['name']]['client'] for u in model['inbounds'][0]['users']}
        identity=next((k for k,v in owners.items() if v==ref),None)
        require(identity,'У клиента нет активной подписки Xray.')
        key=R.hashof((raw+json.dumps(owners,sort_keys=True)).encode())
        process=N._xray_proc
        def fresh():return process is N._xray_proc and key==N._xray_key and N.xray_ready(st)
        bindings={str(n):v for n,v in interfaces.items() if n!=N.PANEL}
        table=['nft','list','table','inet','mp_xray']
    require(process is not None and fresh() and cmd(*table,soft=True,timeout=3),
            'Маршруты ещё не синхронизированы. Повторите проверку через несколько секунд.')
    # Сверяем также привязку выходов. Для проверок ECH и HTTP она задаётся
    # обработчиком отдельно и берётся из той же таблицы интерфейсов.
    for out in model['outbounds']:
        if out['type']=='direct' and out['tag'].startswith('exit'):
            num=out['tag'][4:]
            if num=='0' and via=='amnezia':continue
            require(bindings.get(num)==(out.get('bind_interface'),out.get('inet4_bind_address'),out.get('routing_mark')),
                    'Не удалось подтвердить привязку выхода к интерфейсу.')
    # Процесс проверки не получает ключи или реквизиты подписок.
    return ns,fresh,dict(rules=model['route']['rules'],rule_sets=model['route'].get('rule_set',[]),
                         identity=identity,bindings=bindings)

def probe_expected(st,ref,primary,host,address,scheme,gateway_key=None,*,skip_shared=False,lookup=None):
    d=N.separate_routes(st['domainRouting'])
    literal=N.is_ipv4_item(host)
    if lookup is None:lookup=N.domain_lookup(d,ref,skip_shared=skip_shared)
    target,name,slot=lookup(host,'' if literal else address)
    if literal and not name and scheme=='http' and not skip_shared:target,slot=d['confirmed'],'confirmed'
    n=N.route_node(st,target,primary,slot)
    if literal and scheme=='https' and d.get('ech',True) and n==N.DIRECT:
        target='client'
        n=N.route_node(st,target,primary)
    choice=dict(target='block' if n is None else 'direct' if n==N.DIRECT else 'node:'+str(n),
                name=name,chain=target if target.startswith('chain:') else None)
    if skip_shared and name is None:choice['skipCommonRules']=True
    if target=='client' and len(N.gateway_ids(gateway_key))>1:choice['chain']=gateway_key
    if n is None and target!='block':
        # Запрет из-за отсутствия доступного выхода не подтверждает работу сервера.
        choice['unavailable']=choice['chain'] or ('node:'+str(primary) if target=='client' else target)
    return choice

def probe_result(saved,response):
    actual=response.get('actual')
    outcome=response.get('outcome')
    status=response.get('status')
    if outcome=='response' and type(status) is int and 200<=status<=599 and actual==saved['target'] and actual!='block':
        result=dict(outcome='match',actual=actual,status=status)
        if status in (301,302,303,307,308) and response.get('selfRedirect') is True:result['selfRedirect']=True
        return result
    if outcome=='blocked' and actual=='block' and saved['target']=='block':
        if saved.get('unavailable'):
            return dict(outcome='unconfirmed',selected='block',issue='unavailable')
        return dict(outcome='blocked',actual=actual)
    if outcome in ('different','blocked') and actual and actual!=saved['target']:
        return dict(outcome='different',actual=actual)
    return dict(outcome='unconfirmed',selected=response.get('selected'),issue=response.get('issue','engine'))

def probe_sites(rows,run,unchanged):
    """Prefer one address per effective exit. Bound both resources and operation time."""
    from concurrent.futures import ThreadPoolExecutor
    unique={};others=[]
    for item in rows:
        target=item['saved']['target']
        if target in unique:others.append(item)
        else:unique[target]=item
    candidates=([*unique.values()]+others)[:4]
    with lock:unchanged()
    if len(candidates)==1:
        candidates[0].update(run(candidates[0]))
    else:
        # A worker may take up to 13s. Never start another batch after a slow one.
        until=time.monotonic()+2
        with ThreadPoolExecutor(max_workers=2) as pool:
            for offset in range(0,len(candidates),2):
                if offset:
                    with lock:unchanged()
                    if time.monotonic()>=until:break
                batch=candidates[offset:offset+2]
                for item,response in zip(batch,pool.map(run,batch)):item.update(response)
    with lock:unchanged()

def route_probe(q):
    require(set(q)-{'destination'}=={'op','rev','ref','host','scheme','via'} and type(q['rev']) is int
            and q['via'] in ('amnezia','xray') and q['scheme'] in ('http','https')
            and isinstance(q['ref'],str) and re.fullmatch('[a-f0-9]{24}',q['ref'])
            and isinstance(q['host'],str) and 0<len(q['host'])<=253,'Проверьте клиента и адрес сайта.')
    ref,scheme,via=q['ref'],q['scheme'],q['via']
    value=q['host'].strip()
    literal=N.is_ipv4_item(value)
    host=N.public_v4(value) if literal else N.domain_name(value)
    destination=q.get('destination','')
    require(isinstance(destination,str) and (not destination or not literal and len(destination)<=15),
            'Укажите только один IPv4.')
    if destination:destination=N.public_v4(destination)
    try:E._host(host)
    except ValueError:raise Reject('Проверка доступна только для публичных адресов IPv4 и доменов.') from None
    require(not host.endswith(('.onion','.home.arpa','.lan','.localdomain')),'Нужен публичный адрес сайта.')
    with lock:
        st=N.snapshot(N.runtime_routes(N.settings()))
        require(st['rev']==q['rev'],'Настройки изменились. Обновите страницу.')
        require(N.domain_enabled(st),'Проверка доступна после включения и сохранения маршрутизации.')
        peers=N.read_peers()
        source=next((a for a,item in peers.items() if item[1]==ref),None)
        require(source,'Клиент не найден. Обновите страницу.')
        primary=N.assignments(st,peers).get(source)
        gateway_key=N.classify(peers[source][0],st,ref)
        require(ref not in st.get('paused',()) and N.configured(st,gateway_key),
                'Клиент на паузе или у него нет маршрута. Запрос не отправлялся.')
        ns,fresh,plan=probe_plan(st,peers,source,via)
        exit_id=N.client_exit(peers[source][0],st,ref)
        dns=N.applied_dns(st,N.dns_primary(st,peers[source][0],primary,ref),exit_id)
    skip=N.skip_common(st,exit_id)
    lookup=N.domain_lookup(N.separate_routes(st['domainRouting']),ref,skip_shared=skip)
    def expected(address,name=host):
        return probe_expected(st,ref,primary,name,address,scheme,gateway_key,skip_shared=skip,lookup=lookup)
    def unchanged():
        require(N.settings()['rev']==st['rev'] and fresh() and not U.running()
                and not T.journal().exists(),'Во время проверки маршруты изменились. Запустите проверку ещё раз.')
    result=dict(scheme=scheme,host=host,via=via,rev=st['rev'])
    # Для домена допускаем только адреса из ответа DNS выбранного клиента.
    if literal:addresses=[host]
    else:
        answer=N.probe_run([],'dns',host=host,binding=N.xray_binding(dns)) if dns is not None else {}
        addresses=answer.get('addresses')
        if not addresses:
            with lock:unchanged()
            return dict(result,outcome='unconfirmed',issue='dns',saved=expected(''))
    local=E._local_ips()
    if ns:
        local.update(ip.ip_address(a['local']) for dev in json.loads(cmd(*ns,'ip','-j','-4','addr',timeout=3))
                     for a in dev.get('addr_info',[]) if a.get('local'))
    local.update(ip.ip_address(v['ip']) for v in st['nodes'].values() if v.get('ip') and N.is_ipv4_item(v['ip']))
    for value in addresses:
        addr=ip.IPv4Address(N.public_v4(value))
        require(E._public(addr) and addr not in local,'Проверка адресов самой панели и серверов VPN недоступна.')
    require(not destination or destination in addresses,'Указанный IPv4 отсутствует в ответе DNS. Очистите поле IP для проверки по адресу из DNS.')
    # Validate the entire reply above before any request to the site. A manual
    # address narrows the network test but keeps the other calculated paths.
    rows=[]
    for address in dict.fromkeys(addresses):
        item=dict(address=address,saved=expected(address),outcome='calculated')
        if not literal:item['byIp']=expected(address,address)
        rows.append(item)
    exe=N.domain_binary()
    def run(item):
        saved=item['saved']
        response=N.probe_run(ns,'site',exe=str(exe),host=host,address=item['address'],
                             port=443 if scheme=='https' else 80,expected=saved['target'],**plan)
        return probe_result(saved,response)
    chosen=[r for r in rows if not destination or r['address']==destination]
    probe_sites(chosen,run,unchanged)
    result.update(chosen[0])
    if not literal:result.update(byName=expected(''),addresses=rows)
    return result

# Catalog network traffic never owns the routing lock. Only a complete,
# verified set of sources may reach the ordinary transactional apply path.
CATALOG_URL='https://raw.githubusercontent.com/itnos/myproxy-lists/'
# Only test fixtures set this override. Installed and source builds use the same signed catalog.
CATALOG_LOCAL=None
_catalog_lock=threading.Lock()
_catalog_status={}
_catalog_expiry=0
_catalog_message='Не удалось получить каталог. Продолжает работать сохранённая версия.'
_catalog_dns_slot=threading.Lock()

def catalog_dns(q):
    """An explicit read-only audit of saved lists. No HTTP or catalog calls."""
    from concurrent.futures import ThreadPoolExecutor
    ref=q.get('ref')
    offset=q.get('offset')
    require(set(q)=={'op','rev','ref','offset'} and type(offset) is int and 0<=offset<N.LIST_ENTRIES
            and type(ref) is str and T.valid_ref(ref),'Выберите клиента и сохранённые правила.')
    with lock:
        st=N.snapshot(N.runtime_routes(N.settings()))
        require(st['rev']==q['rev'] and N.domain_enabled(st),'Сохраните маршрутизацию и обновите страницу.')
        peers=N.read_peers()
        address=next((a for a,item in peers.items() if item[1]==ref),None)
        require(address and ref not in st.get('paused',()),'Выберите активного клиента.')
        name=peers[address][0]
        key=N.classify(name,st,ref)
        require(N.configured(st,key),'У клиента нет маршрута.')
        primary=N.assignments(st,peers).get(address)
        exit_id=N.client_exit(name,st,ref)
        dns=N.applied_dns(st,N.dns_primary(st,name,primary,ref),exit_id)
        require(dns is not None,'Нет доступного DNS для этого клиента.')
        binding=N.xray_binding(dns)
    skip=N.skip_common(st,exit_id)
    d=N.separate_routes(st['domainRouting'])
    lookup=N.domain_lookup(d,ref,skip_shared=skip)
    ids={r['list'] for r in N.domain_order(d) if r['client']==ref or not skip and not r['client']}
    hosts={}
    nets={}
    for group in d['lists']:
        if group['id'] not in ids:continue
        for v in group['domains']:
            if N.is_ipv4_item(v):
                nets.setdefault(group['name'],[]).append((ip.IPv4Network(v),v))
            else:hosts[v]=None
    require(hosts and nets,'У этого клиента нет одновременно активных правил для доменов и IP.')
    batch=list(hosts)[offset:offset+8]
    require(batch,'Запустите проверку заново.')
    def resolve(host):
        if host.endswith(('.onion','.home.arpa','.lan')):return []
        try:E._host(host)
        except ValueError:return []
        return N.probe_run([],'dns',host=host,binding=binding).get('addresses',[])
    def expected(host,addr):
        return probe_expected(st,ref,primary,host,addr,'https',key,skip_shared=skip,lookup=lookup)
    result=[]
    missing=[]
    with ThreadPoolExecutor(max_workers=2) as pool:
        for host,answers in zip(batch,pool.map(resolve,batch)):
            if not answers:missing.append(host)
            for value in dict.fromkeys(answers):
                addr=ip.IPv4Address(N.public_v4(value))
                hidden=expected(value,'')
                if not hidden['name']:continue
                visible=expected(host,value)
                if visible['name']==hidden['name']:continue
                net=next(v for n,v in nets[hidden['name']] if addr in n)
                risk=any(visible.get(k)!=hidden.get(k) for k in ('target','chain','unavailable'))
                result.append(dict(host=host,ip=value,network=net,visible=visible,hidden=hidden,risk=risk))
    with lock:
        fresh=N.snapshot(N.runtime_routes(N.settings()))
        require(fresh['rev']==st['rev'] and not U.running() and not T.journal().exists()
                and N.applied_dns(fresh,N.dns_primary(fresh,name,primary,ref),exit_id)==dns
                and N.assignments(fresh,peers).get(address)==primary,
                'Маршрут изменился. Запустите проверку заново.')
    return dict(done=offset+len(batch),total=len(hosts),matches=result,missing=missing,
                dns=dns,checked=int(time.time()))

def catalog_fetch(ref,path,limit):
    # Neither the browser nor a backup can supply a host, tag or path.
    if CATALOG_LOCAL is not None:
        with (CATALOG_LOCAL/path).open('rb') as f:return f.read(limit+1)
    try:return U._fetch(CATALOG_URL+ref+'/'+path,limit,12)
    except U.UpdateError:raise Reject(_catalog_message) from None

def catalog_index(refresh=False,*,fallback=False):
    global _catalog_expiry
    with _catalog_lock:
        cache=N.ROOT/'catalog-index.json'
        try:old=N.catalog_manifest(cache.read_bytes())
        except (OSError,N.DomainError):old=None
        if old and not refresh and time.monotonic()<_catalog_expiry:return old,''
        try:
            raw=catalog_fetch('main','manifest.json',128*1024)
            doc=N.catalog_manifest(raw)
            if old:
                require(doc==old or doc['version']>old['version'],N.CATALOG_ERROR)
                before={m['id']:m for m in old['services']}
                for m in doc['services']:
                    prior=before.get(m['id'])
                    require(not prior or prior==m or prior['revision']<m['revision'],N.CATALOG_ERROR)
            if old!=doc:put(cache,raw)
            _catalog_expiry=time.monotonic()+3600
            return doc,''
        except (OSError,Reject,N.DomainError) as exc:
            message=str(exc) if isinstance(exc,(Reject,N.DomainError)) else _catalog_message
            if old and fallback:return old,message
            raise Reject(message) from None

def catalog_read(doc,ids):
    index={m['id']:m for m in doc['services']}
    require(all(k in index for k in ids),'Сервис отсутствует в каталоге. Сохранённые адреса останутся на месте.')
    require(sum(index[k]['domains']+index[k]['ips'] for k in ids)<=N.CATALOG_ENTRIES,N.CATALOG_LIMIT_ERROR)
    require(sum(index[k]['size'] for k in ids)<=2*N.CATALOG_LIMIT,'Слишком большой набор готовых списков.')
    result={}
    for slug in ids:
        meta=index[slug]
        # One replaceable cache entry per service. Active and frozen revisions
        # live in routes.json and never depend on this disposable cache.
        cache=N.ROOT/('catalog-'+slug+'.txt')
        try:
            raw=cache.read_bytes()
            cached=hashlib.sha256(raw).hexdigest()==meta['sha256']
        except OSError:cached=False
        if not cached:
            try:raw=catalog_fetch('catalog-'+str(doc['version']),'lists/'+slug+'.txt',meta['size'])
            except OSError:raise Reject(_catalog_message) from None
        require(len(raw)==meta['size'] and hashlib.sha256(raw).hexdigest()==meta['sha256'],N.CATALOG_ERROR)
        values=N.catalog_parse(raw)
        N.catalog_items(meta,values)
        if not cached:put(cache,raw)
        result[slug]=(meta,values)
    return result

def catalog_request(q):
    require(type(q.get('rev')) is int,'Проверьте параметры каталога.')
    if q['op']=='catalog_dns':
        require(_catalog_dns_slot.acquire(False),'Проверка DNS уже идёт. Повторите чуть позже.')
        try:return catalog_dns(q)
        finally:_catalog_dns_slot.release()
    if q['op']=='catalog_previous':
        require(set(q)=={'op','rev','id'} and type(q['id']) is str,'Укажите список.')
        st=N.settings()
        require(q['rev']==st['rev'],'Настройки изменились. Обновите страницу.')
        group=next((g for g in st.get('domainRouting',{}).get('lists',[]) if g['id']==q['id']),None)
        source=catalog_history().get(q['id'],{})
        require(group and 'catalog' in group and source.get('current')==catalog_stamp(group),
                'Для этого списка нет предыдущей редакции.')
        prior=N.catalog_parts(source['previous'])[1]
        require([m['id'] for m,v in prior]==[s['meta']['id'] for s in group['catalog']['sources']],N.CATALOG_ERROR)
        return dict(sources=[dict(meta=m,values=rows) for m,rows in prior])
    if q['op']=='catalog_index':
        require(set(q)=={'op','rev','refresh'} and type(q['refresh']) is bool,'Проверьте параметры каталога.')
        doc,message=catalog_index(q['refresh'],fallback=not q['refresh'])
        return dict(version=doc['version'],services=doc['services'],warning=message)
    ids=q.get('ids')
    require(set(q)=={'op','rev','ids','version'} and type(q['version']) is int and
            type(ids) is list and 0<len(ids)<=N.CATALOG_IDS and all(type(k) is str for k in ids)
            and len(set(ids))==len(ids),'Проверьте выбранные сервисы.')
    doc,_=catalog_index(fallback=True)
    require(q['version']==doc['version'],'Каталог обновился. Повторите выбор сервисов.')
    sources=catalog_read(doc,ids)
    return dict(sources=[dict(meta=m,values=rows) for m,rows in sources.values()])

def catalog_stamp(group):
    return I.ks_hash([s['meta']['signature'] for s in group['catalog']['sources']])

def catalog_history():
    try:
        data=json.loads((N.ROOT/'catalog-previous.json').read_bytes())
        if isinstance(data,dict) and all(isinstance(row,dict) for row in data.values()):return data
    except (OSError,ValueError,RecursionError):pass
    return {}

def catalog_status(d):
    history=catalog_history()
    previous={g['id']:history[g['id']]['applied'] for g in d['lists']
              if 'catalog' in g and g['id'] in history and 'applied' in history[g['id']]
              and history[g['id']].get('current')==catalog_stamp(g)}
    return dict(_catalog_status,previous=previous)

def catalog_checkpoint(before,after):
    # One previous public snapshot per updated list, with no manual pins,
    # account names, rules or secrets. Ignore it if the update didn't commit.
    prior=catalog_history()
    entries={}
    for a,b in zip(before['lists'],after['lists']):
        if 'catalog' not in b:continue
        key=b['id']
        if a['catalog']==b['catalog']:
            if key in prior:entries[key]=prior[key]
        else:
            sources=N.catalog_parts(a)[1]
            entries[key]=dict(current=catalog_stamp(b),applied=int(time.time()),
                              previous=N.catalog_group({},[],sources,False))
    put(N.ROOT/'catalog-previous.json',json.dumps(entries,ensure_ascii=False))

def catalog_metadata_only(old,new):
    if not old or old==new:return False
    # Catalog ownership and ordering within a list are not routing inputs.
    # Do not skip an explicit re-apply or any change to rules or list IDs.
    def route_values(d):
        groups=[]
        for g in d['lists']:
            item=dict(g,domains=set(g['domains']))
            item.pop('catalog',None)
            groups.append(item)
        return dict(d,lists=groups)
    return (any('catalog' in g for d in (old,new) for g in d['lists']) and
            route_values(old)==route_values(new))

def catalog_guard(st,before,after):
    """Compare changed rows with all relevant ancestors in both directions."""
    from urllib.parse import urlsplit
    protected={P.gateway(),I.site_name(),st.get('endpoint',{}).get('domain')}
    protected.update(n.get('ip') for n in st['nodes'].values())
    protected.update(urlsplit(r['url']).hostname for r in st.get('keenetic',{}).values())
    protected.update(v.partition(':')[0] for v in st.get('clientEntries',{}).values())
    protected.discard(None)
    protected.discard('')
    policies={}
    for r in N.domain_order(after):
        policies.setdefault(r['list'],{})[r['client']]=r['target']
    changes={}
    for a,b in zip(before['lists'],after['lists']):
        delta=set(a['domains'])^set(b['domains'])
        if not delta:continue
        changes[a['id']]=delta
        require(len(delta)<=max(10,min(100,len(a['domains'])//2)),
                'В списке «'+a['name']+'» много изменений. Проверьте их вручную.')
        coverage=0
        for v in delta:
            if N.is_ipv4_item(v):
                net=ip.IPv4Network(v)
                coverage+=net.num_addresses
                risk=any(N.is_ipv4_item(h) and ip.IPv4Address(h) in net for h in protected)
            else:risk=any(h==v or a['subdomains'] and h.endswith('.'+v) for h in protected)
            require(not risk,'Изменение «'+v+'» затрагивает доступ к панели, серверу или роутеру.')
        require(coverage<=65536,'В списке «'+a['name']+'» изменился крупный диапазон IP. Проверьте его вручную.')
    if not changes:return False
    def check_overlaps(groups):
        owners={}
        for g in groups:
            if g['id'] not in policies:continue
            for v in g['domains']:owners.setdefault(v,[]).append(g)
        # Index only existing prefixes. There is no need to enumerate hosts
        # or materialise 31 new network objects for every individual address.
        networks={}
        for v in owners:
            if N.is_ipv4_item(v):
                net=ip.IPv4Network(v)
                networks.setdefault(net.prefixlen,{})[int(net.network_address)]=v
        for v,exact in owners.items():
            number=N.is_ipv4_item(v)
            if number:
                net=ip.IPv4Network(v)
                addr=int(net.network_address)
                parents=[rows.get(addr>>(32-n)<<(32-n)) for n,rows in networks.items() if n<=net.prefixlen]
            else:
                labels=v.split('.')
                parents=['.'.join(labels[i:]) for i in range(len(labels)-1)]
            for p in parents:
                for other in owners.get(p,()):
                    if not number and p!=v and not other['subdomains']:continue
                    for group in exact:
                        a,b=group['id'],other['id']
                        if a==b or v not in changes.get(a,()) and p not in changes.get(b,()):continue
                        require(policies[a]==policies[b],'Проверьте пересечение «'+v+'» в списках «'+
                                group['name']+'» и «'+other['name']+'». Маршруты различаются.')
    check_overlaps(after['lists'])
    check_overlaps(before['lists'])
    return not policies.keys().isdisjoint(changes)

def catalog_auto(st):
    return [g for g in st.get('domainRouting',{}).get('lists',[]) if g.get('catalog',{}).get('auto')]

def refresh_catalog():
    before=N.settings()
    if not catalog_auto(before):return False
    old=N.domain_settings(before['domainRouting'])
    doc,_=catalog_index(True)
    index={m['id']:m for m in doc['services']}
    fetch=[]
    for g in catalog_auto(before):
        for source in g['catalog']['sources']:
            meta=source['meta']
            latest=index.get(meta['id'])
            require(latest,'В каталоге отсутствует «'+meta['name']+'». Прежние записи сохранены.')
            if latest==meta:continue
            require(latest['revision']>meta['revision'],N.CATALOG_ERROR)
            fetch.append(meta['id'])
    if not fetch:return False
    changed=catalog_read(doc,fetch)
    groups=[]
    for g in old['lists']:
        if g.get('catalog',{}).get('auto'):
            pins,sources=N.catalog_parts(g)
            for m,values in sources:
                if m['id'] in changed:
                    kept=set(values).intersection(changed[m['id']][1])
                    require(len(kept)*2>=len(values),'В «'+m['name']+'» исчезло больше половины записей. Проверьте изменения вручную.')
            g=N.catalog_group(g,pins,[changed.get(m['id'],(m,v)) for m,v in sources],True)
        groups.append(g)
    d=N.domain_settings(dict(old,lists=groups))
    effective=catalog_guard(before,old,d)
    if _domain_waiter.locked() or not busy.acquire(False):raise BlockingIOError()
    applied=False
    try:
        with lock:
            st=N.settings()
            if (st['rev']!=before['rev'] or st['domainRouting']!=before['domainRouting'] or
                    T.journal().exists() or U.running()):raise BlockingIOError()
            st['domainRouting']=d
            N.check_targets(st)
            if effective and d['enabled']:N.domain_config(st,N.read_peers())
            history=catalog_history()
            catalog_checkpoint(old,d)
            try:
                if effective and d['enabled']:
                    update(st)
                    applied=True
                else:
                    st['rev']+=1
                    N.save(st)
            except Exception:
                put(N.ROOT/'catalog-previous.json',json.dumps(history,ensure_ascii=False))
                raise
            return True
    finally:
        busy.release()
        if applied:_ks_changed.set()

def watch_catalog():
    global _catalog_status
    # Never replace the restored snapshot immediately on service startup.
    delay=3600
    while True:
        time.sleep(delay)
        delay=3600
        try:
            if not catalog_auto(N.settings()):
                _catalog_status={}
                continue
            changed=refresh_catalog()
            _catalog_status=dict(checked=int(time.time()),changed=changed)
        except BlockingIOError:delay=60
        except Exception as exc:
            msg=str(exc) if isinstance(exc,(N.DomainError,Reject)) else _catalog_message
            _catalog_status=dict(checked=int(time.time()),warning=msg)

def domains(q):
    with lock:
        st=N.settings()
        if q.get('rev')!=st['rev']:
            if q['op']=='domains':raise RouteConflict('Настройки изменились. Правки остались в форме.')
            raise Reject('Настройки изменились. Обновите страницу.')
        d=N.domain_settings(q.get('config'))
        N.check_targets(dict(st,domainRouting=d))
        links=T.open_xray(st)
        require(not any(r['client'] in links for r in d['rules']),
                'Выберите клиента Amnezia. Его правила действуют и для Xray.')
        if q['op']=='domain_preview':
            ref=q.get('ref')
            item=next((v for v in N.read_peers().values() if v[1]==ref),None)
            require(item and isinstance(q.get('host'),str),'Выберите клиента и укажите домен или IPv4.')
            key=N.classify(item[0],st,ref)
            if not N.configured(st,key) or ref in st.get('paused',[]):return dict(target='block',blocked=True)
            exit_id=N.client_exit(item[0],st,ref)
            skip_shared=N.skip_common(st,exit_id)
            primary=N.gateway(N.snapshot(st),key,exit_id)
            group=len(N.gateway_ids(key))>1
            snap=None
            def resolve(t,slot=None):
                if N.target_nodes(t):
                    n=N.route_node(snap,t,primary,slot)
                    if n==N.DIRECT:return 'direct'
                    return 'node:'+str(n) if n is not None else 'block'
                if t=='client':return 'node:'+str(primary) if primary is not None and not N.exit_off(st,primary) else 'block'
                return t
            def preview(config):
                nonlocal snap
                snap=N.snapshot(dict(st,domainRouting=dict(config,enabled=True)))
                lookup=N.domain_lookup(config,ref,skip_shared=skip_shared)
                address=q.get('destination','')
                choice,name,slot=lookup(q['host'],address)
                result=dict(target=resolve(choice,slot),name=name)
                if address.strip() and q['host'].strip():
                    # Compare the draft entirely offline, including hidden HTTPS names.
                    def variant(host,scheme='https'):
                        return probe_expected(snap,ref,primary,host,'',scheme,key,skip_shared=skip_shared,lookup=lookup)
                    result.update(byName=variant(q['host']),byIp=variant(address.strip()),byHttp=variant(address.strip(),'http'))
                if skip_shared and name is None:result['skipCommonRules']=True
                if group and (choice=='direct' or N.direct_reserve(choice) or N.is_ipv4_item(q['host'].strip())):
                    result['gateway']=resolve('client')
                if choice.startswith("chain:"):result['chain']=choice
                elif choice=='client' and group:result['chain']=key
                if name is None and not skip_shared and N.is_ipv4_item(q['host'].strip()):
                    t=N.separate_routes(config)['confirmed']
                    result['confirmed']=resolve(t,'confirmed')
                    if t.startswith("chain:"):result['confirmedChain']=t
                    elif t=='client' and group:result['confirmedChain']=key
                return result
            # Calculate both under the same revision. A draft is never evidence
            # that the saved route changed or that the destination responded.
            result=preview(d)
            if not N.domain_enabled(st):
                result['saved']=dict(target=resolve('client'),off=True)
                if group:result['saved']['chain']=key
            elif N.separate_routes(d)!=client_policy(st['domainRouting'],links):
                result['saved']=preview(st['domainRouting'])
            return result
        if d['enabled'] and N.domain_direct(d):
            require(q.get('allowDirect') is True,'Подтвердите прямой выход с вашего сервера.')
        if links:
            # Keep any dormant v1.5.0 entries until the link is bound or removed.
            old=st.get('domainRouting',{}).get('rules',[])
            ids={item['id'] for item in d['lists']}
            dormant=[r for r in old if r['client'] in links and r['list'] in ids and
                     'client' not in links[r['client']]]
            if dormant:d=N.domain_settings(dict(d,rules=d['rules']+dormant))
        if catalog_metadata_only(st.get('domainRouting'),d):
            require(not T.journal().exists() and not U.running(),'Дождитесь завершения текущей операции.')
            st.update(domainRouting=d,rev=st['rev']+1)
            N.save(st)
            return dict(saved=True,rev=st['rev'],config=client_policy(d,links),metadataOnly=True)
        st['domainRouting']=d
        if d['enabled']:N.domain_config(st,N.read_peers())
    # Keep the monitoring loop running during the optional download.
    if d['enabled']:N.domain_binary(download=True)
    with lock:
        require(not T.journal().exists() and not U.running() and N.settings()['rev']==st['rev'],
                'Настройки изменились. Обновите страницу.')
        warning=update(st)
        result=dict(saved=True,rev=st['rev'],config=client_policy(d,links))
        if warning:result['warning']=warning
        return result

def restore_routes(q):
    # A fresh ingress may not have sing-box yet. Validate the entire plan first,
    # then recheck it after downloading, without stopping the monitoring loop.
    for retry in (False,True):
        if retry:N.domain_binary(download=True)
        with lock:
            require(not T.journal().exists() and not U.running(),'Дождитесь завершения текущей операции.')
            st=N.settings()
            require(q.get('rev')==st['rev'],'Конфигурация уже изменилась. Обновите страницу.')
            try:return T.transfer(q,st,sys.modules[__name__])
            except T.RouterMissing:
                if retry:raise Reject('Не удалось подготовить маршрутизацию. Настройки не изменены.')

_client_roster=None

def reserve_operation(op):
    if op=='domains':
        # Only one save may wait. Never wait under lock or with a snapshot
        # of settings. Check the revision after the previous writer finishes.
        require(_domain_waiter.acquire(False),'Уже ожидается сохранение маршрутов. Правки остались в форме.')
        try:
            if busy.acquire(timeout=DOMAIN_WAIT):return
            task='Идёт синхронизация с Keenetic.' if _ks_writer.locked() else 'Сервер ещё занят.'
            raise Reject(task+' Правки остались в форме. Повторите сохранение чуть позже.')
        finally:_domain_waiter.release()
    if not busy.acquire(False):raise Reject('Уже выполняется другая операция. Повторите чуть позже.')

# Telegram consumes existing health samples. Neither a test nor a retry changes
# policy, triggers a probe, or uses the entry server's default route.
TG_HOST='api.telegram.org'
TG_NETWORK='Не удалось отправить сообщение через выбранные серверы.'
TG_RATE='Telegram ограничил частоту отправки.'
TG_CONFIG='Проверьте настройки бота и чата Telegram.'
TG_CANCEL='Настройки изменились. Повторите проверку.'
_tg_test_lock=threading.Lock()
_tg_test=None

def telegram_servers(st,item,field):
    ids=item[field] if item[field] is not None else N.dns_order(st)
    return [n for n in ids if type(n) is int and 0<=n<=220 and str(n) in st['nodes'] and not N.exit_off(st,n)]

def telegram_current(st,current,ids):
    # Check the identity and administrator's switch again just before sending.
    # The last reachability verdict never removes a transport candidate.
    for n in ids:
        key=str(n)
        node=current['nodes'].get(key)
        if not node or N.exit_off(current,n) or N._identity(n,node)!=N._identity(n,st['nodes'][key]):return False
    return True

def telegram_post(n,item,text,valid):
    import ssl,http.client
    require(type(n) is int and 0<=n<=220,'Выберите выходной сервер.')
    binding=N.xray_binding(n)
    address=N.probe_dns(TG_HOST,binding)[0]
    body=json.dumps(dict(chat_id=item['chat'],text=text,link_preview_options=dict(is_disabled=True)),
                    ensure_ascii=False).encode()
    header=('POST /bot'+item['token']+'/sendMessage HTTP/1.1\r\nHost: '+TG_HOST+
            '\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: '+str(len(body))+'\r\n\r\n')
    # A raw bound socket cannot reconnect via a system resolver, HTTP proxy or redirect.
    with N.probe_socket(binding,N.public_v4(address),443,socket.SOCK_STREAM) as raw:
        with ssl.create_default_context().wrap_socket(raw,server_hostname=TG_HOST) as conn:
            if not valid():return 0,{}
            conn.sendall(header.encode('ascii')+body)
            with http.client.HTTPResponse(conn) as response:
                response.begin()
                data=response.read(65537)
                if len(data)>65536:raise ValueError()
                return response.status,json.loads(data)

def telegram_send(st,item,text,valid):
    ids=telegram_servers(st,item,'via')
    if not ids:return dict(error='Нет включённых серверов для отправки.',retry=60)
    for n in ids:
        try:
            if not valid():return dict(error=TG_CANCEL,retry=1)
            status,data=telegram_post(n,item,text,valid)
            if not status:return dict(error=TG_CANCEL,retry=1)
            if type(data) is not dict:continue
            if status==200 and data.get('ok') is True and type(data.get('result',{}).get('message_id')) is int:
                return dict(server=st['nodes'][str(n)]['name'])
            code=data.get('error_code',status)
            if code==429:
                params=data.get('parameters')
                wait=params.get('retry_after') if type(params) is dict else None
                return dict(error=TG_RATE,retry=wait if type(wait) is int and 0<wait<=2147483647 else 60)
            if code in (401,404):return dict(error='Telegram отклонил токен. Проверьте токен бота.',retry=None)
            if code in (400,403):return dict(error='Проверьте ID чата и право бота отправлять сообщения. В личном чате нажмите «Запустить».',retry=None)
        except Exception:
            # No raw network errors, response descriptions or request URLs in logs or UI.
            continue
    return dict(error=TG_NETWORK,retry=60)

def telegram_title(st):
    domain=st.get('endpoint',{}).get('domain')
    return 'MyProxy · '+(domain or P.gateway())

def telegram_draft(q,st):
    require(set(q)=={'op','rev','config'} and type(q['config']) is dict and
            set(q['config'])==set(T.TELEGRAM_FIELDS)|{'token'},TG_CONFIG)
    item=q['config'].copy()
    if item['token']=='' and st.get('telegram'):item['token']=T.open_telegram(st)['token']
    return T.validate_telegram(item,st)

def telegram_test(q,st):
    global _tg_test
    item=telegram_draft(q,st)
    require(_tg_test_lock.acquire(False),'Пробное сообщение уже отправляется.')
    job=_tg_test=dict(id=secrets.token_hex(16))
    def test():
        try:
            def valid():
                if T.journal().exists():return False
                current=N.settings()
                return current.get('telegram')==st.get('telegram') and telegram_current(st,current,telegram_servers(st,item,'via'))
            res=telegram_send(st,item,telegram_title(st)+'\n✅ Проверка уведомлений в Telegram.',valid)
            job['result']=res
        except Exception:job['result']=dict(error=TG_NETWORK)
        finally:_tg_test_lock.release()
    try:threading.Thread(target=test,daemon=True,name='telegram-test').start()
    except Exception:
        _tg_test_lock.release()
        raise
    return dict(id=job['id'])

def telegram_edit(q,st):
    if q['op']=='telegram_delete':
        require(set(q)=={'op','rev','confirm'} and q['confirm'] is True and 'telegram' in st,TG_CONFIG)
        del st['telegram']
    else:T.store_telegram(st,telegram_draft(q,st))
    if 'telegram' in st:st['telegram']['edit']=secrets.token_hex(8)
    st['rev']+=1
    N.save(st)
    telegram.wake.set()
    return dict(ok=True,rev=st['rev'],telegram=telegram.public(st))


def telegram_message(st,batch):
    def stamp(t):return time.strftime('%d.%m %H:%M',time.gmtime(t))
    def duration(seconds):
        minutes=max(1,seconds//60)
        hours,minutes=divmod(minutes,60)
        return (str(hours)+' ч ' if hours else '')+str(minutes)+' мин'
    lines=[telegram_title(st)+' · UTC']
    for k,row in batch.items():
        node=st['nodes'][k]
        name=node['name']+(' · '+node['code'] if node.get('code') else '')
        start=row['start']
        if 'end' in row:
            end=row['end']
            label='Сервер снова доступен' if row['sent'] else 'Сбой завершён'
            lines.append('🟢 '+label+' · '+name+'\n'+stamp(start)+' — '+stamp(end)+' · '+duration(end-start))
        else:lines.append('🔴 Сервер недоступен · '+name+'\nС '+stamp(start))
    return '\n\n'.join(lines)

class TelegramMonitor:
    """One persisted incident per server. Only the sampler writes the outbox."""
    def __init__(self):
        self.wake=threading.Event()
        self.state={}
        self.sending=None
        self.saved=None
        self.status=(None,{})
        self.generations={}
    def public(self,st):
        item=st.get('telegram')
        if not item:return None
        epoch,status=self.status
        result={k:item[k] for k in T.TELEGRAM_FIELDS}
        if epoch==item['epoch']:result.update(status)
        return result
    def load(self,epoch):
        path=N.ROOT/'telegram-state.json'
        try:
            data=json.loads(path.read_text())
            if data['epoch']==epoch and type(data['rows']) is dict:return data
        except (FileNotFoundError,KeyError,TypeError,ValueError):pass
        return dict(epoch=epoch,rows={})
    def persist(self):
        raw=json.dumps(self.state,sort_keys=True)
        if raw==self.saved:return
        N.put(N.ROOT/'telegram-state.json',raw+'\n',0o600)
        self.saved=raw
    def observe(self,st,now):
        cfg=st['telegram']
        rows=self.state['rows']
        watched={str(n) for n in telegram_servers(st,cfg,'watch')}
        for k in rows.keys()-watched:del rows[k]
        with N.health.lock:
            samples=dict(N.health.rows)
            instant=N.health.clock()
            generations={k:N.health.generation[int(k)] for k in watched}
        pending={}
        previous,self.generations=self.generations,generations
        for k in sorted(watched,key=int):
            n=int(k)
            node=st['nodes'][k]
            # Re-encryption of an imported profile must not create a new incident.
            key=N.exit_usage.key(n,node)
            row=rows.get(k)
            if row and (row['key']!=key or (k in previous and previous[k]!=generations[k])):
                del rows[k]
                row=None
            sample=samples.get(n)
            # No transitions on stale data, a lone positive probe or time spent offline.
            if not sample or sample['key']!=N._identity(n,node) or instant-sample['at']>95:continue
            stable=sample['at']-sample['since']
            since=now-int(instant-sample['since'])
            if sample['good']:
                if not row or stable<cfg['up']*60:continue
                if 'end' not in row:row.update(end=max(row['start'],since),ready=now+30)
            else:
                if not row:
                    if stable<cfg['down']*60:continue
                    row=rows[k]=dict(key=key,start=since,sent=False,ready=now+30)
                # A second interruption before delivery cancels the queued 'up'.
                row.pop('end',None)
                if row['sent']:continue
            pending[k]=row.copy()
        # The first confirmed transition opens one 30-second window for all servers.
        return pending if any(row['ready']<=now for row in pending.values()) else {}
    def complete(self,job,now):
        state=self.state
        if job['epoch']!=state.get('epoch'):return
        result=job['result']
        if 'error' in result:
            if result['error']==TG_CANCEL:return
            wait=result.get('retry')
            state.update(error=result['error'],retry=now+wait if wait else None)
            return
        state.pop('retry',None)
        state.pop('error',None)
        state['last']=now
        for k,sent in job['batch'].items():
            row=state['rows'].get(k)
            if not row or (row['key'],row['start'])!=(sent['key'],sent['start']):continue
            if 'end' not in sent:row['sent']=True
            else:del state['rows'][k]
    def dispatch(self,st,batch):
        job=self.sending=dict(epoch=st['telegram']['epoch'],batch=batch)
        observed=self.generations
        via=telegram_servers(st,st['telegram'],'via')
        def valid():
            if T.journal().exists():return False
            current=N.settings()
            if current.get('telegram')!=st['telegram']:return False
            if not telegram_current(st,current,via+list(map(int,batch))):return False
            # A slow attempt can outlive the outage. Rebuild the message on the
            # next tick instead of sending an obsolete alert through a reserve.
            with N.health.lock:
                for k,event in batch.items():
                    n=int(k)
                    sample=N.health.rows.get(n)
                    if (not sample or sample['good']!=('end' in event) or N.health.generation[n]!=observed[k]
                            or N.health.clock()-sample['at']>95):return False
            return True
        def send():
            try:
                item=T.open_telegram(st)
                job['result']=telegram_send(st,item,telegram_message(st,batch),valid)
            except P.PairError:job['result']=dict(error=TG_CONFIG,retry=None)
            except Exception:job['result']=dict(error=TG_NETWORK,retry=60)
            self.wake.set()
        try:threading.Thread(target=send,daemon=True,name='telegram-send').start()
        except Exception:
            self.sending=None
            raise
    def tick(self,st,now):
        cfg=st.get('telegram')
        if self.sending and 'result' in self.sending:
            self.complete(self.sending,now)
            self.sending=None
        if not cfg or not cfg['enabled']:
            if self.state or self.saved is None:
                (N.ROOT/'telegram-state.json').unlink(missing_ok=True)
                self.state={}
                self.saved=''
                self.status=(None,{})
            return
        if self.state.get('epoch')!=cfg['epoch']:
            self.state=self.load(cfg['epoch'])
            self.saved=None
        state=self.state
        if state.get('edit')!=cfg.get('edit'):
            state['edit']=cfg.get('edit')
            if state.get('error')!=TG_RATE:
                state.pop('retry',None)
                state.pop('error',None)
        batch=self.observe(st,now)
        count=sum(not row['sent'] or 'end' in row for row in state['rows'].values())
        if not count and state.get('retry',0) is not None and (state.get('error')!=TG_RATE or state['retry']<=now):
            state.pop('retry',None)
            state.pop('error',None)
        self.persist()
        status={k:state[k] for k in ('last','error','retry') if k in state}
        self.status=(cfg['epoch'],dict(status,pending=count))
        retry=state.get('retry',0)
        if batch and not self.sending and retry is not None and retry<=now:self.dispatch(st,batch)
    def watch(self):
        stamp=None
        while True:
            self.wake.clear()
            try:
                if not T.journal().exists():
                    stat=N.CONF.stat()
                    changed=(stat.st_ino,stat.st_mtime_ns)
                    if changed!=stamp:
                        st=N.settings()
                        stamp=changed
                    self.tick(st,int(time.time()))
            except Exception:
                self.status=(self.state.get('epoch'),dict(error='Не удалось обработать уведомления. Проверьте хранилище Telegram.'))
            self.wake.wait(3)

telegram=TelegramMonitor()


class ResourceHistory:
    """Ingress host only. The sampler is the sole writer, outside routing locks."""
    fields=('first','last','busy','ticks','cpu_peak','cpu_n','high',
            'ram_sum','ram_peak','ram_n','disk_sum','disk_peak','disk_n')

    def __init__(self,path):
        self.path=path
        self.lock=threading.Lock()
        self.stop=threading.Event()
        self.rows={}
        self.dirty=set()
        self.latest=None
        self.previous=None
        self.error=False

    @staticmethod
    def cpu():
        # user and nice already include guest and guest_nice.
        with open('/proc/stat',encoding='ascii') as f:fields=f.readline().split()
        if len(fields)<9 or fields[0]!='cpu':raise ValueError()
        return tuple(map(int,fields[1:9]))

    @staticmethod
    def memory():
        values={}
        with open('/proc/meminfo',encoding='ascii') as f:
            for line in f:
                name,_,rest=line.partition(':')
                if name in ('MemTotal','MemAvailable'):
                    value,units=rest.split()
                    if units!='kB':raise ValueError()
                    values[name]=int(value)*1024
                if len(values)==2:break
        return values['MemAvailable'],values['MemTotal']

    @staticmethod
    def disk():
        v=os.statvfs('/')
        # Exclude reserved blocks from the effective capacity, like df.
        return v.f_bavail*v.f_frsize,(v.f_blocks-v.f_bfree+v.f_bavail)*v.f_frsize

    @staticmethod
    def read(fn):
        try:return fn()
        except (OSError,KeyError,ValueError):return None

    def sample(self,at,mon,cpu,cores,ram,disk):
        # Timestamp the interval by its start. A reading at exactly 17:00:00
        # completes the last second of 16:59, not the first second of 17:00.
        sec=at-1
        m=sec//60
        prior=self.previous
        self.previous=at,mon,cpu,cores
        busy=ticks=0
        if (prior and cpu and prior[2] and at-prior[0]==1 and
                .5<=mon-prior[1]<=1.5 and prior[3]==cores):
            delta=[a-b for a,b in zip(cpu,prior[2])]
            # Skip a reset or inconsistent tick rather than fabricating a
            # spike. Idle, I/O wait and hypervisor steal are not CPU work.
            if min(delta)>=0:
                ticks=sum(delta)
                busy=sum(delta[i] for i in (0,1,2,5,6))
        load=100*busy/ticks if ticks else None
        current=dict(at=at,cpu=load,cores=cores)
        for key,pair in [('ram',ram),('disk',disk)]:
            current[key]=None
            if pair and 0<=pair[0]<=pair[1] and pair[1]:
                free,total=pair
                current[key]=dict(free=free,total=total,used=100*(total-free)/total)
        with self.lock:
            # Only the second poll completes a measured interval. Don't
            # charge the second before startup as a missing CPU sample.
            if not prior:
                self.latest=current
                return
            if (prior[0]-1)//60!=m or at<=prior[0]:
                for old in list(self.rows):
                    if not m-1439<=old<=m:
                        self.rows.pop(old)
                        self.dirty.discard(old)
            row=self.rows.setdefault(m,dict.fromkeys(self.fields,0))
            if row['last']>sec:
                # A backward wall-clock correction must not duplicate data.
                if at==row['last']:return
                row=self.rows[m]=dict.fromkeys(self.fields,0)
            if not row['last']:row['first']=sec
            row['last']=at
            if ticks:
                row['busy']+=busy
                row['ticks']+=ticks
                row['cpu_peak']=max(row['cpu_peak'],load)
                row['cpu_n']+=1
                row['high']+=int(load>90)
            for key in ('ram','disk'):
                if not current[key]:continue
                value=current[key]['used']
                row[key+'_sum']+=value
                row[key+'_peak']=max(row[key+'_peak'],value)
                row[key+'_n']+=1
            self.dirty.add(m)
            self.latest=current

    def persist(self,at,load=False):
        # Read once at startup. One short transaction per minute afterwards,
        # even when nobody has the dashboard open. No disk I/O in requests.
        m=(at-1)//60
        try:
            import sqlite3,contextlib
            fd=os.open(self.path,os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            try:os.fchmod(fd,0o600)
            finally:os.close(fd)
            with contextlib.closing(sqlite3.connect(self.path,timeout=.2)) as db,db:
                db.execute('CREATE TABLE IF NOT EXISTS samples(m INTEGER PRIMARY KEY,'+
                           ','.join(self.fields)+')')
                db.execute('DELETE FROM samples WHERE m<? OR m>?',(m-1439,m))
                if load:
                    rows={}
                    for minute,*values in db.execute('SELECT m,'+','.join(self.fields)+' FROM samples'):
                        if not all(type(x) in (int,float) and 0<=x<float('inf') for x in values):continue
                        row=dict(zip(self.fields,values))
                        if not minute*60<=row['first']<row['last']<=(minute+1)*60:continue
                        if row['busy']>row['ticks'] or bool(row['ticks'])!=bool(row['cpu_n']):continue
                        if row['high']>row['cpu_n'] or any(row[k+'_n']>60 or row[k+'_peak']>100
                                                           for k in ('cpu','ram','disk')):continue
                        rows[minute]=row
                    with self.lock:self.rows=rows
                if self.dirty:
                    db.executemany('INSERT OR REPLACE INTO samples VALUES(?'+',?'*len(self.fields)+')',
                                   ([i]+[self.rows[i][f] for f in self.fields] for i in self.dirty if m-1439<=i<=m))
            self.dirty.clear()
            self.error=False
        except Exception:
            if not self.error:print('MyProxy: история ресурсов доступна только в памяти',flush=True)
            self.error=True

    def watch(self):
        at=round(time.time())
        self.persist(at,load=True)
        try:
            while not self.stop.is_set():
                try:
                    at=round(time.time())
                    self.sample(at,time.monotonic(),self.read(self.cpu),os.cpu_count(),
                                self.read(self.memory),self.read(self.disk))
                    if at%60==0 or len(self.dirty)>1 and not self.error:self.persist(at)
                except Exception:
                    self.previous=None
                # Re-align after suspension or a clock change, never replay
                # missed polls in a burst.
                self.stop.wait(max(.1,min(1.5,at+1-time.time())))
        finally:self.persist(at)

    @staticmethod
    def summary(rows):
        if not rows:return None
        result={}
        for key in ('cpu','ram','disk'):
            n=sum(r[key+'_n'] for r in rows)
            if not n:
                result[key]=None
                continue
            if key=='cpu':
                # Aggregate the raw times, not rounded minute percentages.
                mean=100*sum(r['busy'] for r in rows)/sum(r['ticks'] for r in rows)
            else:mean=sum(r[key+'_sum'] for r in rows)/n
            result[key]=[round(mean,2),round(max(r[key+'_peak'] for r in rows),2)]
        result['high']=sum(r['high'] for r in rows) if result['cpu'] else None
        return result

    def report(self,period):
        now=round(time.time())
        with self.lock:
            current=self.latest
            if not current or not 0<=now-current['at']<=4:current=None
            result=dict(current=current,temporary=self.error)
            if period=='now':return result
            # Requests arriving just before the next sample should not
            # flag an interval that is still being measured as a gap.
            if current and now-current['at']<=1:now=current['at']
            step,count=(1,60) if period=='hour' else (60,24)
            end=(now-1)//60+1
            start=end-step*count
            rows={m:r.copy() for m,r in self.rows.items() if start<=m<end}
        first=min((r['first'] for r in rows.values()),default=now)
        bins=[]
        partial=[]
        for i in range(count):
            left=start+i*step
            group=[rows[m] for m in range(left,left+step) if m in rows]
            bins.append(self.summary(group))
            expected=min(now,(left+step)*60)-max(first,left*60)
            if expected>0 and any(sum(r[k+'_n'] for r in group)<expected for k in ('cpu','ram','disk')):
                partial.append(i)
        result['chart']=dict(start=start*60,step=step*60,since=first,bins=bins,
                             overall=self.summary(list(rows.values())),partial=partial)
        return result

resources=None

def run(q):
    op=q['op']
    if op in ('catalog_index','catalog_read','catalog_previous','catalog_dns'):return catalog_request(q)
    if op=='amnezia_admin':return amnezia_admin(q)
    if op=='update_status':return dict(version=U.current(),update=U.status())
    if op=='update_check':
        require(set(q)<={'op','rev','refresh'} and type(q.get('refresh',False)) is bool,'Проверьте запрос обновления.')
        return U.check(refresh=q.get('refresh',False))
    if op=='installer_check':
        require(set(q)=={'op','rev','kind'} and q['kind'] in ('exit','ipv6') and type(q['rev']) is int,
                'Проверьте параметры команды.')
        ref=U.current()
        result=P.installer_status(q['kind'])
        require(ref==U.current(),'Версия изменилась. Обновите страницу.')
        return dict(result,ref=ref)
    # No network waits under the panel lock. Do not create a one-time code
    # if the matching installer is gone or its checksum is wrong.
    if op in ('invite','transport_invite'):
        availability=P.installer_status()
        installer_error=None
        if availability['installer'] in ('missing','invalid'):
            installer_error=dict(error=availability['message'],installer=availability['installer'])
    if op=='domain_normalize':
        # Pure draft validation. It must never reserve the writer, resolve
        # names on the network, save the configuration or trigger router sync.
        filter_ips=q.get('skipInvalidIPs',False)
        require(set(q)-{'skipInvalidIPs'}=={'op','rev','domains','subdomains'} and type(filter_ips) is bool and type(q['domains']) is list
                and type(q['subdomains']) is bool and len(q['domains'])<=N.DOMAIN_ENTRIES
                and all(isinstance(v,str) for v in q['domains']),'Проверьте параметры списка.')
        # One result per input, so the editor can reuse unchanged names and
        # deduplicate them with the plain ASCII entries in their original order.
        if not filter_ips:return dict(domains=[N.domain_item(v,q['subdomains']) for v in q['domains']])
        items=[]
        skipped={}
        # Older ipaddress versions treat part of the IETF protocol block
        # as public. Apply the same draft filter without changing old backups.
        protocol=ip.IPv4Network('192.0.0.0/24')
        for i,raw in enumerate(q['domains']):
            try:
                item=N.domain_item(raw,q['subdomains'])
                if N.is_ipv4_item(item) and item not in ('192.0.0.9','192.0.0.10') and ip.IPv4Network(item).overlaps(protocol):
                    raise N.AddressError('Адрес зарезервирован.','Служебный диапазон 192.0.0.0/24')
                items.append(item)
            except N.DomainError as e:
                # Only a draft may omit unusable IPs. A bad domain, URL or
                # wildcard still requires correction before saving a rule.
                value=raw.strip()
                if isinstance(e,N.AddressError):reason=e.reason
                elif re.fullmatch(r'[0-9.]+/\S*',value):reason='Нужна маска от /0 до /32'
                elif re.fullmatch(r'[0-9.]+:\d+',value):reason='Укажите IPv4 без порта'
                elif value.count(':')>=2 and '://' not in value:reason='IPv6 не поддерживается'
                else:raise
                items.append(None)
                skipped[str(i)]=reason
        return dict(domains=items,skipped=skipped)
    if op=='resources':
        require(set(q)=={'op','rev','period'} and q['period'] in ('now','hour','day') and
                type(q['rev']) is int and q['rev']>=0,'Проверьте период статистики.')
        require(resources is not None,'Статистика временно недоступна.')
        return resources.report(q['period'])
    if op=='traffic':
        client,node,period=q.get('client'),q.get('server'),q.get('period')
        require(set(q)=={'op','rev','period','client','server'} and period in ('hour','day') and
                isinstance(client,str) and (not client or T.valid_ref(client)) and
                isinstance(node,str),'Проверьте фильтры трафика.')
        st=N.settings()
        require(q['rev']==st['rev'],'Обновите данные панели.')
        if node not in ('','direct','other'):
            require(node in st['nodes'],'Сервер больше не доступен.')
            node=N.exit_usage.key(int(node),st['nodes'][node])
        return dict(chart=N.history.chart(period,client,node) if N.history else None)
    require(not T.journal().exists(),'Служба завершает изменение настроек. Обновите данные чуть позже.')
    if op=='telegram_result':
        job=_tg_test
        require(set(q)=={'op','id','rev'} and job and q['id']==job['id'],'Запустите проверку ещё раз.')
        return dict(result=job.get('result'))
    if op=='domain_keenetic':return ks_estimate(q)
    if op=='keenetic_device':return manage_keenetic(q)
    if op in ('keenetic_progress','keenetic_cancel'):
        require(I.keenetic_fields(q) and T.valid_ref(q['ref']),I.KS_BAD)
        with lock:
            st=N.settings()
            record=st.get('keenetic',{}).get(q['ref'])
            require(record,'Клиент больше не подключён к Keenetic.')
            if op=='keenetic_cancel':
                live=_ks_live.get(q['ref'])
                require(live and not live['undo'] and q['rev']==st['rev'] and q['run']==live['id'] and
                        _ks_writing.get(q['ref'])==record['box'] and live['progress'].get('stage') not in ('save','undo'),
                        'Эта операция уже завершается. Обновите карточку Keenetic.')
                live['stop']=True
            return dict(ok=True,status=ks_status(st,q['ref']))
    if op=='xray_sub':
        require(set(q)=={'op','token'},'Нет доступа.')
        return xray_sub(q.get('token'))
    if op=='share_check':return share_check(q)
    if op=='server_status':
        with lock:
            st=N.settings()
            routes={}
            gateway_status(routes,st)
            roster=_client_roster
        # Чтение статистики и времени рукопожатия не задерживает переключение.
        result=server_status(st,routes=routes)
        if q.get('includeClients') is True and q.get('rev')==st['rev']:
            result['clientStats']=None
            if roster and roster[0]==st['rev'] and time.monotonic()-roster[1]<35:
                result['clientsAt'],result['clientStats']=N.client_stats(roster[2],result['observedAt'])
        return result
    if op in I.KEENETIC_OPS or op in I.OUTBOUND_REPAIR or op in ('outbound_preview','outbound_lookup','outbound_path','outbound_add','outbound_refresh','xray_save','xray_remove','xray_link','xray_original','xray_pause','xray_resume','xray_test','xray_rotate','add','channel_add','fingerprint','ssh_pin','ssh_test','ssh_store','ssh_forget','ssh_move','ssh_repair','update_install','addresses','domains','domain_preview','route_probe','settings_restore','restore'):
        reserve_operation(op)
        notify_routers=False
        try:
            require(not T.journal().exists(),'Служба завершает изменение настроек. Обновите данные чуть позже.')
            require(not U.running(),'Идёт обновление панели. Дождитесь завершения.')
            if op in I.KEENETIC_OPS:return manage_keenetic(q)
            if op.startswith('outbound_'):
                try:return outbound(q)
                except ValueError:raise Reject('Не удалось проверить адрес профиля. Нужен другой публичный сервер.') from None
            if op.startswith('xray_'):return xray_manage(q)
            if op=='ssh_repair':return repair_ssh(q)
            if op.startswith('ssh_'):return manage_ssh(q)
            if op in ('settings_restore','restore'):return restore_routes(q)
            if op=='route_probe':return route_probe(q)
            if op in ('domains','domain_preview'):
                result=domains(q)
                notify_routers=op=='domains' and result.get('saved') is True and not result.get('metadataOnly')
                return result
            if op=='addresses':return I.save_endpoint(q,sys.modules[__name__])
            if op=='update_install':
                with lock:
                    require(not T.journal().exists(),'Дождитесь восстановления настроек.')
                    require(q.get('rev')==N.settings()['rev'],'Обновите данные и проверьте версию ещё раз.')
                    return U.start(q)
            if op=='fingerprint': return user_ssh(pinned(q,N.settings()))
            return add(q)
        finally:
            busy.release()
            if notify_routers:_ks_changed.set()
    with lock:
        require(not T.journal().exists(),'Дождитесь восстановления настроек.')
        st=N.settings()
        if op=='state': return public(st)
        require(not U.running(),'Идёт обновление панели. Дождитесь завершения.')
        require(not busy.locked(),'Дождитесь завершения текущей операции.')
        if op=='enroll':
            return P.claim(q,st,sys.modules[__name__])
        require(q.get('rev')==st['rev'],'Конфигурация уже изменилась. Обновите страницу.')
        if op=='telegram_test':return telegram_test(q,st)
        if op in ('telegram_save','telegram_delete'):return telegram_edit(q,st)
        if op in ('exit_save','exit_delete','exit_cleanup','client_exit'):return edit_exit(q,st)
        if op in ('rule','delete'):
            require('exitProfiles' not in st and not st.get('clientExits') and not st.get('skipCommonRules'),
                    'Обновите страницу и откройте раздел «Выходы».')
        if op in T.CLIENT_OPS:return T.manage_client(q,st,sys.modules[__name__])
        if op in ('invite','transport_invite'):
            if op=='invite':
                if installer_error:return installer_error
                result=P.invite(q,st,sys.modules[__name__])
            else:
                result=P.change_ticket(q,st,sys.modules[__name__],installer_error=installer_error)
            if availability['installer']=='unavailable' and 'command' in result:
                result['warning']=availability['message']
            return result
        if op=='revoke':return P.revoke(q)
        if op in ('export','preview','clients_preview','clients_restore',
                  'settings_preview','settings_plan','settings_reset'):
            return T.transfer(q,st,sys.modules[__name__])
        if op in ('remove','probe','server_switch','server_edit'):
            n=q.get('id')
            require(type(n)==int and str(n) in st['nodes'],'Нет такого узла.')
            row=st['nodes'][str(n)]
            if op=='server_edit':return edit_server(st,n,q)
            if op=='server_switch':return switch_server(st,n,q.get('enabled'))
            if op=='probe':
                value=probe(n,st)
                return dict(ip=value,status=server_status(st,n)['nodes'][str(n)])
            return remove_node(q,st,n)
        elif op=='default':
            repair=st['default'] is not None and not N.configured(st,st['default'])
            if repair:N.check_exits(st)
            st=N.with_skip_common(st,'',q.get('skipCommonRules',N.skip_common(st,'')))
            # Смена режима общих правил не требует рабочего туннеля.
            # При смене самого назначения все проверки сохраняются.
            st['default']=selected_gateway(q,st,default=True,existing=st['default'])
            return dict(ok=True,warning=update(st,repair=repair))
        elif op=='rule':
            p=prefix(q.get('prefix'))
            target=selected_gateway(q,st)
            old=q.get('old')
            require(p not in st['rules'] or p==old,'Префикс уже занят.')
            if old:
                require(old in st['rules'],'Префикс не найден.')
                del st['rules'][old]
            require(len(st['rules'])<128,'Слишком много правил.')
            st['rules'][p]=target
        elif op=='delete':
            st['rules'].pop(prefix(q.get('prefix')),None)
        else: raise Reject('Неизвестная операция.')
        update(st,(old,p) if op=='rule' and old and old!=p else None)
        return {'ok':True}
WEB_UNIT='myproxy-web.service'
WEB_CHECK='http://127.0.0.1:18787/private/admin.js'
WEB_ATTEMPTS=Path('/run/myproxy-web-restarts.json')

def web_error():
    # Exercise the real session check without cookies, credentials, nginx or DNS.
    result=sp.run(['/usr/bin/curl','-q','--noproxy','*','--connect-timeout','1','--max-time','2',
                   '-s','-o','/dev/null','-w','%{http_code}',WEB_CHECK],
                  capture_output=True,timeout=4)
    if result.returncode in (7,28,52,56):return 'curl '+str(result.returncode)
    # A broken local probe is not evidence that the web service needs restarting.
    result.check_returncode()
    if result.stdout!=b'401':return 'HTTP '+str(int(result.stdout))
    return None

def web_instance():
    result=sp.check_output(['systemctl','show','-p','ActiveState,SubState,InvocationID',WEB_UNIT],
                           stderr=sp.DEVNULL,text=True,timeout=4)
    unit=dict(line.split('=',1) for line in result.splitlines() if '=' in line)
    if unit.get('ActiveState')=='active' and unit.get('SubState')=='running':
        return unit.get('InvocationID') or None

def web_defaults():
    # Browser-only upgrades may predate the v1.3.3 installer fix. Never replace
    # an existing Gunicorn configuration or make the service's home writable.
    config=BASE/'gunicorn.conf.py'
    if config.exists() or config.is_symlink():return
    options=sp.check_output(['/usr/bin/gunicorn','--help'],stderr=sp.DEVNULL,timeout=6)
    if b'--no-control-socket' not in options:return
    with tempfile.NamedTemporaryFile(dir=BASE,prefix='.mp-gunicorn-') as f:
        f.write(b'control_socket_disable = True\n')
        f.flush()
        os.fchmod(f.fileno(),0o644)
        try:os.link(f.name,config)
        except FileExistsError:pass

class WebWatchdog:
    interval=15
    def __init__(self):
        self.reset()
        self.recovering=self.limited=False
    def reset(self):
        self.instance=None
        self.failures=0
    def tick(self):
        if busy.locked() or U.running() or T.journal().exists():return self.reset()
        error=web_error()
        if not error:
            if self.recovering:print('MyProxy web: responding again',flush=True)
            self.recovering=self.limited=False
            return self.reset()
        instance=web_instance()
        if not instance:return self.reset()  # Respect an explicit stop.
        with U.LOCK.open('a') as install:
            try:fcntl.flock(install,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return self.reset()
            if not busy.acquire(False):return self.reset()
            try:
                # Never hold the routing lock while waiting for HTTP or systemd.
                if not lock.acquire(False):return self.reset()
                try:
                    if U.running() or T.journal().exists():return self.reset()
                finally:lock.release()
                if instance!=self.instance:
                    self.reset()
                    self.instance=instance
                self.failures+=1
                if self.failures>=3:self.recover(error)
            finally:busy.release()
    def recover(self,error):
        # Persist the budget across controller restarts, but not a reboot.
        now=time.monotonic()
        history=json.loads(WEB_ATTEMPTS.read_text()) if WEB_ATTEMPTS.exists() else []
        recent=[t for t in history if 0<=now-t<900]
        if len(recent)>=2 or (recent and now-recent[-1]<120):
            if not self.limited:print('MyProxy web: restart limit reached, monitoring continues',flush=True)
            self.limited=True
            return
        try:web_defaults()
        except (OSError,sp.SubprocessError):
            print('MyProxy web: could not apply optional Gunicorn setting',flush=True)
        if self.instance!=web_instance():return self.reset()
        U.replace(WEB_ATTEMPTS,json.dumps(recent+[now]).encode())
        self.reset()
        self.recovering=True
        self.limited=False
        print('MyProxy web: three failed checks, trying to restart',WEB_UNIT,error,flush=True)
        sp.run(['systemctl','--job-mode=fail','try-restart',WEB_UNIT],timeout=110,check=True,
               stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    def watch(self):
        delay=self.interval
        while True:
            time.sleep(delay)
            started=time.monotonic()
            try:self.tick()
            except Exception as exc:
                self.reset()
                print('MyProxy web: monitoring error',type(exc).__name__,flush=True)
            delay=max(1,self.interval-(time.monotonic()-started))

def routing_stamp(st):
    # Ревизия защищает форму от устаревших изменений. Для сети важны
    # только параметры подключения, назначения, правила и состояние выходов.
    config={k:v for k,v in st.items() if k not in ('rev','next','nodes','_healthy','clientEntries','exitProfiles','clientExits','keenetic','telegram','servicePaths')}
    config['prefixes']=N.prefix_index(st)
    config['clientExits']=st.get('clientExits',{})
    config['nodes']={k:{f:v for f,v in row.items() if f not in
                        ('name','code','sshAccess','serverNumber','relocated','portPair','externalPort')}
                     for k,row in st['nodes'].items()}
    return R.hashof(json.dumps(config,sort_keys=True).encode())

def confirm_moves(st):
    # A console move has no SSH completion callback. Only a live observation
    # of the expected external address proves the moved profile works.
    pending=[(int(k),row) for k,row in st['nodes'].items() if row.get('relocated') and not row.get('disabled')]
    if not pending or busy.locked() or U.running() or P.pending():return
    done=[]
    for n,row in pending:
        state,addr=N.health.read(n,row)
        if state in ('up','recovering') and addr==row['ip']:done.append(row)
    if done:
        for row in done:row.pop('relocated')
        st['rev']+=1
        N.save(st)

def monitor():
    global _client_roster
    stamp=None; ticks=0; renewal=0; retry_xray=retry_bridge=0
    while True:
        N.recheck.clear()
        try:
            with lock:
                st=N.settings()
                if T.journal().exists():T.recover(st)
                confirm_moves(st)
                start_missing(st)
                if st.get('endpoint',{}).get('useSite') and time.monotonic()>=renewal and not busy.locked():
                    renewal=time.monotonic()+ (3600 if (ROOT/'.site-error').exists() else 43200)
                    threading.Thread(target=I.renew_site,args=(sys.modules[__name__],),daemon=True).start()
                if st.get('endpoint',{}).get('port'):
                    try:I.maintain_port(st)
                    except Exception:pass  # Do not delay the fail-closed routing check.
                pid,ns,paths,port=N.namespace()
                if '0' not in st['nodes']:
                    contents=N.host_block(paths,port)
                    if put(ROOT/'fresh.nft',contents) or not cmd('nft','list','table','inet','mp_fresh',soft=True): N.nft(contents)
                peers=N.read_peers()
                # Переиспользуем уже прочитанные имена и идентификаторы для списка клиентов.
                _client_roster=(st['rev'],time.monotonic(),peers)
                N.sync_imports(st,retire=False)
                st=N.snapshot(N.runtime_routes(st))
                inputs=(pid,routing_stamp(st),peers)
                value=(inputs,N.routing_health(st))
                if N.domain_enabled(st) and not N.domain_ready(ns):stamp=None
                timer=time.monotonic()
                repair=bool(N._broken_bridges) and timer>=retry_bridge
                if stamp!=value or repair or not cmd(*ns,'nft','list','table','inet','mp_select',soft=True) or ticks%24==0:
                    try:
                        N.apply(st,force=(stamp!=value or ticks%24==0))
                        retry_xray=0
                    except N.XrayUnavailable:
                        # Amnezia уже применена. Повторяем только второй вход.
                        retry_xray=timer+5
                        print('MyProxy: приём Xray закрыт, повторный запуск через 5 секунд',flush=True)
                    retry_bridge=timer+N.CHECK_SECONDS
                    # Локальный отказ или ремонт моста меняет фактический
                    # набор выходов уже в процессе применения.
                    stamp=(inputs,N._applied)
                elif st.get('xray') and not N.xray_ready(st) and timer>=retry_xray:
                    try:
                        N.sync_xray(N.snapshot(st,unusable=N._broken_bridges),peers)
                        retry_xray=0
                    except Exception:retry_xray=timer+5
                (ROOT/'sync').touch()
                ticks+=1
        except Exception:
            # A missing Amnezia table cannot establish current Xray authorization.
            with lock:N.stop_xray()
            if stamp is not None or ticks==0: print('Waiting for Amnezia ingress or route guard',flush=True)
            ticks=1; stamp=None
        if N.recheck.wait(5):
            # Собрать почти одновременные ответы, не ожидая самый медленный.
            time.sleep(.2)
# Сокет используется сайтом и локальной проверкой после обновления.
# Размер файла копии ограничен и в nginx, и в веб-службе.
MAX_FRAME=13*1024*1024

def read_request(stream):
    def unique(pairs):
        obj=dict(pairs)
        if len(obj)!=len(pairs):raise ValueError()
        return obj
    def invalid(value):raise ValueError()
    line=stream.readline(MAX_FRAME+1)
    message='Неверный формат запроса.'
    require(0<len(line)<=MAX_FRAME and line.endswith(b'\n'),message)
    try:
        q=json.loads(line.decode('utf-8'),object_pairs_hook=unique,parse_constant=invalid,parse_float=invalid)
    except (ValueError,RecursionError,OverflowError):
        raise Reject(message) from None
    require(type(q) is dict and isinstance(q.get('op'),str) and
            re.fullmatch('[a-z][a-z_]{0,39}',q['op']),message)
    if 'rev' in q:require(type(q['rev']) is int and q['rev']>=0,message)
    if q['op'] in ('enroll','xray_sub','xray_dial','xray_feedback','share_check'):require(len(line)<=4096,message)
    return q

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.connection.settimeout(8)
            try:request=read_request(self.rfile)
            except (ConnectionError,socket.timeout):return
            self.connection.settimeout(450)
            if request['op'] in ('xray_dial','xray_feedback'):
                try:res=xray_transport(request,self.connection)
                except Exception:res=dict(error='Ошибка загрузки.')
                if res is None:return
            else:res=run(request)
        except RouteConflict as e:res={'error':str(e),'conflict':'routing'}
        except (Reject,P.PairError,U.UpdateError,I.Stop,N.DomainError) as e:res={'error':str(e)}
        except Exception as e:
            print('Request failed:',type(e).__name__,getattr(e.__traceback__,'tb_lineno',0),flush=True)
            res={'error':'Операция не завершена. Обновите список и проверьте доступность VPS и туннелей.'}
        try:self.wfile.write(json.dumps(res,ensure_ascii=False).encode()+b'\n')
        except (ConnectionError,socket.timeout):pass

class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True
    slots=threading.BoundedSemaphore(12)
    def verify_request(self,request,client_address):
        # В Linux проверяем реального отправителя, а не только права группы сокета.
        if not sys.platform.startswith('linux'):return True
        import struct
        try:
            size=struct.calcsize('iII')
            _,uid,_=struct.unpack('iII',request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,size))
            return uid in (0,os.geteuid()) or uid==pwd.getpwnam('myproxy').pw_uid
        except (OSError,KeyError,struct.error):return False
    def process_request(self,request,client_address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:super().process_request(request,client_address)
        except Exception:
            self.slots.release()
            raise
    def process_request_thread(self,request,client_address):
        try:super().process_request_thread(request,client_address)
        finally:self.slots.release()

if __name__=='__main__':
    os.umask(0o077)
    init()
    if sys.argv[1:] == ['init']: sys.exit(0)
    if os.path.exists(SOCK): os.unlink(SOCK)
    with Server(SOCK,Handler) as server:
        os.chown(SOCK,0,pwd.getpwnam('myproxy').pw_gid)
        os.chmod(SOCK,0o660)
        import signal
        N.usage=N.ClientUsage(ROOT/'usage.json')
        N.history=N.TrafficHistory(ROOT/'traffic.sqlite3')
        resources=ResourceHistory(ROOT/'resources.sqlite3')
        N.health.load_history()
        def terminate(*args):raise SystemExit(0)
        signal.signal(signal.SIGTERM,terminate)
        threading.Thread(target=N.watch_usage,daemon=True,name='client-statistics').start()
        sampler=threading.Thread(target=resources.watch,daemon=True,name='resource-statistics')
        sampler.start()
        threading.Thread(target=monitor,daemon=True).start()
        threading.Thread(target=N.watch_exits,daemon=True,name='exit-health').start()
        threading.Thread(target=telegram.watch,daemon=True,name='telegram-notifications').start()
        threading.Thread(target=N.watch_dns,daemon=True,name='dns-health').start()
        threading.Thread(target=watch_keenetic,daemon=True,name='keenetic-sync').start()
        threading.Thread(target=watch_catalog,daemon=True,name='service-catalog').start()
        threading.Thread(target=refresh_subscriptions,daemon=True,name='subscriptions').start()
        threading.Thread(target=WebWatchdog().watch,daemon=True,name='web-watchdog').start()
        try:server.serve_forever()
        finally:
            resources.stop.set()
            sampler.join(timeout=1)
            N.history.flush()
            N.health.flush_history()
            N.usage.flush()
