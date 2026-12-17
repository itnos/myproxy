"""Root-only operations behind a local Unix socket. Never accepts shell code."""
import base64, hashlib, ipaddress as ip, json, os, pwd, re, secrets, socket, socketserver, threading, subprocess as sp, time, sys
import network as N
import reverse as P
import transfer as T
import updater as U
import ingress as I
from network import R,ROOT,BASE,B,CONF,LEG,CT,cmd,put,path
SOCK='/run/myproxy-control/manage.sock'
lock=threading.RLock()
busy=threading.Lock()
class Reject(Exception): pass
def require(ok,why):
    if not ok: raise Reject(why)
def code(s):
    require(isinstance(s,str) and re.fullmatch('[A-Z]{2}',s) and s!='RU','Страна задаётся двумя латинскими буквами')
    return s
def prefix(s):
    require(isinstance(s,str) and re.fullmatch('[A-Z][A-Z0-9]{1,9}',s),'Префикс должен содержать 2–10 латинских букв или цифр и начинаться с буквы.')
    return s
def init():
    if CONF.exists(): return
    st=dict(active={},default=None,nodes={},rules={},next=1,rev=1)
    if LEG.exists():
        c=json.loads(LEG.read_text())
        require(c['role']=='ru' and c['armed'] and c['container']==CT and ip.IPv4Address(c['exit4']).is_global,'Проверьте существующую связку.')
        st.update(active={'IL':0},default='IL',nodes={'0':dict(name='IL-01',code='IL',ip=c['exit4'],v6=c['peer6'],builtIn=True)},rules={'IL':'IL'})
    N.save(st)
def netparse(value,st):
    try: addr=ip.ip_address(value)
    except ValueError: raise Reject('Введите публичный IPv4 или IPv6 без скобок.')
    require(isinstance(value,str) and '%' not in value and addr.is_global and not addr.is_multicast and
            not addr.is_reserved and not addr.is_loopback and not addr.is_link_local and
            (addr.version==4 or (addr in ip.ip_network('2000::/3') and not addr.sixtofour and not addr.teredo)),
            'Нужен публичный IP нового VPS.')
    blocked={a['local'] for it in json.loads(cmd('ip','-j','addr')) for a in it['addr_info']}
    blocked.update(addr for v in st['nodes'].values() for addr in (v['ip'],v['v6']))
    require(str(addr) not in blocked,'Адрес уже используется.')
    dev,_=R.route('-6' if addr.version==6 else '-4',str(addr))
    main,_=R.route('-6','2606:4700:4700::1111') if addr.version==6 else R.route('-4','1.1.1.1')
    require(dev==main,'Для SSH требуется публичный маршрут.')
    return str(addr)
def user_ssh(payload):
    uid=pwd.getpwnam('myproxy')
    p=sp.run(['/usr/bin/python3','-B',str(BASE/'sshops.py')],cwd=str(BASE),user=uid.pw_uid,group=uid.pw_gid,extra_groups=(),
             input=json.dumps(payload),stdout=sp.PIPE,stderr=sp.DEVNULL,text=True,timeout=410,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    require(p.returncode==0 and len(p.stdout)<=4096,'Ошибка запуска SSH.')
    result=json.loads(p.stdout)
    if 'error' in result: raise Reject(result['error'][:180])
    return result
def pinned(request,st):
    host=netparse(request.get('host',''),st); port=request.get('port')
    require(type(port)==int and 1<=port<=65535,'Проверьте порт SSH.')
    return {'host':host,'port':port,'op':request['op']}
def add(request):
    with lock:
        st=N.settings()
        ssh=pinned(request,st)
        title=request['name'].strip()
        require(re.fullmatch(r'[A-Za-zА-Яа-яЁё0-9 _.-]{1,32}',title) and all(x['name'].lower()!=title.lower() for x in st['nodes'].values()),'Укажите уникальное имя сервера.')
        target=code(request['code'])
        isnew=target not in st['active']
        p=prefix(request['prefix']) if isnew else None
        require(not p or p not in st['rules'],'Этот префикс уже используется.')
        require(re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',request['user']) and 0<len(request['password'])<=512 and re.fullmatch('SHA256:[A-Za-z0-9+/]{43}',request['fingerprint']),'Проверьте данные SSH и отпечаток.')
        slots=P.candidates(st)
        _,local6=R.route('-6','2606:4700:4700::1111')
        private,pub=P.keypair()
        keys=P.shared()
        ssh.update(user=request['user'],password=request.pop('password'),fingerprint=request['fingerprint'],
                   payload=dict(peer6=local6,slots=slots,peerkey=pub,shared=keys))
    data=user_ssh(ssh); ssh.clear()
    with lock:
        st=N.settings()
        v4=netparse(data['v4'],st);v6=netparse(data['v6'],st)
        require(ip.ip_address(v4).version==4 and ip.ip_address(v6).version==6 and netparse(request['host'],st) in (v4,v6),'Проверьте адреса сервера.')
        n=data['n']
        require(type(n) is int and n in slots and str(n) not in st['nodes'],'Неверный номер канала.')
        cfg=P.ingress(n,v4,'ssh6',v6)
        require(cfg['v6']==local6,'Проверьте исходный IPv6.')
        try:
            P.configure(n,cfg,private,R.key(data['pub']),keys)
            P.start(n)
            st['nodes'][str(n)]=dict(name=title,code=target,ip=v4,v6=v6,builtIn=False,suggest=p,transport='ssh6',ownerKey=P.fingerprint(pub),externalPort=cfg['peerport'])
            st['next']=max(st['next'],n+1); st['rev']+=1
            N.save(st)
        except Exception:
            N.detach(n,None)
            P.clear(n)
            raise
    return {'added':n}
def probe(n,st):
    row=st['nodes'][str(n)]
    if n:
        pid,ns,_,_=N.namespace()
        N.attach(n,pid,ns)
    try: N.tunnel_probe(n,row['ip'])
    except Exception: raise Reject('Тест внешнего IPv4 не пройден. Маршруты не переключались.')
    return row['ip']
def public(st):
    out=json.loads(json.dumps(st))
    out.pop('paused',None)
    out.pop('clientEntries',None)
    try:out['endpoint']=I.endpoint(st)
    except (I.Stop,OSError,ValueError):out['endpoint']=None
    out['pending']=P.view()
    out['update']=U.status()
    try:out['version']=json.loads((N.BASE/'repository.json').read_text())['ref']
    except (OSError,ValueError,KeyError,TypeError):out['version']=None
    out['ingress6']=None
    try:
        source=ip.IPv6Address(R.route('-6','2606:4700:4700::1111')[1])
        if source.is_global and not source.scope_id:out['ingress6']=str(source)
    except (RuntimeError,ValueError,KeyError,IndexError):pass
    for k,v in out['nodes'].items():
        v.pop('v6',None)
        v['age']=N.status(int(k))
        if v.get('ownerKey') and v.get('externalPort',0)==54000+int(k):
            v['cleanup']=P.command('leave',v['ownerKey'])
        if v.get('relocated'):
            cfg=json.loads((path(int(k))/'settings.json').read_text())
            v['move']=P.command('move',k,cfg['transport'],cfg.get('v6') or cfg['v4'],v['ownerKey'])
    try:
        clients=N.client_rows(st)
        pid,ns,paths,port=N.namespace()
        N.guard_legacy(st,paths,port)
        live=cmd(*ns,'nft','list','table','inet','mp_select',soft=True)
        out['clients']=clients
        out['observedAt']=int(time.time())
        out['sync']=bool(live and (ROOT/'sync').exists() and time.time()-(ROOT/'sync').stat().st_mtime<35)
    except Exception:
        out.update(sync=False,clients=[])
    return out
def update(st):
    old=N.settings()
    try:
        N.apply(st)
        st['rev']+=1; N.save(st)
    except Exception:
        try: N.apply(old)
        except Exception: pass
        raise Reject('Изменения не применены. Проверьте Amnezia, сеть и состояние туннелей.')
def retire(st,n,alternative):
    row=st['nodes'][str(n)]
    country=row['code']
    if st['active'].get(country)!=n:
        require(alternative is None,'Для резерва замена не нужна.')
        return
    if alternative is not None:
        require(type(alternative)==int and alternative!=n and
            st['nodes'].get(str(alternative),{}).get('code')==country,'Выберите другой сервер этой страны.')
        probe(alternative,st)
        st['active'][country]=alternative
    else:
        del st['active'][country]
        if st['default']==country:st['default']=None
        st['rules']={p:v for p,v in st['rules'].items() if v!=country}
def remove_node(q,st,n):
    row=st['nodes'][str(n)]
    require(q.get('confirm')==row['name'],'Введите имя удаляемого сервера.')
    if q.get('replacement') is not None:
        other=st['nodes'].get(str(q['replacement']),{})
        require(not other.get('fingerprint') or q.get('confirmKey')==other['fingerprint'],'Сверьте отпечаток резервного сервера.')
    if not n:
        require(row.get('builtIn') and LEG.is_file() and (LEG.parent/'.owner').read_text()==R.OWNER,'Не удалось проверить исходный туннель.')
    old=st['active'].get(row['code'])==n
    retire(st,n,q.get('replacement'))
    if old:update(st)  # Switch or block clients before stopping anything.
    if n:
        try:ns=N.namespace()[1]
        except Exception:ns=None
        N.detach(n,ns)
        P.clear(n)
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
    st['rev']+=1
    N.save(st)
    return {'ok':True}
def run(q):
    op=q['op']
    if op=='update_status':return dict(version=U.current(),update=U.status())
    require(not T.journal().exists(),'Служба завершает изменение настроек. Обновите данные чуть позже.')
    if op in ('add','fingerprint','update_check','update_install','addresses'):
        if not busy.acquire(False): raise Reject('Уже выполняется другая операция. Повторите чуть позже.')
        try:
            require(not U.running(),'Идёт обновление панели. Дождитесь завершения.')
            if op=='addresses':return I.save_endpoint(q,sys.modules[__name__])
            if op=='update_check':return U.check()
            if op=='update_install':
                with lock:
                    require(not T.journal().exists(),'Дождитесь восстановления настроек.')
                    require(q.get('rev')==N.settings()['rev'],'Обновите данные и проверьте версию ещё раз.')
                    return U.start(q)
            if op=='fingerprint': return user_ssh(pinned(q,N.settings()))
            return add(q)
        finally: busy.release()
    with lock:
        require(not T.journal().exists(),'Дождитесь восстановления настроек.')
        st=N.settings()
        if op=='state': return public(st)
        require(not U.running(),'Идёт обновление панели. Дождитесь завершения.')
        require(not busy.locked(),'Дождитесь завершения текущей операции.')
        if op=='enroll':
            return P.claim(q,st,sys.modules[__name__])
        require(q.get('rev')==st['rev'],'Конфигурация уже изменилась. Обновите страницу.')
        if op in T.CLIENT_OPS:return T.manage_client(q,st,sys.modules[__name__])
        if op=='invite':
            return P.invite(q,st,sys.modules[__name__])
        if op=='revoke':return P.revoke(q)
        if op in ('export','restore','preview','clients_preview','clients_restore',
                  'settings_preview','settings_plan','settings_restore','settings_reset'):
            return T.transfer(q,st,sys.modules[__name__])
        if op in ('activate','remove','probe'):
            n=q.get('id')
            require(type(n)==int and str(n) in st['nodes'],'Нет такого узла.')
            row=st['nodes'][str(n)]; target=row['code']
            if op=='probe': return {'ip':probe(n,st)}
            if op=='remove':
                return remove_node(q,st,n)
            if row.get('fingerprint'):
                require(q.get('confirm')==row['fingerprint'],'Сверьте отпечаток выходного сервера.')
            probe(n,st)
            if target not in st['active']:
                p=prefix(q.get('prefix') or row.get('suggest') or target)
                require(p not in st['rules'],'Префикс уже занят. Выберите другой.')
                st['rules'][p]=target
            st['active'][target]=n
        elif op=='default':
            c=q.get('code')
            require(c is None or c in st['active'],'Недоступное направление.')
            if c is not None: probe(st['active'][c],st)
            st['default']=c
        elif op=='rule':
            p=prefix(q.get('prefix')); target=code(q.get('code'))
            require(target in st['active'],'Сначала активируйте выход.')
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
        update(st)
        return {'ok':True}
def monitor():
    stamp=None; ticks=0; renewal=0
    while True:
        try:
            with lock:
                st=N.settings()
                if T.journal().exists():T.recover(st)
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
                value=(pid,st['rev'],N.assignments(st,peers))
                if stamp!=value or not cmd(*ns,'nft','list','table','inet','mp_select',soft=True) or ticks%24==0:
                    N.apply(st,force=(stamp!=value or ticks%24==0))
                    stamp=value
                (ROOT/'sync').touch()
                ticks+=1
        except Exception:
            if stamp is not None or ticks==0: print('Waiting for Amnezia ingress or route guard',flush=True)
            ticks=1; stamp=None
        time.sleep(5)
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(450)
        try: res=run(json.loads(self.rfile.readline(13*1024*1024)))
        except (Reject,P.PairError,U.UpdateError,I.Stop) as e: res={'error':str(e)}
        except Exception as e:
            print('Request failed:',type(e).__name__,getattr(e.__traceback__,'tb_lineno',0),flush=True)
            res={'error':'Операция не завершена. Обновите список и проверьте доступность VPS и туннелей.'}
        self.wfile.write(json.dumps(res,ensure_ascii=False).encode()+b'\n')
class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True
if __name__=='__main__':
    os.umask(0o077)
    init()
    if sys.argv[1:] == ['init']: sys.exit(0)
    if os.path.exists(SOCK): os.unlink(SOCK)
    with Server(SOCK,Handler) as server:
        os.chown(SOCK,0,pwd.getpwnam('myproxy').pw_gid)
        os.chmod(SOCK,0o660)
        threading.Thread(target=monitor,daemon=True).start()
        server.serve_forever()
