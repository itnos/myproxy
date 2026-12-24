"""Interactive installer run by the owner on a foreign VPS."""
import base64,getpass,http.client,ipaddress as ip,json,os,re,ssl,subprocess,sys,time
from pathlib import Path
import relay as R
import exit_profile as E
from exit_profile import require

def address(s):
    a=ip.IPv4Address(s)
    require(a.is_global and not a.is_multicast,'Нужен публичный IPv4.')
    return str(a)

def exchange(gateway,addr,ticket,pub,used,token,**extra):
    # A lost response to 'join' may mean the server is already registered.
    # Retry only TCP/TLS establishment, never a request that could have run.
    attempts={'ports':4,'join':4,'repair':4,'cancel_ports':1}.get(extra.get('stage'),1)
    for i in range(attempts):
        conn=http.client.HTTPSConnection(gateway,443,source_address=(addr,0),
                                         timeout=5 if attempts>1 or extra.get('stage')=='cancel_ports' else 80)
        try:
            conn.connect()
            break
        except ssl.SSLCertVerificationError:
            conn.close()
            raise RuntimeError('Не удалось проверить сертификат HTTPS входного VPS.') from None
        except OSError:
            conn.close()
            if i+1==attempts:raise RuntimeError('Нет связи по HTTPS с входным VPS на порту 443.') from None
    try:
        if attempts>1:conn.sock.settimeout(80)
        body=json.dumps(dict(id=ticket,pub=pub,used=used,token=token,**extra))
        conn.request('POST','/api/enroll',body=body,headers={'Content-Type':'application/json','X-MP-Enroll':'1'})
        response=conn.getresponse()
        if response.status==429:raise RuntimeError('Слишком много запросов. Повторите позже.')
        if extra.get('stage')=='repair' and response.status>=500:
            # A proxy error can hide a successful commit. Check the tunnel
            # just as we do for a dropped response, without replaying a write.
            raise OSError('Нет подтверждения от панели.')
        if response.status!=200:
            if extra.get('stage')=='repair':
                raise RuntimeError('Панель не подтвердила новые порты. Проверьте состояние туннеля и повторите восстановление.')
            raise RuntimeError('Панель отклонила запрос. Проверьте срок, код, IP и список серверов.')
        return json.loads(response.read(8192))
    finally:conn.close()
def register(gateway,addr,ticket,pub,used,token):
    args=(gateway,addr,ticket,pub,used,token)
    print('Проверяю доступ к панели по HTTPS…',flush=True)
    offer=exchange(*args,stage='ports')
    require(offer.get('slots'),E.NO_SLOT)
    print('Проверяю обмен UDP в обе стороны…',flush=True)
    try:
        n,proof=E.choose_pair(addr,gateway,offer,used,lambda slot:print(E.retry_message(slot),flush=True))
        require(n not in E.unavailable() and R.route('-4',gateway)[1]==addr,'Порт занят или изменился адрес выхода.')
    except BaseException as e:
        reason={E.NO_PAIR:'no_reply',E.NO_SLOT:'occupied',E.PORT_TIMEOUT:'timeout'}.get(str(e),'cancel')
        try:exchange(*args,stage='cancel_ports',reason=reason)
        except Exception:pass  # expiry also closes the temporary sockets
        raise
    print(E.pair_message(n),flush=True)
    try:result=exchange(*args,stage='join',slot=n,proof=proof)
    except (OSError,http.client.HTTPException,ValueError):
        raise RuntimeError('Не получен ответ на регистрацию. Проверьте список серверов в панели перед повторной установкой.') from None
    require(result['ip']==addr and result['gateway']==gateway and result['fingerprint']==E.fingerprint(pub),'Проверьте параметры узла.')
    require(type(result['node']) is int and result['node']==n,'Панель не подтвердила проверенную пару портов.')
    E.ident(result['node'])
    R.key(result['pub'])
    require(len(result['shared'].splitlines())==2,'Secrets')
    for line in result['shared'].splitlines():R.key(line)
    return result
def join(gateway,addr,ticket):
    from fetch_tools import ensure
    require(re.fullmatch(r'[0-9a-f]{20}',ticket),'Неверная ссылка установки.')
    E.deps()
    dev,source=R.route('-4',gateway)
    require(source==addr,'Исходный IPv4 не совпадает с заявкой. Проверьте адрес в панели.')
    base=Path(__file__).resolve().parent
    tools=base/'bin'
    ensure(tools,local=False)
    sk,pub=E.keypair(tools)
    used=E.unavailable()
    print('Вход',gateway,'· Выход',addr,'· Интерфейс',dev)
    print('Отпечаток ключа выхода',E.fingerprint(pub))
    with open('/dev/tty','w') as term:
        token=getpass.getpass('Одноразовый код из панели (ввод скрыт) ',stream=term).strip()
    require(re.fullmatch('[A-Za-z0-9_-]{32}',token),'Проверьте длину и формат кода.')
    res=register(gateway,source,ticket,pub,used,token)
    del token
    n=res['node']
    c=E.config(n,'reverse4',gateway)
    files={name:(tools/name).read_bytes() for name in R.HASH}
    for name in ('relay.py','exit_profile.py'):files[name]=(base/name).read_bytes()
    print('Регистрация принята. Отдельный канал',n,'· UDP',c['port'],'→',c['peerport'])
    E.install(n,c,sk,res['pub'],res['shared'],files)
    print('Сверьте отпечаток в панели и включите выход после проверки.')
    print('Отпечаток ключа выхода',E.fingerprint(pub))

def locate(fp):
    candidates=[(None,E.LEGACY)]+[(int(d.name),d) for d in E.ROOT.glob('[0-9]*') if d.name.isdecimal()]
    found=[]
    for i,folder in candidates:
        cfg=folder/'link.conf'
        if not cfg.is_file() or not (folder/'settings.json').is_file():continue
        pub=re.search(r'(?m)^PublicKey\s*=\s*(\S+)',cfg.read_text())
        if pub and E.fingerprint(pub[1])==fp:found.append((i,folder,pub[1]))
    require(len(found)==1,'Не найден единственный профиль с этим ключом.')
    n,folder,pk=found[0]
    if n is not None:E.init(n)
    require(R.D==folder and (R.D/'.owner').read_text()==R.OWNER and (R.B/'.owner').read_text()==R.OWNER,'Принадлежность профиля не подтверждена.')
    state=R.state()
    require(state['role']=='eu' and R.UNIT.read_text().startswith('# '+R.OWNER+'\n'),'Проверьте службу выхода.')
    return n,pk,state
def repair(gateway,addr,n,fp,profile,request,report):
    """An authorized repair reuses the pinned profile, interface and keys."""
    E.ident(n)
    slot,pk,old=locate(fp)
    require(slot==n and old.get('transport')=='reverse4' and old['v4']==addr and old['peer4']==gateway
            and E.valid_pair(old) and old['port']==E.port(old.get('portPair',n))
            and old['local']==str(E.net(n)[2]) and old['other']==str(E.net(n)[1])
            and R.route('-4',gateway)==(old['wan'],addr),'Проверьте номер канала, адреса и порты.')
    require(R.cmd('systemctl','is-active',R.UNIT.name)=='active' and R.awg('show',R.IF,'peers')==pk
            and R.awg('show',R.IF,'listen-port')==str(old['port']),'Проверьте службу выхода и ключи.')
    pub=R.awg('show',R.IF,'public-key')
    require(pub==R.awg('pubkey',data=(R.D/'private').read_text(),masked=True),'Ключи выхода не совпадают.')
    used=E.unavailable()
    offer=request(pub,used,stage='ports')
    if offer.get('working'):return dict(working=True)
    # Both sides independently pin the original keys and the VPS address.
    # A prior interrupted repair can leave them on two different pairs.
    # Never reuse either pair during recovery.
    try:
        require(offer.get('slots'),E.NO_SLOT)
        previous=offer.get('previous')
        require(type(previous) is int and E.pair_ok(previous-54000) and
                previous-54000 not in offer['slots'] and old['port']-54000 in used,
                'Проверьте порты действующего канала.')
        index,proof=E.choose_pair(addr,gateway,offer,used,report)
        require(index not in E.unavailable() and R.route('-4',gateway)==(old['wan'],addr),
                'Порт занят или изменился адрес выхода.')
        # The original pair stays in use throughout discovery. Do not
        # interrupt it if it recovered while the checks were running.
        require(R.cmd('ping','-4','-n','-I',R.IF,'-c','2','-W','1',old['other'],soft=True) is None,
                E.ALREADY_UP)
    except Exception:
        try:request(pub,used,stage='cancel_ports',reason='cancel')
        except Exception:pass
        raise
    new=E.pair(dict(old,portPair=index),index)
    cfg=R.render(new,pk,(R.D/'shared').read_text())
    previous=R.CFG.read_text()
    loader=R.B/'exit_profile.py'
    original=loader.read_bytes()
    pending=R.D/'.repair-ports'
    R.nft(new,True)
    try:
        # Older exit-side boot helpers require the original port. Install
        # the version that validates an explicit pair before enabling it.
        R.put(loader,profile)
        R.nft(new)
        R.awg('set',R.IF,'listen-port',str(new['port']),'peer',pk,'endpoint',
              gateway+':'+str(new['peerport']),masked=True,timeout=5)
        require(R.awg('show',R.IF,'listen-port')==str(new['port']),'Не удалось сменить порт выхода.')
        with subprocess.Popen(['ping','-4','-n','-I',R.IF,'-c','55','-W','1',new['other']],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as pulse:
            try:
                result=request(pub,used,stage='repair',slot=index,proof=proof)
                require(result.get('applied') is True and result.get('node')==n and result.get('slot')==index
                        and result.get('ip')==addr,'Панель не подтвердила смену портов.')
            except (OSError,EOFError,ValueError,http.client.HTTPException):
                # Never replay the write after an ambiguous response. The old
                # ingress cannot answer an authenticated ping on the new pair.
                time.sleep(38)
                require(R.cmd('ping','-4','-n','-I',R.IF,'-c','3','-W','1',new['other'],soft=True) is not None,
                        'Не получено подтверждение новой пары.')
                result=dict(unconfirmed=True)
            finally:
                if pulse.poll() is None:pulse.terminate()
        # Do not change the boot profile until the new tunnel works. The
        # state file is the commit point if power fails between the two writes.
        R.put(pending,pk)
        R.put(R.CFG,cfg)
        R.save(new)
        pending.unlink(missing_ok=True)
    except BaseException:
        R.put(R.CFG,previous)
        R.save(old)
        pending.unlink(missing_ok=True)
        R.put(loader,original)
        R.nft(old)
        R.cmd('systemctl','restart',R.UNIT.name,timeout=60)
        raise
    return result

def repair_ticket(gateway,addr,n,fp,ticket):
    require(re.fullmatch(r'[0-9a-f]{20}',ticket),'Проверьте команду.')
    with open('/dev/tty','w') as term:
        token=getpass.getpass('Одноразовый код восстановления (ввод скрыт) ',stream=term).strip()
    require(re.fullmatch('[a-zA-Z0-9_-]{32}',token),'Проверьте код.')
    def request(pub,used,**fields):
        return exchange(gateway,addr,ticket,pub,used,token,**fields)
    print('Перепроверяю туннель и подбираю порты. Не закрывайте терминал до завершения.',flush=True)
    result=repair(gateway,addr,n,fp,Path(E.__file__).read_bytes(),request,
                  lambda i:print(E.retry_message(i),flush=True))
    if result.get('working'):print('Подключение уже работает. Порты не менялись.')
    elif result.get('unconfirmed'):print('Туннель отвечает. Подтвердите результат в панели.')
    else:print(E.pair_message(result['slot']),'Подключение восстановлено.')

def switch(gateway,addr,n,mode,peer,fp,ticket):
    E.ident(n)
    require(mode in ('ssh6','reverse4') and re.fullmatch('[0-9a-f]{20}',ticket),'Проверьте команду.')
    if mode=='ssh6':
        a=ip.IPv6Address(peer)
        require(not a.scope_id and a.is_global and str(a)==peer and a in ip.ip_network('2000::/3'),'Проверьте IPv6 входа.')
    else:require(peer==gateway,'Проверьте IPv4 входа.')
    slot,pk,old=locate(fp)
    require(slot==n and old['v4']==addr and old['port']==E.port(old.get('portPair',n)) and E.valid_pair(old)
            and old['local']==str(E.net(n)[2]) and old['other']==str(E.net(n)[1]),'Неверный VPS или номер туннеля.')
    require(R.route('-4',gateway)[1]==addr,'Проверьте IPv4 выхода.')
    new=E.config(n,mode,peer)
    if 'portPair' in old:new=E.pair(dict(new,portPair=old['portPair']),old['portPair'])
    require(new['v4']==addr and new['wan']==old['wan'],'Изменился внешний интерфейс VPS.')
    require(R.cmd('systemctl','is-active',R.UNIT.name)=='active' and R.awg('show',R.IF,'peers')==pk,
            'Проверьте службу и ключи выхода.')
    pub=R.awg('show',R.IF,'public-key')
    require(pub==R.awg('pubkey',data=(R.D/'private').read_text(),masked=True),'Ключи выхода не совпадают.')
    cfg=R.render(new,pk,(R.D/'shared').read_text())
    previous=R.CFG.read_text()
    R.nft(new,True)
    print('Выход',addr,'· канал',n,'· новый способ',('обратный IPv4' if mode=='reverse4' else 'IPv6'),'· вход',peer)
    with open('/dev/tty','w') as term:
        token=getpass.getpass('Одноразовый код смены подключения (ввод скрыт) ',stream=term).strip()
    require(re.fullmatch('[a-zA-Z0-9_-]{32}',token),'Проверьте код.')
    def request(stage):
        result=exchange(gateway,addr,ticket,pub,[],token,stage=stage,v6=new.get('v6',''))
        require(all(result.get(k)==v for k,v in dict(node=n,owner=fp,mode=mode,peer=peer,ip=addr).items()),
                'Панель не подтвердила параметры канала.')
        return result
    require(request('check').get('ready') is True,'Проверка не пройдена.')
    print('Проверяю туннель. Не закрывайте терминал до завершения.')
    try:
        R.put(R.CFG,cfg);R.save(new);R.nft(new)
        endpoint=(peer if mode=='reverse4' else '['+peer+']')+':'+str(new['peerport'])
        R.awg('set',R.IF,'peer',pk,'endpoint',endpoint,masked=True,timeout=5)
        # Initiate from this end while the ingress switches its packet filter.
        # A single packet sent before the request can hit the old filter.
        with subprocess.Popen(['ping','-4','-I',R.IF,'-c','12','-W','1',new['other']],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as pulse:
            try:applied=request('apply')
            except (OSError,ValueError,http.client.HTTPException,RuntimeError):applied=None
            finally:
                if pulse.poll() is None:pulse.terminate()
        if applied is None:
            # The panel may already have committed. Never repeat a write.
            for delay in (1,3,6):
                time.sleep(delay)
                try:
                    applied=request('status')
                    break
                except (OSError,ValueError,http.client.HTTPException,RuntimeError):continue
            else:raise RuntimeError('Нет подтверждения. Проверьте способ подключения в панели и повторите команду с новым кодом.')
        require(applied.get('applied') is True,'Проверка выхода не пройдена.')
    except BaseException:
        R.put(R.CFG,previous);R.save(old);R.nft(old)
        R.cmd('systemctl','restart',R.UNIT.name,timeout=60)
        print('На выходном VPS возвращены прежние настройки.')
        raise
    print('Подключение изменено. Вернитесь в панель и нажмите «Проверить подключение».')

def move(gateway,n,transport,peer,fp,pair=None,*,verified_exit=None,profile=None):
    E.ident(n)
    slot,pk,old=locate(fp)
    require(slot in (None,n),'Не совпадает номер профиля.')
    if verified_exit is not None:
        require(slot==n and old['v4']==verified_exit,'Не совпадает выход или номер канала.')
    new=E.config(n,transport,peer)
    require(new['v4']==old['v4'],'IPv4 выхода изменился.')
    if transport=='reverse4':require(peer==gateway,'Проверьте адрес входа.')
    else:require(ip.IPv6Address(peer).is_global and old.get('v6')==new['v6'],'Проверьте IPv6.')
    new['port']=old['port']
    loader=None
    if slot is not None:
        require(E.valid_pair(old) and E.port(old.get('portPair',n))==old['port'],'Проверьте порты канала.')
        index=old.get('portPair',n) if pair is None else pair
        require(E.pair_ok(index),'Проверьте номер пары портов.')
        if index!=n:new['portPair']=index
        new=E.pair(new,index)
        if new['port']!=old['port']:
            for d in [E.LEGACY,*E.ROOT.glob('[0-9]*')]:
                if d!=R.D and (d/'settings.json').is_file():
                    require(json.loads((d/'settings.json').read_text())['port']!=new['port'],
                            'Порт из копии занят другим профилем.')
            E.check_port(new)
            if index!=n:
                loader=R.B/'exit_profile.py'
                original=loader.read_bytes()
    if slot is None:
        for d in E.ROOT.glob('[0-9]*'):
            require(d.name!=str(n),'Номер занят независимым подключением.')
            if (d/'settings.json').exists():
                other=json.loads((d/'settings.json').read_text())
                require(ip.IPv4Address(other['local']) not in E.net(n) and other['port']!=new['port'],'Профиль конфликтует с другим подключением.')
    for r in json.loads(R.cmd('ip','-j','-4','route')):
        if r.get('dst','default')!='default' and r.get('dev')!=R.IF:
            require(not E.net(n).overlaps(ip.ip_network(r['dst'],strict=False)),'Подсеть занята другим каналом.')
    keys=(R.D/'shared').read_text()
    cfg=R.render(new,pk,keys)
    R.nft(new,True)
    oldcfg=R.CFG.read_text()
    if verified_exit is None:
        print('Профиль',R.IF,'· новый адрес входа',peer,'· ключ входа',fp)
        if input('Переключить только этот канал? Введите MOVE ')!='MOVE':return
    if slot is None:original=(R.B/'node.py').read_bytes()
    try:
        if slot is None:R.put(R.B/'node.py',Path(R.__file__).read_bytes(),0o700)
        if loader:R.put(loader,profile or Path(E.__file__).read_bytes())
        R.put(R.CFG,cfg);R.save(new);R.nft(new)
        R.cmd('systemctl','restart',R.UNIT.name,timeout=60)
    except Exception:
        if slot is None:R.put(R.B/'node.py',original,0o700)
        if loader:R.put(loader,original)
        R.put(R.CFG,oldcfg);R.save(old);R.nft(old)
        R.cmd('systemctl','restart',R.UNIT.name,timeout=60,soft=True)
        raise
    if verified_exit is None:print('Проверьте внешний адрес этого выхода на новой панели.')
def leave(fp):
    slot,pk,c=locate(fp)
    require(slot is not None,'Для исходной связки используйте её собственный установщик.')
    print('Удаляется только',R.IF,'· вход',c.get('peer4',c.get('peer6')),'· ключ',fp)
    if input('Для удаления введите имя интерфейса ')!=R.IF:return
    R.cmd('systemctl','disable','--now',R.UNIT.name)
    R.forward(c,True)
    R.cmd('nft','delete','table','inet',R.TABLE,soft=True)
    R.UNIT.unlink()
    R.cmd('systemctl','daemon-reload')
    for folder,files in ((R.D,['shared','private','link.conf','settings.json']), (R.B,[*R.HASH,'relay.py','exit_profile.py'])):
        for file in files+['.owner']:(folder/file).unlink(missing_ok=True)
        folder.rmdir()
    print('Профиль удалён.')
def main():
    gateway=address(sys.argv[1])
    action=sys.argv[2]
    with E.lock():
        if action=='join':join(gateway,address(sys.argv[3]),sys.argv[4])
        elif action=='repair':repair_ticket(gateway,address(sys.argv[3]),int(sys.argv[4]),*sys.argv[5:])
        elif action=='switch':switch(gateway,address(sys.argv[3]),int(sys.argv[4]),*sys.argv[5:])
        elif action=='move':
            require(len(sys.argv) in (7,8),'Проверьте команду переезда.')
            move(gateway,int(sys.argv[3]),*sys.argv[4:7],pair=int(sys.argv[7]) if len(sys.argv)==8 else None)
        elif action=='leave':leave(sys.argv[3])
        else:raise SystemExit('Используйте команду, выданную панелью.')
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('Операция остановлена.',str(e)[:220] if isinstance(e,RuntimeError) else type(e).__name__,file=sys.stderr)
        raise SystemExit(1)
