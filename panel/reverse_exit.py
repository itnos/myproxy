"""Interactive installer run by the owner on a foreign VPS."""
import base64,getpass,http.client,ipaddress as ip,json,os,re,sys,time
from pathlib import Path
import relay as R
import exit_profile as E
from exit_profile import require

def address(s):
    a=ip.IPv4Address(s)
    require(a.is_global and not a.is_multicast,'Нужен публичный IPv4.')
    return str(a)

def register(gateway,addr,ticket,pub,used,token):
    conn=http.client.HTTPSConnection(gateway,443,source_address=(addr,0),timeout=80)
    try:
        body=json.dumps(dict(id=ticket,pub=pub,used=used,token=token))
        conn.request('POST','/api/enroll',body=body,headers={'Content-Type':'application/json','X-MP-Enroll':'1'})
        response=conn.getresponse()
        if response.status==429:raise RuntimeError('Слишком много запросов. Повторите позже.')
        if response.status!=200:raise RuntimeError('Панель отклонила регистрацию. Проверьте срок, код, IP и список серверов.')
        result=json.loads(response.read(8192))
    finally:conn.close()
    require(result['ip']==addr and result['gateway']==gateway and result['fingerprint']==E.fingerprint(pub),'Проверьте параметры узла.')
    require(type(result['node']) is int and result['node'] not in used,'Канал уже занят.')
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
def move(gateway,n,transport,peer,fp,*,verified_exit=None):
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
        R.put(R.CFG,cfg);R.save(new);R.nft(new)
        R.cmd('systemctl','restart',R.UNIT.name,timeout=60)
    except Exception:
        if slot is None:R.put(R.B/'node.py',original,0o700)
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
        elif action=='move':move(gateway,int(sys.argv[3]),*sys.argv[4:])
        elif action=='leave':leave(sys.argv[3])
        else:raise SystemExit('Используйте команду, выданную панелью.')
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('Операция остановлена.',str(e)[:220] if isinstance(e,RuntimeError) else type(e).__name__,file=sys.stderr)
        raise SystemExit(1)
