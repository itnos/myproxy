"""Диагностика IPv6 на выходном VPS. Исправление запускает владелец только в консоли."""
import argparse,fcntl,ipaddress as ip,json,os,re,shutil,signal,subprocess as sp,sys,tempfile
from contextlib import ExitStack,contextmanager
from pathlib import Path

CLOUD=Path('/run/cloud-init/network-config.json')
NETPLAN=Path('/etc/netplan')
NETWORKD=Path('/run/systemd/network')
GENERATOR=Path('/usr/libexec/netplan/generate')
OVERLAY='90-myproxy-ipv6-route.yaml'
TRIAL,FINAL=2048,1024

class IPv6Issue(Exception):pass

def run(*args,timeout=6):
    return sp.run(args,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE,text=True,
                  timeout=timeout,env=dict(os.environ,LC_ALL='C',SYSTEMD_COLORS='0'))

def ip6(*args):
    p=run('ip','-j','-6',*args)
    if p.returncode:
        if args[:2]==('route','get') and 'Network is unreachable' in p.stderr:return []
        raise IPv6Issue('check_failed')
    return json.loads(p.stdout)

def public6(s):
    addr=ip.IPv6Address(s)
    if (addr.scope_id or addr not in ip.ip_network('2000::/3') or not addr.is_global
            or addr.sixtofour or addr.teredo):raise IPv6Issue('check_failed')
    return str(addr)

def reply(src,dst):
    try:return run('ping','-6','-n','-c','2','-W','2','-I',src,dst).returncode==0
    except (OSError,sp.TimeoutExpired):return False

def defaults():
    return [r for r in ip6('route','show','table','all') if r.get('dst') in ('default','::/0')]

def gateway6(value):
    addr=ip.IPv6Address(value)
    if addr.is_link_local and not addr.scope_id:return str(addr)
    return public6(value)

def provider_gateway(dev):
    # An explicit default on the same physical device. Never infer ::1 from a prefix.
    if not CLOUD.exists():return None
    data=json.loads(CLOUD.read_text())
    if data.get('version')!=1:return None
    links=[v for v in data['config'] if v.get('type')=='physical' and v.get('name')==dev]
    if len(links)>1:raise IPv6Issue('nonstandard')
    gateways=[gateway6(r['gateway']) for link in links for subnet in link.get('subnets',[])
              for r in subnet.get('routes',[])
              if r.get('network')=='::/0' or (r.get('network')=='::' and r.get('netmask') in ('::',0,'0'))]
    if len(gateways)>1:raise IPv6Issue('nonstandard')
    return gateways[0] if gateways else None

def network_file(dev):
    if not shutil.which('networkctl'):raise IPv6Issue('nonstandard')
    status=run('networkctl','status',dev,'--no-pager','--lines=0')
    match=re.search(r'(?m)^\s*Network File: (/\S+\.network)$',status.stdout)
    if status.returncode or not match:raise IPv6Issue('nonstandard')
    path=Path(match.group(1))
    dirs=(NETWORKD,Path('/etc/systemd/network'),Path('/usr/lib/systemd/network'))
    if (path.parent not in dirs or path.is_symlink() or not path.is_file()
            or any(any(d.glob('*.network.d')) or (d/'network.d').exists() for d in dirs)):
        raise IPv6Issue('nonstandard')
    return path

def saved_route(path):
    # Only simple defaults in the networkd file actually selected for this link.
    found=[]
    for section in re.split(r'(?m)(?=^\[)',path.read_text()):
        lines=[s.strip() for s in section.splitlines() if s.strip() and not s.lstrip().startswith(('#',';'))]
        if not lines or lines[0] not in ('[Network]','[Route]'):continue
        args=[tuple(map(str.strip,s.split('=',1))) for s in lines[1:] if '=' in s]
        config=dict(args)
        if lines[0]=='[Route]' and config.get('Destination','::/0')!='::/0':continue
        for k,value in args:
            if k!='Gateway' or ':' not in value:continue
            metric=FINAL
            if lines[0]=='[Route]':
                if len(config)!=len(args) or set(config)-{'Destination','Gateway','GatewayOnLink','Metric'}:
                    raise IPv6Issue('nonstandard')
                metric=int(config.get('Metric',FINAL))
            if not 1<=metric<=4294967295:raise IPv6Issue('nonstandard')
            found.append((gateway6(value),metric))
    if len(found)>1:raise IPv6Issue('nonstandard')
    return found[0] if found else None

def candidate(peer,addresses):
    if len(addresses)!=1 or defaults():raise IPv6Issue('nonstandard')
    dev,src=addresses[0]
    rules=ip6('rule','show')
    if (not re.fullmatch(r'(?:en|eth)[a-zA-Z0-9_-]{1,12}',dev) or
        [(r.get('priority'),r.get('table'),r.get('src')) for r in rules]!=[(0,'local','all'),(32766,'main','all')]):
        raise IPv6Issue('nonstandard')
    v4=json.loads(run('ip','-j','-4','route','get','1.1.1.1').stdout)[0]
    if v4['dev']!=dev or not ip.IPv4Address(v4['prefsrc']).is_global:raise IPv6Issue('nonstandard')
    path=network_file(dev)
    try:
        stored=saved_route(path)
        provider=provider_gateway(dev)
    except (OSError,ValueError,KeyError,TypeError):raise IPv6Issue('nonstandard') from None
    if stored:
        gw,metric=stored
        if provider and provider!=gw:raise IPv6Issue('conflict')
    else:
        if not provider:raise IPv6Issue('no_gateway')
        if (not os.access(GENERATOR,os.X_OK) or path!=NETWORKD/('10-netplan-'+dev+'.network')
                or os.path.lexists(NETPLAN/OVERLAY)):raise IPv6Issue('nonstandard')
        gw,metric=provider,FINAL
    if not shutil.which('ping'):raise IPv6Issue('check_failed')
    local=ip.IPv6Address(gw).is_link_local
    routes=ip6('route','get',gw,*(['oif',dev] if local else []))
    if (len(routes)!=1 or routes[0].get('gateway') or routes[0].get('dev')!=dev
            or (not local and routes[0].get('prefsrc')!=src) or gw in (src,peer)):
        raise IPv6Issue('no_gateway')
    return dict(dev=dev,address=src,gateway=gw,peer=peer,metric=metric,source='networkd' if stored else 'cloud')

def validated_overlay(plan):
    dev,gw=plan['dev'],plan['gateway']
    content=('network:\n  version: 2\n  ethernets:\n    '+dev+':\n      routes:\n'
             '        - to: "::/0"\n          via: "'+gw+'"\n          on-link: true\n          metric: '+str(FINAL)+'\n')
    network=NETWORKD/('10-netplan-'+dev+'.network')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        directory=root/'etc/netplan'
        directory.mkdir(parents=True)
        for path in NETPLAN.glob('*.yaml'):
            if path.is_symlink() or not path.is_file():raise IPv6Issue('netplan_failed')
            shutil.copyfile(path,directory/path.name)
            (directory/path.name).chmod(0o600)
        def render():
            # The netplan CLI also calls udevadm and systemctl. Run only its isolated generator.
            if run(str(GENERATOR),'--root-dir',tmp,timeout=15).returncode:raise IPv6Issue('netplan_failed')
            return (root/'run/systemd/network'/network.name).read_text()
        before=render()
        if before!=network.read_text():raise IPv6Issue('netplan_failed')
        with (directory/OVERLAY).open('x') as f:f.write(content)
        after=render()
        # No changes to existing DHCP, RA, IPv4 or other routes.
        def sections(text):
            return [part.strip() for part in re.split(r'(?m)(?=^\[)',text) if part.strip()]
        extra=sections(after)
        for part in sections(before):
            if part not in extra:raise IPv6Issue('netplan_failed')
            extra.remove(part)
        expected=['[Route]','Destination=::/0','Gateway='+gw,'GatewayOnLink=true','Metric='+str(FINAL)]
        if len(extra)!=1 or sorted(extra[0].splitlines())!=sorted(expected):raise IPv6Issue('netplan_failed')
    return content

def route_args(plan,metric,target):
    return (target,'via',plan['gateway'],'dev',plan['dev'],'proto','static','metric',str(metric))

@contextmanager
def registering_undo():
    # Handle console disconnect or Ctrl+C only after the undo callback is registered.
    previous=signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGINT,signal.SIGHUP,signal.SIGTERM})
    try:yield
    finally:signal.pthread_sigmask(signal.SIG_SETMASK,previous)

def remove_route(plan,metric,target):
    try:
        if run('ip','-6','route','del',*route_args(plan,metric,target)).returncode:
            if any(r.get('gateway')==plan['gateway'] and r.get('dev')==plan['dev']
                   and r.get('metric')==metric for r in ip6('route','show','exact',target)):raise IPv6Issue('rollback_failed')
    except Exception:raise IPv6Issue('rollback_failed') from None

def verify(plan,metric):
    routes=ip6('route','get',plan['peer'])
    if len(routes)!=1:raise IPv6Issue('probe_failed')
    r=routes[0]
    if (r.get('gateway')!=plan['gateway'] or r.get('dev')!=plan['dev'] or
            r.get('prefsrc')!=plan['address'] or r.get('metric')!=metric
            or not reply(plan['address'],plan['peer'])):raise IPv6Issue('probe_failed')

def undo_overlay(path,inode):
    try:
        if path.stat(follow_symlinks=False).st_ino!=inode:raise IPv6Issue('rollback_failed')
        path.unlink()
    except FileNotFoundError:pass
    except OSError:raise IPv6Issue('rollback_failed') from None

def inspect_ipv6(peer):
    peer=public6(peer)
    addresses=[]
    for link in ip6('addr','show','scope','global'):
        for a in link.get('addr_info',[]):
            if a.get('family')!='inet6' or any(a.get(k) for k in ('tentative','dadfailed','deprecated')):continue
            try:addresses.append((link['ifname'],public6(a['local'])))
            except IPv6Issue:continue
    if not addresses:raise IPv6Issue('no_address')
    routes=ip6('route','get',peer)
    if not routes:return candidate(peer,addresses)
    dev,src=routes[0]['dev'],routes[0]['prefsrc']
    if (dev,src) not in addresses:raise IPv6Issue('check_failed')
    if not reply(src,peer):raise IPv6Issue('no_reply')
    return None


def repair(plan,confirm):
    # Re-read the same link after every prompt, including its unmodified IPv4 path.
    peer=plan['peer']
    v4=run('ip','-j','-4','route','get','1.1.1.1')
    if v4.returncode:raise IPv6Issue('check_failed')
    def same_ipv4():
        now=run('ip','-j','-4','route','get','1.1.1.1')
        if now.returncode or json.loads(now.stdout)!=json.loads(v4.stdout):raise IPv6Issue('changed')
    if plan['source']=='cloud':
        try:content=validated_overlay(plan)
        except (OSError,sp.SubprocessError):raise IPv6Issue('netplan_failed') from None
    else:content=None
    if inspect_ipv6(peer)!=plan:raise IPv6Issue('changed')
    if not reply(plan['dev'],plan['gateway']):raise IPv6Issue('gateway_failed')
    if not confirm('ПРОВЕРИТЬ'):return False
    same_ipv4()
    if inspect_ipv6(peer)!=plan:raise IPv6Issue('changed')
    # Only this destination gets a trial route. It also expires if the process dies.
    target=peer+'/128'
    with ExitStack() as trial:
        with registering_undo():
            if run('ip','-6','route','add',*route_args(plan,TRIAL,target),'onlink','expires','180').returncode:
                raise IPv6Issue('route_failed')
            trial.callback(remove_route,plan,TRIAL,target)
        verify(plan,TRIAL)
    print('Вход MyProxy ответил по IPv6. Временный маршрут удалён.')
    print('Дальше будет добавлен маршрут IPv6 по умолчанию для всего VPS.')
    if content:print('Будет создан отдельный файл',NETPLAN/OVERLAY,'\n'+content)
    else:print('Маршрут уже есть в настройках systemd-networkd. Файлы останутся без изменений.')
    if not confirm('ПРИМЕНИТЬ'):return False
    if inspect_ipv6(peer)!=plan:raise IPv6Issue('changed')
    if content and validated_overlay(plan)!=content:raise IPv6Issue('changed')
    same_ipv4()
    if defaults():raise IPv6Issue('changed')
    metric=plan['metric']
    with ExitStack() as rollback:
        with registering_undo():
            if run('ip','-6','route','add',*route_args(plan,metric,'default'),'onlink').returncode:
                raise IPv6Issue('route_failed')
            rollback.callback(remove_route,plan,metric,'default')
        verify(plan,metric)
        if len(defaults())!=1:raise IPv6Issue('changed')
        same_ipv4()
        if content:
            path=NETPLAN/OVERLAY
            try:
                with tempfile.NamedTemporaryFile(dir=NETPLAN) as f:
                    f.write(content.encode())
                    f.flush()
                    os.fsync(f.fileno())
                    with registering_undo():
                        inode=os.fstat(f.fileno()).st_ino
                        os.link(f.name,path)
                        rollback.callback(undo_overlay,path,inode)
            except OSError:raise IPv6Issue('netplan_failed') from None
        rollback.pop_all()
    return True

MESSAGES={
    'no_address':'Нет готового публичного IPv6. Уточните адрес и способ его назначения у хостера.',
    'no_reply':'Система нашла маршрут, но проверка ping не получила ответа. Возможна фильтрация ICMP. Шлюз менять нельзя.',
    'no_gateway':'Надёжно определить шлюз не удалось. Запросите у хостера точный IPv6 шлюза и параметры сети.',
    'nonstandard':'Конфигурация сети требует ручной проверки. Проверьте адреса, маршруты и настройки сетевой службы.',
    'conflict':'В настройках хостера и systemd-networkd указаны разные шлюзы. Уточните верный адрес у хостера.',
    'netplan_failed':'Проверка или запись отдельного файла Netplan не удалась. Существующие файлы не заменялись.',
    'check_failed':'Не удалось проверить сеть. Проверьте наличие iproute2, iputils-ping и доступ к настройкам сети.',
    'gateway_failed':'Шлюз не ответил на ping. Автоматическое исправление остановлено.',
    'probe_failed':'Не удалось подтвердить ответ входа через указанный шлюз. Изменения отменены.',
    'route_failed':'Не удалось добавить маршрут. Существующие маршруты не заменялись.',
    'changed':'Состояние сети изменилось. Повторите диагностику.',
    'rollback_failed':'Не удалось подтвердить откат. Проверьте таблицу IPv6 и файл 90-myproxy-ipv6-route.yaml вручную.',
}

def confirm(word):
    return input('Для продолжения введите '+word+'. Enter отменяет действие. ').strip()==word

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('peer',help='Публичный IPv6 входного сервера MyProxy')
    parser.add_argument('--interactive',action='store_true',help='Предложить временную проверку и исправление в консоли')
    args=parser.parse_args()
    os.umask(0o077)
    os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
    try:
        peer=public6(args.peer)
        print('Проверяю маршрут к входу MyProxy',peer)
        plan=inspect_ipv6(peer)
        if not plan:
            print('Вход ответил по IPv6. Исправление не требуется.')
            return 0
        print('Нет маршрута IPv6 по умолчанию. Интерфейс',plan['dev'],'· адрес',plan['address'])
        print('Шлюз',plan['gateway'],'· источник',('cloud-init' if plan['source']=='cloud' else 'systemd-networkd'))
        if not args.interactive:
            print('Изменений нет. Для проверки временного маршрута запустите утилиту от root с --interactive.')
            return 2
        ssh=os.environ.get('SSH_CONNECTION','').split()
        if os.geteuid()!=0 or not sys.stdin.isatty() or not sys.stdout.isatty() or (ssh and (len(ssh)!=4 or ':' in ssh[2])):
            print('Нужна интерактивная консоль root на VPS или вход root по SSH через IPv4.')
            return 2
        print('Сверьте шлюз с данными хостинга. Сначала проверим временный маршрут только до входа MyProxy, максимум на 3 минуты.')
        with open('/run/myproxy-ipv6-check.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if not repair(plan,confirm):
                print('Отменено. Настройки не изменены.')
                return 2
        print('IPv6 восстановлен. Вернитесь в MyProxy и повторите проверку.')
        return 0
    except IPv6Issue as exc:print(MESSAGES[str(exc)])
    except (KeyboardInterrupt,EOFError):print('Проверка прервана.')
    except (OSError,ValueError,KeyError,IndexError,TypeError,AttributeError,sp.SubprocessError):
        print(MESSAGES['check_failed'])
    return 1

if __name__=='__main__':
    def interrupted(*_):raise KeyboardInterrupt()
    for sig in (signal.SIGHUP,signal.SIGTERM):signal.signal(sig,interrupted)
    sys.exit(main())
