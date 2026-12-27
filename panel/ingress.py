"""AmneziaWG discovery, optional public VPN port and HTTPS name."""
import hashlib,ipaddress as ip,json,re,secrets,subprocess,sys,time,socket
from pathlib import Path

from relay import cmd,put
# Both services import this module. During an update the files on disk can
# already belong to the next release while this process still runs the old one.
try:RUNNING_VERSION=json.loads(Path(__file__).with_name('repository.json').read_text())['ref']
except (OSError,ValueError,KeyError,TypeError):RUNNING_VERSION=None
ROOT=Path('/etc/myproxy-panel')
NGINX=Path('/etc/nginx')
WEBROOT=Path('/var/www/myproxy-acme')
STOCK='377b0aa5a327e1aa2fc8b2dc1a6f91cccfb582ab2e875d354b5d3bc450ab81ee'
class Stop(Exception):pass
class Select(Stop):pass
def say(s):print('MyProxy · '+s,flush=True)
def valid(s,pattern):return isinstance(s,str) and bool(re.fullmatch(pattern,s))
def checked(d):
    if not (valid(d['name'],r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}') and
            valid(d['interface'],r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}') and
            valid(d['folder'],r'/(?:opt/amnezia|etc/amnezia|etc/wireguard)(?:/[a-zA-Z0-9_][a-zA-Z0-9._-]{0,63}){0,3}') and
            valid(d['config'],r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}\.conf') and
            all(type(d[k]) is int and 0<d[k]<65536 for k in ('inside','outside'))):
        raise Stop('Неподдерживаемые настройки VPN. Ничего не изменено.')
    return d
def probe(*args):
    try:return cmd(*args,timeout=9,masked=True,soft=True)
    except (OSError,subprocess.TimeoutExpired):return None
# No configuration contents, peer keys or environment variables are printed.
SCAN=r'''
command -v awg >/dev/null || exit 1
for dev in $(awg show interfaces); do
    port=$(awg show "$dev" listen-port 2>/dev/null) || continue
    for conf in /opt/amnezia/*.conf /opt/amnezia/*/*.conf /opt/amnezia/*/*/*.conf /etc/amnezia/*/*.conf /etc/wireguard/*.conf; do
        [ -f "$conf" ] || continue
        dir=$(dirname "$conf")
        [ -f "$dir/clientsTable" ] || [ -f "$dir/wireguard_server_private_key.key" ] || continue
        awk -F= -v port="$port" '/^[[:space:]]*ListenPort[[:space:]]*=/ && $2+0==port {ok=1} END{exit !ok}' "$conf" || continue
        printf '%s\t%s\t%s\n' "$dev" "$port" "$conf"
    done
done
'''
def candidates(address):
    listing=probe('docker','ps','--no-trunc','--format','{{.ID}}\t{{.Names}}\t{{.Image}}')
    if listing is None:raise Stop('AmneziaWG не запущена. Установите её на этом сервере через приложение AmneziaVPN. Если уже установили, проверьте, что выбрали нужный сервер.')
    found=[];seen=False;unpublished=False
    for row in listing.splitlines():
        ident,name,image=row.split('\t',2)
        details=probe('docker','inspect','-f','{{.State.Pid}} {{json .NetworkSettings.Ports}}',ident)
        if not details:continue
        pid,raw=details.split(' ',1)
        if not pid.isdecimal() or not int(pid):continue
        if not re.search('amnezia|awg',name+' '+image,re.I) and not Path('/proc',pid,'root/opt/amnezia').is_dir():continue
        ports=json.loads(raw) or {}
        info=probe('docker','exec',ident,'sh','-c',SCAN)
        if info is None:continue
        seen=True
        for result in info.splitlines():
            if result.count('\t')!=2:continue
            dev,inner,path=result.split('\t')
            if not inner.isdecimal():continue
            folder,conf=path.rsplit('/',1)
            bindings=ports.get(inner+'/udp') or []
            numbers={int(b['HostPort']) for b in bindings if b.get('HostIp') in ('0.0.0.0','',address)}
            if not numbers:unpublished=True
            for out in sorted(numbers):
                candidate=checked(dict(name=name,interface=dev,inside=int(inner),outside=out,folder=folder,config=conf))
                if candidate not in found:found.append(candidate)
    if not found:
        if unpublished:raise Stop('VPN запущен, но его порт недоступен на этом IPv4. Проверьте адрес сервера в приложении AmneziaVPN и публикацию порта у администратора.')
        if seen:raise Stop('Не удалось подтвердить настройки AmneziaWG. Проверьте, что VPN работает в приложении. Установка остановлена до изменения настроек.')
        raise Stop('Не нашёл работающую AmneziaWG. В приложении AmneziaVPN установите именно AmneziaWG на этот сервер, подключитесь и повторите команду.')
    return found
def choose(options,number=0,saved=None):
    if saved:
        matched=[s for s in options if s==saved]
        if matched and (not number or number==saved['outside']):return matched[0]
        if not any(s['outside']==saved['outside'] and s['inside']==saved['inside'] for s in options):
            raise Stop('Ранее выбранный VPN изменился. Проверьте порт в AmneziaVPN. Существующие настройки панели сохранены.')
        if number and number!=saved['outside']:raise Stop('На этом сервере MyProxy уже настроена на другой VPN.')
        number=saved['outside']
    matches=[d for d in options if not number or number==d['outside']]
    if len(matches)==1:return matches[0]
    values=sorted({d['outside'] for d in options})
    if len(values)<len(options):raise Stop('Найдено несколько настроек для одного порта. Не удалось однозначно определить VPN. Установка остановлена.')
    raise Select('Найдено несколько вариантов или выбран другой порт. Посмотрите порт сервера в AmneziaVPN. Доступные UDP-порты — '+', '.join(map(str,values))+'.')
def stock():
    sites=list((NGINX/'sites-enabled').glob('*'))
    return not list((NGINX/'conf.d').glob('*.conf')) and len(sites)==1 and sites[0].name=='default' and sites[0].is_file() and hashlib.sha256(sites[0].read_bytes()).hexdigest()==STOCK
def check_listeners(address):
    site=NGINX/'conf.d/myproxy-ip.conf'
    own=site.is_file() and ('# myproxy-ip '+address) in site.read_text().splitlines()
    if site.exists() and not own:raise Stop('На сервере уже есть настройки сайта для другого IP. Оставляю их без изменений.')
    ss=probe('ss','-H','-ltnp')
    if ss is None:raise Stop('Не удалось проверить порты. Установите пакет iproute2 и повторите команду.')
    taken=[]
    for mapping in (probe('docker','ps','--format','{{.Ports}}') or '').splitlines():
        for port in re.findall(r':(80|443|18787)->\d+/tcp\b',mapping):
            taken.append(port+' (другой сервис)')
    for line in ss.splitlines():
        fields=line.split()
        if len(fields)<4:continue
        port=fields[3].rsplit(':',1)[-1]
        if port not in ('80','443','18787'):continue
        processes=set(re.findall(r'\("([A-Za-z0-9_.-]+)",pid=',line))
        if port=='18787' and (ROOT/'routes.json').exists() and processes=={'gunicorn'}:continue
        if port in ('80','443') and processes=={'nginx'} and (own or (port=='80' and stock())):continue
        taken.append(port+' ('+(', '.join(sorted(processes)) or 'другая программа')+')')
    if taken:raise Stop('Занят порт '+', '.join(sorted(set(taken)))+'. На сервере уже работает сайт или другая программа. Ничего не отключал. Выберите другой VPS или попросите администратора освободить указанный порт.')
    if own:say('Нашёл настройки сайта MyProxy для этого IP.')
    else:say('Место для сайта свободно. Конфликтов на портах 80 и 443 не найдено.')
def firewall(udp):
    policy=set();rules=set()
    for chain in ('INPUT','DOCKER-USER'):
        response=probe('iptables','-w','2','-S',chain) or ''
        for row in response.splitlines():
            if row.startswith('-P ') and row.endswith(' DROP'):policy.add(chain)
            if not re.search(r' -j (DROP|REJECT)\b',row):continue
            for proto,port in [('tcp',80),('tcp',443),('udp',udp)]:
                if ('-p '+proto+' ') in row and re.search(r'--dport '+str(port)+r'\b',row):rules.add(str(port)+'/'+proto.upper())
    try:items=json.loads(probe('nft','-j','list','ruleset') or '{}').get('nftables',[])
    except ValueError:items=[]
    for item in items:
        chain=item.get('chain',{})
        if chain.get('hook')=='input' and chain.get('policy')=='drop':policy.add('INPUT')
        expr=item.get('rule',{}).get('expr',[])
        if not any('drop' in v or 'reject' in v for v in expr):continue
        for v in expr:
            m=v.get('match',{})
            if not isinstance(m.get('left'),dict):continue
            field=m['left'].get('payload',{})
            if field.get('field')!='dport' or m.get('op')!='==':continue
            for proto,port in [('tcp',80),('tcp',443),('udp',udp)]:
                if field.get('protocol')==proto and m.get('right')==port:rules.add(str(port)+'/'+proto.upper())
    if rules:say('Внимание! Есть ограничивающие правила для '+', '.join(sorted(rules))+'. Они могут мешать подключению. Проверьте сетевой экран. Я не менял эти правила.')
    elif policy:say('Внимание! Сервер фильтрует входящие соединения. Проверьте разрешения для сайта (TCP 80 и 443) и VPN (UDP '+str(udp)+').')
def report(address,number=0,save=False):
    ip.IPv4Address(address)
    path=ROOT/'ingress.json'
    saved=checked(json.loads(path.read_text())) if path.exists() else None
    d=choose(candidates(address),number,saved)
    say('Нашёл AmneziaWG. Ваш порт VPN — '+str(d['outside'])+' (UDP). Вводить его не нужно.')
    handshakes=probe('docker','exec',d['name'],'sh','-c','awg show "$1" latest-handshakes | awk \'$NF>t{t=$NF}END{print t+0}\'','check',d['interface']) or ''
    if handshakes.isdecimal() and 0<=time.time()-int(handshakes)<300:
        say('За последние 5 минут к VPN подключалось устройство.')
    else:say('Недавнего подключения не видно. Это нормально, если VPN сейчас выключен. Если подключиться не получается, проверьте в кабинете хостинга UDP '+str(d['outside'])+'.')
    check_listeners(address)
    firewall(d['outside'])
    if save:put(Path('.ingress.json'),json.dumps(d,sort_keys=True))
    return d

SITE_MARK='# myproxy-domain '
TABLE='mp_public_udp'
def expect(value,why):
    if not value:raise Stop(why)
def domain_name(raw):
    message='Введите домен без https://, порта и пути. Например, vpn.example.com.'
    expect(type(raw) is str and raw.isascii(),message)
    name=raw.strip().lower().removesuffix('.')
    labels=name.split('.')
    expect(len(name)<=220 and len(labels)>=2 and not labels[-1].isdigit() and
           all(valid(s,r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?') for s in labels),message)
    return name
def verify_dns(name,address):
    try:
        addrs={a[4][0] for a in socket.getaddrinfo(domain_name(name)+'.',None,type=socket.SOCK_DGRAM)}
    except OSError:addrs=set()
    expect(addrs=={address},'Для '+name+' укажите одну запись A со значением '+address+
           '. Отключите проксирование, уберите запись AAAA и дождитесь обновления DNS.')
def site_path():return NGINX/'conf.d/zz-myproxy-domain.conf'
def challenge_path():return NGINX/'conf.d/zz-myproxy-acme.conf'
def http_site(name,temporary=False):
    name=domain_name(name)
    fallback='404' if temporary else '308 https://'+name+'$request_uri'
    return ('# myproxy-acme '+name+'\nserver {\n  listen 80;\n  server_name '+name+';\n  access_log off;\n'
            '  location ^~ /.well-known/acme-challenge/ { root /var/www/myproxy-acme; try_files $uri =404; }\n'
            '  location / { return '+fallback+'; }\n}\n')
def owned_challenge():
    path=challenge_path()
    expect(not path.is_symlink(),'Проверьте файл проверки домена nginx.')
    if not path.exists():return False
    text=path.read_text()
    name=text.partition('\n')[0].removeprefix('# myproxy-acme ')
    expect(text==http_site(name,True),'Файл проверки домена занят другим сайтом.')
    return True
def check_webroot(name):
    # Test an actual token. An HTTP 200 from the nginx welcome page is not proof.
    folder=WEBROOT
    for component in ('.well-known','acme-challenge'):
        folder=folder/component
        try:folder.mkdir()
        except FileExistsError:
            expect(not folder.is_symlink() and folder.is_dir(),'Проверьте каталог проверки домена.')
        else:folder.chmod(0o755)  # The root helper runs with umask 077.
    path=folder/('myproxy-'+secrets.token_hex(16))
    expected=secrets.token_hex(24)
    put(path,expected,0o644)
    try:
        for _ in range(8):
            body=cmd('curl','-q','--noproxy','*','--resolve',name+':80:127.0.0.1',
                     '--max-time','2','--max-filesize','4096','-fsS',
                     'http://'+name+'/.well-known/acme-challenge/'+path.name,soft=True)
            if body==expected:return
            time.sleep(0.5)
        raise Stop('nginx не отдаёт проверочный файл домена. Запрос сертификата отменён.')
    finally:path.unlink(missing_ok=True)
def site_name():
    path=site_path()
    expect(not path.is_symlink(),'Нужно проверить файл домена nginx.')
    if not path.exists():return ''
    with path.open() as f:line=f.readline(300)
    expect(line.startswith(SITE_MARK),'Файл домена nginx принадлежит другому сайту.')
    return domain_name(line[len(SITE_MARK):].strip())
def virtual_host(address,name):
    # Reuse only our own, installed server block. Do not duplicate limit_req_zone.
    address=str(ip.IPv4Address(address))
    name=domain_name(name)
    base=(NGINX/'conf.d/myproxy-ip.conf').read_text()
    banner='server {\n    listen 443 ssl default_server;'
    expect(base.startswith('# myproxy-ip '+address+'\n') and base.count(banner)==1,
           'Проверьте конфигурацию HTTPS по IP.')
    ssl='server {\n    listen 443 ssl;'+base.split(banner,1)[1]
    expect(ssl.count('proxy_set_header Host '+address+';')==1 and
           'if ($host != "'+address+'")' in ssl and ssl.count('/live/mp-'+address+'/')==2,
           'Обновите конфигурацию сайта через установщик.')
    cert='mp-web-'+name
    ssl=ssl.replace('/live/mp-'+address+'/','/live/'+cert+'/').replace('server_name '+address+';','server_name '+name+';')
    ssl=ssl.replace('Host '+address+';','Host '+name+';').replace('$host != "'+address+'"','$host != "'+name+'"')
    return SITE_MARK+name+'\n'+http_site(name)+ssl
def reload_site():
    p=subprocess.run(['/usr/sbin/nginx','-t'],capture_output=True,timeout=12)
    expect(not p.returncode and b'conflicting server name' not in p.stderr,'Проверьте имя сайта в nginx.')
    cmd('systemctl','reload','nginx',timeout=20)
def configure_site(name):
    # Runs in a separate, fixed systemd service. No user-provided commands or files.
    address=str(ip.IPv4Address((ROOT/'gateway').read_text().strip()))
    path=site_path()
    previous=site_name()
    old=path.read_bytes() if previous else None
    stage=challenge_path()
    staged=owned_challenge()
    if name:
        name=domain_name(name)
        verify_dns(name,address)
        body=virtual_host(address,name)
    elif not previous and not staged:return
    try:
        # The IP server block is not necessarily the default listener on port 80.
        # Keep the old HTTPS name and IP active until the new certificate exists.
        if name and name!=previous:
            put(stage,http_site(name,True),0o644)
            staged=True
            reload_site()
        elif staged:
            stage.unlink()
            reload_site()
        if name:
            check_webroot(name)
            cmd('/opt/myproxy-acme/bin/certbot','certonly','--non-interactive','--agree-tos',
                '--register-unsafely-without-email','--keep-until-expiring','--webroot',
                '--webroot-path',str(WEBROOT),'--cert-name','mp-web-'+name,'-d',name,timeout=155)
        if staged:stage.unlink(missing_ok=True)
        if name:put(path,body,0o644)
        else:path.unlink(missing_ok=True)
        reload_site()
        if name:
            # nginx reload can return before the new workers accept connections.
            for i in range(8):
                time.sleep(0.5)
                if cmd('curl','-q','--noproxy','*','--resolve',name+':443:127.0.0.1',
                       '--max-time','3','-fsS','-o','/dev/null','https://'+name+'/',soft=True) is not None:break
            else:raise Stop('Не удалось проверить сертификат домена.')
    except Exception:
        if staged and owned_challenge():stage.unlink()
        if old is not None:put(path,old,0o644)
        else:path.unlink(missing_ok=True)
        reload_site()
        raise


XRAY_LOCATIONS='''    # MyProxy Xray v1
    location ~ "^/xray/[0-9a-f]{64}/sub$" {
        limit_req zone=mp_pair burst=8 nodelay;
        limit_except GET { deny all; }
        proxy_buffering off;
        proxy_read_timeout 35s;
        proxy_pass http://127.0.0.1:18787;
    }
    location = /xray/v1/connect {
        if ($http_upgrade !~* "^websocket$") { return 404; }
        proxy_pass http://127.0.0.1:18789;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Cookie "";
        proxy_set_header Authorization "";
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
'''

def xray_changes():
    changes={}
    site=site_name()
    for file in [NGINX/'conf.d/myproxy-ip.conf']+([site_path()] if site else []):
        expect(not file.is_symlink() and file.is_file(),'Проверьте файлы сайта MyProxy.')
        old=file.read_text()
        marker=SITE_MARK+site+'\n' if file==site_path() else '# myproxy-ip '
        anchor='    location / { return 404; }'
        expect(old.startswith(marker) and 'proxy_pass http://127.0.0.1:18787;' in old,
               'Проверьте конфигурацию MyProxy в nginx.')
        if XRAY_LOCATIONS in old:continue
        expect('/xray/' not in old and old.count(anchor)==1,'Проверьте настройки сайта для Xray в nginx.')
        changes[file]=(old,old.replace(anchor,XRAY_LOCATIONS+anchor))
    return changes

def configure_xray():
    changes=xray_changes()
    if not changes:return
    try:
        for file,(_,value) in changes.items():put(file,value,0o644)
        reload_site()
    except Exception:
        for file,(value,_) in changes.items():put(file,value,0o644)
        reload_site()
        raise

def ensure_xray():
    try:
        if not xray_changes():return
        cmd('systemd-run','--quiet','--wait','--collect','--unit=myproxy-xray-site',
            '--property=ProtectSystem=full','--property=ProtectHome=yes','--property=PrivateTmp=yes',
            '--property=ReadWritePaths=/etc/nginx/conf.d','--property=RuntimeMaxSec=90',
            '--property=NoNewPrivileges=yes','/usr/bin/python3','-B','/opt/myproxy-panel/ingress.py',
            '--xray-sync',timeout=95)
        expect(not xray_changes(),'Проверьте доступ к Xray в nginx.')
    except (OSError,RuntimeError,subprocess.TimeoutExpired):
        raise Stop('Не удалось включить приём Xray. Проверьте nginx и повторите попытку.') from None

def xray_url(value):
    from urllib.parse import urlsplit
    message='Вставьте исходную ссылку подписки VPN с https:// без логина и пароля в адресе.'
    expect(isinstance(value,str) and 8<len(value)<=4096 and value.isascii() and value.isprintable()
           and not any(c in value for c in (' ','\\','#','\t')) and value.startswith('https://'),message)
    try:
        u=urlsplit(value)
        expect(u.hostname and u.port in (443,None) and u.username is None and len(u.hostname)<=253
               and re.fullmatch(r'[A-Za-z0-9.-]+',u.hostname) and not u.hostname.endswith('.')
               and '.' in u.hostname and '..' not in u.hostname and not re.fullmatch('/xray/[a-f0-9]{64}/sub',u.path),message)
    except ValueError:raise Stop(message) from None
    return u


def sync_site(name):
    # The controller's own /etc is read-only, including nginx and certificates.
    if name:domain_name(name)
    try:
        cmd('systemd-run','--quiet','--wait','--collect','--unit=myproxy-domain',
            '--property=ProtectSystem=full','--property=ProtectHome=yes','--property=PrivateTmp=yes',
            '--property=ReadWritePaths=/etc/nginx/conf.d /etc/letsencrypt',
            '--property=RuntimeMaxSec=240','--property=NoNewPrivileges=yes',
            '/usr/bin/python3','-B','/opt/myproxy-panel/ingress.py','--site-sync',name or '-',timeout=250)
        expect(site_name()==name,'Проверка адреса сайта не прошла.')
    except (OSError,RuntimeError,subprocess.TimeoutExpired):
        raise Stop('Домен не сохранён. Не удалось подтвердить HTTPS. Проверьте запись A и доступ к TCP 80 и 443 со стороны хостинга. Вход по IP сохранён.') from None

def port_number(value,base):
    expect(type(value) is int and 1<=value<=65535,'Укажите номер порта от 1 до 65535.')
    if value!=base:
        expect(value>=1024 or value==443,'Для дополнительного входа выберите UDP 443 или порт от 1024 до 65535.')
        expect(not 53200<=value<=53420,'Этот порт зарезервирован для выходных серверов.')
    return value
def port_free(port):
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:sock.bind(('0.0.0.0',port))
        ports=cmd('docker','ps','--format','{{.Ports}}',timeout=8)
    except OSError:raise Stop('Этот UDP-порт занят. Выберите другой.') from None
    for first,last in re.findall(r':(\d+)(?:-(\d+))?->[^,\s]+/udp',ports):
        expect(not int(first)<=port<=int(last or first),'Этот UDP-порт уже занят в Docker.')
def port_rules(address,port,target,inside):
    src=str(ip.IPv4Address(address))
    dest=str(ip.IPv4Address(target))
    expect(all(type(n) is int and 0<n<=65535 for n in (port,inside)),'Проверьте порт VPN.')
    return (f'add table ip {TABLE}\ndelete table ip {TABLE}\ntable ip {TABLE} {{\n'
            ' chain mp_vpn_entry { type nat hook prerouting priority -101; policy accept;\n'
            f'  ip daddr {src} fib daddr type local udp dport {port} counter dnat to {dest}:{inside}\n'
            ' }\n}\n')
def port_dest(paths,inside,outside,address):
    import network as N
    bindings=json.loads(cmd('docker','inspect','-f','{{json .NetworkSettings.Ports}}',N.CT,timeout=8))
    expect(any(b.get('HostIp') in ('','0.0.0.0',address) and b.get('HostPort')==str(outside)
               for b in bindings.get(str(inside)+'/udp') or []),'Основной порт изменился. Проверьте Amnezia.')
    if len(paths)==1:return paths[0][1]
    # Multiple Docker networks are common. Use the exact backend of the published port.
    rules=cmd('iptables','-t','nat','-S','DOCKER',soft=True) or ''
    matches=set()
    for line in rules.splitlines():
        if ' -p udp ' in line and f' --dport {outside} ' in line:
            for dev,addr in paths:
                if f'--to-destination {addr}:{inside} ' in line+' ':matches.add(addr)
    expect(len(matches)==1,'Не удалось определить сеть Amnezia. Оставьте основной порт.')
    return matches.pop()

def set_port(port,check_only=False):
    import network as N, reverse as P
    port_number(port,N.OUTSIDE)
    current=cmd('nft','list','table','ip',TABLE,soft=True)
    expect(current is None or 'chain mp_vpn_entry ' in current,'Имя правила VPN занято.')
    if port==N.OUTSIDE:
        if current and not check_only:N.nft('delete table ip '+TABLE+'\n')
        return
    port_free(port)
    address=P.gateway()
    _,_,paths,inside=N.namespace()
    target=port_dest(paths,inside,N.OUTSIDE,address)
    rules=port_rules(address,port,target,inside)
    if current and f'ip daddr {address} ' in current and f'udp dport {port} ' in current and f'dnat to {target}:{inside}\n' in current:return
    N.nft(rules,check=check_only)

def preferences(st):
    import network as N
    settings=st.get('endpoint',{})
    site=settings.get('useSite',False)
    vpn=settings.get('useVPN',False)
    raw=settings.get('domain','')
    name=domain_name(raw) if raw else ''
    expect(type(site) is bool and type(vpn) is bool and (name or not (site or vpn)),
           'Укажите домен или снимите обе галочки для работы по IP.')
    port=settings.get('port') or N.OUTSIDE
    return dict(domain=name,useSite=site,useVPN=vpn,port=port_number(port,N.OUTSIDE))
def endpoint(st=None):
    import network as N, reverse as P
    prefs=preferences(N.settings() if st is None else st)
    address=P.gateway()
    ready=prefs['port']==N.OUTSIDE
    if not ready:
        rules=probe('nft','list','table','ip',TABLE) or ''
        ready=f"udp dport {prefs['port']} " in rules and f'ip daddr {address} ' in rules and 'chain mp_vpn_entry ' in rules
    host=prefs['domain'] if prefs['useVPN'] else address
    site=site_name()
    return dict(prefs,ip=address,base=N.OUTSIDE,host=host,site=site,ready=ready,
                siteOK=site==(prefs['domain'] if prefs['useSite'] else '') and not (N.ROOT/'.site-error').exists())
def save_endpoint(q,c):
    import network as N, reverse as P
    with c.lock:
        st=N.settings()
        expect(q.get('rev')==st['rev'] and not c.T.journal().exists(),'Обновите данные. Настройки уже изменились.')
        old=preferences(st)
    expect(type(q.get('domain')) is str and type(q.get('port')) is int and q['port']>0,'Проверьте адрес и порт.')
    new=preferences(dict(endpoint={key:q.get(key) for key in ('useSite','useVPN','domain','port')}))
    address=P.gateway()
    if new['useVPN'] or new['useSite']:verify_dns(new['domain'],address)
    before=site_name()
    after=new['domain'] if new['useSite'] else ''
    set_port(new['port'],True)
    if before!=after or (after and (N.ROOT/'.site-error').exists()):sync_site(after)
    try:
        with c.lock:
            expect(N.settings()==st,'Настройки изменились. Повторите попытку.')
            set_port(new['port'])
            saved=dict(new)
            if new['port']==N.OUTSIDE:saved.pop('port')
            N.save(dict(st,endpoint=saved,rev=st['rev']+1))
    except Exception:
        try:
            if before!=after:sync_site(before)
        finally:set_port(old['port'])
        raise
    (N.ROOT/'.site-error').unlink(missing_ok=True)
    return dict(ok=True,ip=address,site=after,port=new['port'])
def renew_site(c):
    import network as N
    if not c.busy.acquire(False):return
    try:
        if c.U.running():return
        pref=preferences(N.settings())
        name=pref['domain'] if pref['useSite'] else ''
        if name or site_name():sync_site(name)
        (N.ROOT/'.site-error').unlink(missing_ok=True)
    except Exception:
        (N.ROOT/'.site-error').touch()
        print('Check MyProxy domain and certificate',flush=True)
    finally:c.busy.release()


OUTBOUND_REPAIR={'outbound_locations':{'id'},'outbound_verify_ip':{'id'},
                 'outbound_verify_profile':{'id','token','uid'},'outbound_replace':{'id','token','confirm'}}

KEENETIC_OPS={'keenetic_store':{'url','credential'},'keenetic_test':set(),'keenetic_forget':{'confirm'},
              'keenetic_preview':{'clear'},'keenetic_apply':{'clear','ticket','auto','exclusive'},
              'keenetic_start':{'ticket','auto','exclusive'},'keenetic_progress':set(),'keenetic_dns':set(),
              'keenetic_cancel':{'run'},'keenetic_rollback':{'ticket'},
              'keenetic_pause':set(),'keenetic_compare':set(),'keenetic_device':set()}

def keenetic_fields(q):
    fields={'op','rev','ref','previous','address'}|KEENETIC_OPS[q['op']]
    if 'ipLimit' in q and q['op'] in ('keenetic_preview','keenetic_apply','keenetic_start','keenetic_compare') and not q.get('clear'):
        if not valid_ip_limit(q['ipLimit']):return False
        fields.add('ipLimit')
    if q['op']=='keenetic_start' and q.get('clear') is True:fields.add('clear')
    if q['op'] in ('keenetic_start','keenetic_apply') and q.get('allowExpansion') is True:
        fields.add('allowExpansion')
    return set(q)==fields

def keenetic_url(value):
    """One HTTPS management origin, never a user-supplied API path."""
    import exit_profile as E
    error='Укажите HTTPS-адрес роутера без пути. Например, https://router.keenetic.pro:8443.'
    expect(isinstance(value,str) and len(value)<=255,error)
    match=re.fullmatch(r'(?:https://)?([a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?/?',value.strip(),re.I)
    expect(match,error)
    try:
        name=domain_name(match[1])
        E._host(name)
    except (ValueError,Stop):raise Stop(error) from None
    port=int(match[2] or 443)
    expect(port in (443,5083,5443,8083,8443,65083),'Проверьте порт HTTPS в разделе «Службы управления» на роутере.')
    return 'https://'+name+(':'+str(port) if port!=443 else '')

def keenetic_token(value):
    expect(isinstance(value,str) and re.fullmatch(r'[\x21-\x7e]{8,1024}',value),
           'Скопируйте токен целиком, без пробелов и переносов строк.')
    return value

def keenetic_counts(reply):
    # Do not accept the HTML login page, a redirect or an RCI error wrapped in HTTP 200.
    error='Роутер не вернул списки и маршруты. Проверьте версию системы и права токена.'
    expect(type(reply) is list and len(reply)==2,error)
    sizes=[]
    for obj,(section,field) in zip(reply,(('object-group','fqdn'),('dns-proxy','route'))):
        for k in ('show','rc',section,field):
            expect(type(obj) is dict and k in obj and not obj.get('error')
                   and obj.get('status') in (None,'ok','success'),error)
            obj=obj[k]
        if type(obj) is list:
            expect((field=='route' or not obj) and all(isinstance(v,dict) and not v.get('error')
                   and v.get('status')!='error' for v in obj),error)
        else:
            expect(type(obj) is dict and 'error' not in obj and all(isinstance(v,dict) for v in obj.values()),error)
        sizes.append(len(obj))
    return dict(lists=sizes[0],routes=sizes[1])

def keenetic_probe(url,token):
    def check(request,address,hostname):
        rows,device=ks_with_device(request,[{'show':{'rc':{'object-group':{'fqdn':{}}}}},
                                            {'show':{'rc':{'dns-proxy':{'route':{}}}}}])
        counts=keenetic_counts(rows)
        if device:counts['device']=device
        return counts
    return keenetic_session(url,token,check)

KS_DEVICE_QUERY=[{'show':{'version':{}}}]
KS_MODEL=r'[A-Za-z0-9][A-Za-z0-9 ._()+/-]{0,63}'
KS_VERSION=r'[0-9]{1,2}\.[0-9][A-Za-z0-9 ._()+/-]{0,36}'

def ks_device_fields(info):
    if type(info) is not dict:return {}
    return {k:info[k] for k,pattern in (('model',KS_MODEL),('version',KS_VERSION))
            if isinstance(info.get(k),str) and re.fullmatch(pattern,info[k])}

def keenetic_device(reply):
    # show version also contains identifying information. Only the two
    # display fields may leave the unprivileged worker.
    if type(reply) is not list or len(reply)!=1:return {}
    row=reply[0]
    if not isinstance(row,dict) or row.get('error') or row.get('status')=='error':return {}
    show=row.get('show')
    data=show.get('version') if isinstance(show,dict) else None
    if not isinstance(data,dict) or data.get('error') or data.get('status')=='error':return {}
    def field(key,pattern):
        value=data.get(key)
        return value.strip() if isinstance(value,str) and re.fullmatch(pattern,value) else ''
    model=field('model',KS_MODEL) or field('device',KS_MODEL)
    code=field('hw_id',r'(?:KN|NC)-[0-9]{4}')
    if code and code not in model:
        model=(model+' ('+code+')') if model else code
    version=field('title',KS_VERSION) or field('release',KS_VERSION)
    return ks_device_fields(dict(model=model,version=version))

class DeviceBatchUnsupported(Stop):pass

def ks_with_device(call,query):
    # Add one read to an existing RCI request. A router that rejects the
    # extra command must still be usable with its original read-only query.
    try:rows=call(query+KS_DEVICE_QUERY)
    except DeviceBatchUnsupported:return call(query),{}
    if type(rows) is not list or len(rows) not in (len(query),len(query)+1):
        return call(query),{}
    if len(rows)==len(query)+1:
        return rows[:-1],keenetic_device(rows[-1:])
    return rows,{}

def keenetic_worker(job):
    def run(request,address,hostname):
        if job.get('deviceOnly'):return keenetic_device(request(KS_DEVICE_QUERY))
        if 'warm' in job:return ks_warm(request,job)
        job['hosts']=sorted(set(job['hosts']+[hostname]))
        job['ips']=sorted(set(job['ips']+[address]))
        return ks_sync(request,job)
    channel=ks_meter(job)
    try:return keenetic_session(job['url'],job['token'],run)
    finally:
        if channel:channel.close()

def keenetic_session(url,token,operation):
    """Runs under the unprivileged service user. Only server-generated RCI calls."""
    import http.client, ssl
    from contextlib import closing
    from urllib.parse import urlsplit
    import exit_profile as E
    target=urlsplit(keenetic_url(url))
    token=keenetic_token(token)
    try:address=E.resolve_outbound(target.hostname)
    except ValueError:raise Stop('Проверьте домен. Он должен указывать на публичный адрес роутера.') from None
    port=target.port or 443
    ctx=ssl.create_default_context()
    def connect():
        c=http.client.HTTPSConnection(target.hostname,port,context=ctx,timeout=5)
        # Keep TLS hostname verification. Neither the DNS resolver nor a
        # redirect can change the numeric destination between these requests.
        c.auto_open=0
        with socket.create_connection((address,port),timeout=5) as raw:
            c.sock=ctx.wrap_socket(raw,server_hostname=target.hostname)
        return c
    headers={'Host':target.netloc,'Accept':'application/json','Connection':'close','Accept-Encoding':'identity'}
    try:
        # Require a router challenge before disclosing the token, including
        # when rechecking a saved address. Never follow redirects or use HTTP.
        with closing(connect()) as c:
            c.request('GET','/rci/show/system',headers=headers)
            with c.getresponse() as r:
                expect(r.status!=403,'Роутер запретил доступ. Проверьте удалённое управление по HTTPS.')
                expect(r.status==401 and any(r.getheader(k) for k in
                       ('X-NDM-Challenge','X-NDMA-Challenge','WWW-Authenticate')),
                       'По этому адресу нет запроса авторизации Keenetic. Проверьте домен и порт.')
        def request(query,*,ping=False):
            writing=not ping and isinstance(query,list) and any(
                key in cmd for cmd in query for key in ('object-group','dns-proxy','system'))
            # A busy Viva can fail to serialize the expanded FQDN table (RCI
            # 0xcffd0212) before sending a single byte. Ask for compact JSON
            # on these reads only. Keep ping and all writes on their own paths.
            fqdn=not ping and not writing and isinstance(query,list) and len(query)==1 and (
                'fqdn' in query[0].get('show',{}).get('object-group',{}))
            path='/rci/tools/ping' if ping else '/rci/?json=compact' if fqdn else '/rci/'
            with closing(connect()) as c:
                c.request('GET' if ping and query is None else 'POST',path,
                          body=None if query is None else json.dumps(query).encode(),headers={
                    **headers,'Content-Type':'application/json','X-NDMA-TKN':token,
                    'Origin':target.geturl(),'Referer':target.geturl()+'/'})
                # A confirmed connection can take longer to return a large
                # snapshot or apply hundreds of records than to open TLS.
                if writing:c.sock.settimeout(KS_WRITE_TIMEOUT)
                elif fqdn:c.sock.settimeout(KS_FQDN_TIMEOUT)
                elif query in (KS_VIEW_QUERY,KS_GROUPS_QUERY):c.sock.settimeout(15)
                try:return response(c,query,ping)
                except (TimeoutError,ConnectionResetError,http.client.RemoteDisconnected,http.client.IncompleteRead):
                    if writing:raise WriteUnconfirmed('Keenetic не успел подтвердить запись. Часть изменений могла сохраниться. Проверьте синхронизацию в карточке клиента.') from None
                    if fqdn:raise Stop('Keenetic не успел передать активные адреса списка.') from None
                    if query in (KS_VIEW_QUERY,KS_GROUPS_QUERY):raise Stop('Keenetic не успел передать списки и маршруты. Повторите проверку позже.') from None
                    raise
        def response(c,query,ping):
            with c.getresponse() as r:
                expect(r.status!=401,'Роутер отклонил токен. Проверьте его или создайте новый.')
                expect(r.status!=403,'Роутер запретил доступ. Проверьте права токена и удалённый доступ.')
                if r.status in (400,500) and isinstance(query,list) and len(query)>1 and query[-1:]==KS_DEVICE_QUERY:
                    raise DeviceBatchUnsupported(KS_BAD)
                expect(r.status==200 and r.getheader('Content-Encoding','identity').lower()=='identity',
                       'Не удалось получить ответ Keenetic. Проверьте адрес и права токена.')
                # A full read includes both running and saved groups. During
                # replacement the running view can also include the old set.
                limit=32768 if ping or query==KS_DEVICE_QUERY else (
                    KS_VIEW_BYTES if query in (KS_VIEW_QUERY,KS_GROUPS_QUERY) else 4*1024*1024)
                data=r.read(limit+1)
                expect(len(data)<=limit and r.length in (None,0),'Получен слишком большой или неполный ответ Keenetic.')
                return json.loads(data)
        return operation(request,address,target.hostname)
    except ssl.SSLError:
        raise Stop('Не удалось проверить HTTPS. Проверьте сертификат и доменное имя роутера.') from None
    except (OSError,http.client.HTTPException):
        raise Stop('Нет связи с роутером. Проверьте домен, порт и удалённый доступ по HTTPS.') from None
    except (ValueError,RecursionError):
        raise Stop('Вместо данных Keenetic получен неверный ответ. Проверьте адрес.') from None

# Sync is deliberately separate from a connection check. Only the worker has
# network access. The browser never supplies router commands, addresses or IDs.
KS_LIMIT=300
# Domains always use KS_LIMIT. IP groups have a per-client ceiling.
KS_IP_MIN=100
KS_IP_MAX=1000
KS_IP_DEFAULT=1000
KS_GROUPS=64
KS_GROUPS_QUERY=[{'show':{'rc':{'object-group':{}}}}]
KS_WRITE_TIMEOUT=45
KS_FQDN_TIMEOUT=25
KS_AUTO_ROWS=4*KS_LIMIT
# Seconds before and after reading a full configuration or a single active IP list.
KS_VIEW_PAUSES=(1.5,2.2)
KS_IP_PAUSES=(1.1,0.6)
# One wait budget shared by all IP groups, including the second observation.
KS_IP_WAIT=45
KS_SAVED_PARTS=64
# Record old and new IDs until routes have been checked and saved. Only
# an outstanding operation may use the extra slots, including on restore.
KS_JOURNAL_PARTS=2*KS_SAVED_PARTS
KS_VIEW_BYTES=12*1024*1024
KS_VIEW_PATHS=[(view,section,tag) for view in ('rc','sc') for section,tag in
               (('object-group','fqdn'),('dns-proxy','route'),('ip','policy'))]
KS_VIEW_QUERY=[{'show':{view:{section:{tag:{}}}}} for view,section,tag in KS_VIEW_PATHS]
KS_DNS_BATCH=3
KS_BAD='Проверьте данные синхронизации Keenetic.'
KS_CHANGED='Списки или маршруты изменились. Нужна повторная проверка.'
KS_MANUAL='Список или маршрут MyProxy изменён вручную. Сверьте его в Keenetic. Перезапись остановлена.'

class JournalFull(Stop):pass
class StagingFull(Stop):pass
class WriteUnconfirmed(Stop):pass

def ks_hash(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def valid_ip_limit(value):
    return type(value) is int and KS_IP_MIN<=value<=KS_IP_MAX

def ks_ip_limit(record):
    value=record.get('ipLimit',KS_IP_DEFAULT)
    expect(valid_ip_limit(value),'Укажите от 100 до 1 000 IP-записей в списке Keenetic.')
    return value

def ks_validate(state):
    """Validate the ownership manifest both on import and before each sync."""
    expect(type(state) is dict and set(state)-{'exclusive','coverage','rollback'}=={'scope','interface','parts','auto','hold','updated','pending'},KS_BAD)
    if 'rollback' in state:
        expect(state['pending'] and isinstance(state['rollback'],str) and
               re.fullmatch('[a-f0-9]{64}',state['rollback']),KS_BAD)
    if 'coverage' in state:
        c=state['coverage']
        expect(type(c) is dict and set(c)=={'source','rows','extra','limit'} and
               all(type(x) is int for x in c.values()) and valid_ip_limit(c['limit']) and
               0<c['rows']<=c['source']<=2**32 and 0<=c['extra']<=2**32,KS_BAD)
    legacy='exclusive' not in state
    def valid(pattern,value):return type(value) is str and re.fullmatch(pattern,value)
    scope=state['scope']
    expect(valid('[0-9a-f]{16}',scope) and valid('Wireguard[0-9]{1,3}',state['interface']) and
           type(state['auto']) is type(state['hold']) is type(state.get('exclusive',True)) is bool and type(state['updated']) is int and
           0<=state['updated']<10**11 and type(state['parts']) is dict and
           (not state['pending'] or valid('[a-f0-9]{64}',state['pending'])) and type(state['pending']) is str,KS_BAD)
    expect(len(state['parts'])<=(KS_JOURNAL_PARTS if state['pending'] else KS_SAVED_PARTS),
           'Слишком много списков в плане синхронизации Keenetic. Проверьте незавершённые изменения.')
    names=set()
    for k,v in state['parts'].items():
        expect(valid('mp-'+scope+'-[div][0-9]{2,6}',k) and type(v) is dict and
               set(v)==({'hashes','index'} if legacy else {'hashes','index','exclusive'}) and
               type(v.get('exclusive',True)) is bool and
               (state['pending'] or v.get('exclusive',True)==state.get('exclusive',True)),KS_BAD)
        no=int(k[21:])
        expect(no>0 and k[21:]==f'{no:02d}' and no not in names,KS_BAD)
        names.add(no)
        expect(type(v['hashes']) is list and 1<=len(v['hashes'])<=3 and
               all(valid('[a-f0-9]{64}',h) for h in v['hashes']) and
               (valid('[a-f0-9]{32}',v['index']) or (state['pending'] and v['index']=='')) and
               (state['pending'] or len(v['hashes'])==1),KS_BAD)
    if 'coverage' in state and not state['pending']:
        parts=sum(ks_kind(k)=='i' for k in state['parts'])
        expect(parts<=c['rows']<=parts*c['limit'],KS_BAD)
    if legacy:
        return dict(state,exclusive=True,parts={k:dict(v,exclusive=True) for k,v in state['parts'].items()})
    return state

# Existing 'i' groups keep their exact labels, including after a restore.
# A distinct key for new IPv4 groups keeps manual renames detectable.
def ks_kind(key):return 'i' if key[20]=='v' else key[20]
def ks_label(key):return ('MyProxyIP ' if key[20]=='v' else 'MyProxy ')+key[21:]

def ks_read(call):
    """Read running and startup views, including references in other policies."""
    reply=call(KS_VIEW_QUERY)
    msg='Keenetic не вернул полные списки и маршруты. Запись остановлена.'
    expect(type(reply) is list and len(reply)==len(KS_VIEW_PATHS),msg)
    values=[]
    for row,path in zip(reply,KS_VIEW_PATHS):
        for key in ('show',*path):
            expect(isinstance(row,dict) and not row.get('error') and row.get('status')!='error' and key in row,msg)
            row=row[key]
        if path[-1]=='route':
            expect(isinstance(row,list) and all(isinstance(x,dict) and isinstance(x.get('group'),str) for x in row),msg)
        else:
            if row==[]:row={}
            expect(isinstance(row,dict) and all(isinstance(v,dict) for v in row.values()),msg)
        values.append(row)
    return tuple(values[:3]),tuple(values[3:])

def ks_interface(call,job,device=None):
    query=[{'show':{'interface':{}}}]
    if device is not None:
        rows,info=ks_with_device(call,query)
        device.update(info)
    else:rows=call(query)
    data=rows[0]['show']['interface']
    rows=data.values() if isinstance(data,dict) else data
    matches=[]
    for item in rows:
        if not isinstance(item,dict) or not re.fullmatch('Wireguard[0-9]{1,3}',str(item.get('id'))):continue
        wg=item.get('wireguard') or {}
        peers=wg.get('peer') or []
        if isinstance(peers,dict):peers=[peers] if 'public-key' in peers else list(peers.values())
        if (item.get('address')==job['address'] and wg.get('public-key')==job['peer'] and
            len(peers)==1 and peers[0].get('public-key')==job['server']):
            matches.append(item)
    expect(len(matches)==1,'Не удалось однозначно найти VPN по адресу и ключам клиента и сервера. Проверьте профиль Keenetic.')
    row=matches[0]
    expect(row.get('connected') in ('yes',True) and row.get('link')=='up','Туннель на Keenetic сейчас не подключён.')
    return row['id'],str(row.get('description') or row['id'])[:100]

def ks_addresses(group):
    rows=group.get('include',[])
    expect(isinstance(rows,list) and all(isinstance(v,dict) and set(v)=={'address'} and
           isinstance(v['address'],str) for v in rows),'Неизвестный формат списка Keenetic. Проверьте его вручную.')
    return [v['address'] for v in rows]

def ks_parts(snapshot,owned,interface):
    """Do not infer ownership from a name. Check content, route and other uses."""
    groups,routes,policies=snapshot
    other=[r for r in routes if r['group'] not in owned]
    foreign=ks_hash([{k:v for k,v in groups.items() if k not in owned},other,policies])
    policy_text=json.dumps(policies)
    parts={}
    for k in owned:
        rows=[row for row in routes if row['group']==k]
        expect(k not in policy_text and len(rows)<=1,KS_MANUAL)
        if k not in groups:
            expect(not rows,KS_MANUAL)
            continue
        group=groups[k]
        expect(set(group)=={'description','include'} and group['description']==ks_label(k),KS_MANUAL)
        values=ks_addresses(group)
        # Also recognise an older complete group if firmware or capacity
        # changes. The ownership hashes below still have to match exactly.
        limit=KS_IP_MAX if ks_kind(k)=='i' else KS_LIMIT
        expect(0<len(values)<=limit and len(set(values))==len(values),KS_MANUAL)
        index=''
        if rows:
            row=rows[0]
            index=row.get('index')
            expect(isinstance(index,str) and re.fullmatch('[a-f0-9]{32}',index) and
                   sum(r.get('index')==index for r in routes)==1 and
                   set(row)<={'group','interface','auto','reject','comment','index','disable','gateway'} and
                   row.get('interface')==interface and row.get('auto') is True and
                   row.get('reject',False) is owned[k]['exclusive'] and
                   not any(row.get(f) for f in ('disable','comment','gateway')),KS_MANUAL)
        parts[k]=dict(hashes=[ks_hash(sorted(values))],index=index,exclusive=owned[k]['exclusive'])
    return foreign,parts

def ks_owned(pair,sync):
    parts=sync['parts']
    found=[]
    for view in pair:
        foreign,seen=ks_parts(view,parts,sync['interface'])
        if sync['pending']:
            # Recovery requires a fresh preview. A different baseline
            # is safe only once all intervening edits have been saved and
            # each remaining managed part still passes the interrupted plan.
            expect(sync['pending']==foreign or pair[0]==pair[1],KS_CHANGED)
            for key,row in seen.items():
                original=parts[key]
                expect(row['hashes'][0] in original['hashes'] and
                       (not original['index'] or not row['index'] or row['index']==original['index']),KS_MANUAL)
        else:
            expect(seen==parts,KS_MANUAL)
        found.append(seen)
    if not sync['pending']:
        expect(pair[0]==pair[1],'На Keenetic есть несохранённые правки списков или маршрутов. Сначала завершите их в панели роутера.')
    return found[0]

def ks_relink_candidate(sync):
    """Only an existing automatic binding with newly staged groups."""
    if not (sync.get('pending') and sync['auto'] and sync['updated'] and not sync['hold']):return False
    parts=sync['parts'].values()
    return (any(v['index'] for v in parts) and any(not v['index'] for v in parts) and
            all(v.get('exclusive',True)==sync.get('exclusive',True) for v in parts))

def ks_split(wanted,old,limit=KS_LIMIT,*,resize=False):
    # Keep stable slots and order. Never exceed a group's capacity during an edit.
    n=(len(wanted)+limit-1)//limit
    # An explicit resize fills all but the last group. Stage the replacements
    # separately so a live group never has to be emptied to make room.
    rebuild=resize and (n<len(old) or any(len(rows)>limit for rows in old.values()) or
                        sum(len(rows)<limit for rows in old.values())>1)
    retained={k:[v for v in rows if v in wanted] for k,rows in old.items() if not rebuild and len(rows)<=limit}
    # After a lost reply, an old group and its replacement can both contain
    # the same addresses. Prefer groups that need no removals, then the
    # largest ones. Assign each address to just one verified group.
    occupied=set()
    for k in sorted(retained,key=lambda k:(len(retained[k])!=len(old[k]),-len(retained[k]),k)):
        retained[k]=[v for v in retained[k] if v not in occupied]
        occupied.update(retained[k])
    # A fully duplicated slot must not displace an already staged group.
    # Only selected slots contribute to coverage. Reassign any other rows.
    keys=sorted(retained,key=lambda k:(-len(retained[k]),k))[:n]
    occupied={v for k in keys for v in retained[k]}
    remaining=wanted-occupied
    # Keep each large group's replacements contiguous. A boundary can share
    # one new group with the next source, even if the old IPs were interleaved.
    rest=[]
    for k in sorted(old):
        if k in retained:continue
        chunk=remaining.intersection(old[k])
        rest.extend(sorted(chunk))
        remaining.difference_update(chunk)
    rest.extend(sorted(remaining))
    keep={}
    for k in keys:
        rows=retained[k]
        take=min(limit-len(rows),len(rest))
        if len(old[k])+take>limit:
            # A full part requires a verified replacement before retiring it.
            rest.extend(rows)
            continue
        keep[k]=rows+rest[:take]
        rest=rest[take:]
    return keep,[rest[i:i+limit] for i in range(0,len(rest),limit)]

def ks_is_ip(value):
    return re.fullmatch(r'[0-9./]+',value) is not None

def ks_warm(call,job):
    """One diagnostic packet per name. Only runtime FQDN membership proves success."""
    sync=ks_validate(job['sync'])
    names=job['warm']
    expect(not sync['pending'] and not sync['hold'] and type(names) is list and
           (job.get('inventory') is True or 0<len(names)<=KS_DNS_BATCH) and len(set(names))==len(names),KS_BAD)
    interface,_=ks_interface(call,job)
    expect(interface==sync['interface'],KS_CHANGED)
    pair=ks_read(call)
    owned=ks_owned(pair,sync)
    # The controller may send only literal names from this router's confirmed
    # domain groups. Never issue diagnostics for raw addresses or CLI input.
    where={v:k for k in owned if ks_kind(k)=='d' for v in ks_addresses(pair[0][0][k])}
    if job.get('inventory') is True:
        # Pre-upgrade manual syncs have no local DNS checkpoint. Only match
        # the controller's candidates against verified groups, without pinging.
        return dict(eligible=[name in where for name in names])
    for name in names:
        expect(name in where and type(name) is str and len(name)<=253 and '.' in name and
               not name.rsplit('.',1)[-1].isdigit() and all(re.fullmatch(
                   '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',s) for s in name.split('.')),KS_BAD)
    for name in names:
        reply=call(dict(host=name,count=1,packetsize=84),ping=True)
        for step in range(9):
            # Keenetic can omit message while the diagnostic has no new lines.
            # Still require output on completion and reject malformed messages.
            expect(type(reply) is dict and not reply.get('error') and
                   reply.get('status') not in ('error','failure','failed') and
                   type(reply.get('continued',False)) is bool and
                   (type(reply.get('message')) is list or
                    (reply.get('continued') is True and 'message' not in reply)),
                   'Keenetic не подтвердил запуск диагностики DNS.')
            if not reply.get('continued'):break
            if step==8:raise Stop('Keenetic ещё выполняет диагностику DNS.')
            time.sleep(.35 if not step else .55)
            reply=call(None,ping=True)
    # Query the exact object-group for each name. A ping may time out, or the
    # diagnostic may have succeeded without the route learning an address.
    # One response per group, even if the batch spans several lists. Do
    # not make the router build a combined table of all resolved addresses.
    found=set()
    for key in sorted({where[name] for name in names}):
        rows=call([{'show':{'object-group':{'fqdn':{'group':key}}}}])
        expect(type(rows) is list and len(rows)==1,KS_CHANGED)
        groups=[g for p in rows[0]['show']['object-group']['fqdn']['policy']
                for g in p['group'] if g.get('group-name')==key and g.get('enabled') is True]
        expect(groups,'Keenetic не подтвердил работу DNS-маршрута.')
        for group in groups:
            for entry in group.get('entry',[]):
                name=(entry.get('fqdn-ace') or entry.get('fqdn','')).lower().rstrip('.')
                if name not in names or where[name]!=key:continue
                for family,version in (('ipv4',4),('ipv6',6)):
                    for addr in entry.get(family,[]):
                        try:
                            if ip.ip_address(addr['address']).version==version:found.add(name)
                        except (ValueError,TypeError,KeyError):continue
    return dict(confirmed=[name in found for name in names])

def ks_ranges(values):
    """Disjoint half-open IPv4 ranges. Never enumerate a subnet's hosts."""
    nets=(ip.IPv4Network(v) for v in values)
    ranges=[]
    for lo,size in sorted((int(n.network_address),n.num_addresses) for n in nets):
        if ranges and lo<=ranges[-1][1]:
            ranges[-1]=(ranges[-1][0],max(ranges[-1][1],lo+size))
        else:ranges.append((lo,lo+size))
    return ranges

def ks_difference(left,right):
    """A second sweep verifies coverage independently of the prefix planner."""
    i=0
    for start,end in left:
        while i<len(right) and right[i][1]<=start:i+=1
        while i<len(right) and right[i][0]<end:
            lo,hi=right[i]
            if start<lo:yield start,lo
            start=max(start,hi)
            if start>=end:break
            i+=1
        if start<end:yield start,end

KS_SPACE_ERROR=('На Keenetic не хватает места для безопасной замены списков. '
                'Увеличьте число IP в списке или освободите группы. Списки не изменены.')

def ks_cover(required,manual,protected,capacity):
    """Keep manual rows verbatim. Only catalog IPs may acquire neighbours."""
    from bisect import bisect_left
    from fractions import Fraction
    from itertools import groupby
    from typing import NamedTuple

    expect(manual<=required and len(manual)<=capacity,KS_SPACE_ERROR)
    target=ks_ranges(required)
    # Build maximal exact dyadic blocks. An already covered catalog row
    # need not take up a second slot beside an identical manual route.
    fixed=ks_ranges(manual)
    needed=list(ks_difference(target,fixed))
    blocks=[]
    index=0
    for lo,end in target:
        while lo<end:
            # Largest aligned power of two that still fits this interval.
            size=min(lo & -lo or 1<<32,1<<((end-lo).bit_length()-1))
            while index<len(fixed) and fixed[index][1]<=lo:index+=1
            if index==len(fixed) or not (fixed[index][0]<=lo and lo+size<=fixed[index][1]):
                blocks.append((lo,size))
            lo+=size
    spare=capacity-len(manual)

    class Merge(NamedTuple):
        price:Fraction
        saved:int
        extra:int
        start:int
        size:int

    def split(a,b):
        first,last=blocks[a][0],blocks[b-1][0]
        size=1<<(first^last).bit_length()
        lo=first & -size
        return lo,size,bisect_left(blocks,(lo+size//2,),a,b)

    def tree(a,b):
        if b-a==1:return []
        lo,size,mid=split(a,b)
        moves=sorted(tree(a,mid)+tree(mid,b),key=lambda m:m.price)
        j=bisect_left(ends,lo+1)
        if j<len(banned) and banned[j][0]<lo+size:return moves
        # Marginal cost of merging both children. If a parent costs less
        # per row than a child, offer both together, never count holes twice.
        saved=b-a-1-sum(m.saved for m in moves)
        extra=size-sum(blocks[i][1] for i in range(a,b))-sum(m.extra for m in moves)
        while moves and extra*moves[-1].saved<saved*moves[-1].extra:
            prev=moves.pop()
            saved+=prev.saved
            extra+=prev.extra
        moves.append(Merge(Fraction(extra,saved),saved,extra,lo,size))
        return moves

    def refine(a,b,slots):
        # A bundled final merge can save too many rows. Solve just that
        # prefix exactly (at most one /24), using the spare rows to shrink
        # coverage. Every subprefix of this authorised merge is safe.
        if b-a==1:return {1:(blocks[a][1],[blocks[a]])}
        lo,size,mid=split(a,b)
        best={1:(size,[(lo,size)])}
        if slots>1:
            left,right=refine(a,mid,slots-1),refine(mid,b,slots-1)
            for i,(x,l) in left.items():
                for j,(y,r) in right.items():
                    if i+j<=slots and (i+j not in best or x+y<best[i+j][0]):
                        best[i+j]=(x+y,l+r)
        return best

    remaining=len(blocks)
    if remaining>spare:
        banned=list(ks_difference(ks_ranges(protected),target))
        ends=[end for _,end in banned]
        moves=[]
        for _,batch in groupby(range(len(blocks)),key=lambda i:blocks[i][0]>>8):
            indices=list(batch)
            # A pre-existing /23 or wider stays exact. New holes are only
            # allowed within a single /24, including its smaller prefixes.
            if len(indices)>1:moves.extend(tree(indices[0],indices[-1]+1))
        chosen=[]
        for move in sorted(moves,key=lambda m:m.price):
            remaining-=move.saved
            if remaining<spare:
                lo,end=move.start,move.start+move.size
                a,b=bisect_left(blocks,(lo,)),bisect_left(blocks,(end,))
                options=refine(a,b,1+spare-remaining)
                chosen=[p for p in chosen if not lo<=p[0]<end]
                chosen.extend(min(options.values())[1])
                break
            chosen.append((move.start,move.size))
            if remaining<=spare:break
        expect(remaining<=spare,KS_SPACE_ERROR)
        blocks.extend(chosen)
    result=manual.copy()
    last=0
    for lo,size in sorted(blocks,key=lambda row:(row[0],-row[1])):
        if lo<last:continue
        last=lo+size
        result.add(str(ip.IPv4Address(lo)) if size==1 else str(ip.IPv4Network((lo,33-size.bit_length()))))
    actual=ks_ranges(result)
    extra=list(ks_difference(actual,target))
    count=sum(end-lo for lo,end in extra)
    expect(len(result)<=capacity and manual<=result and not list(ks_difference(target,actual)),KS_BAD)
    if extra:
        expect(list(ks_difference(extra,ks_ranges(protected)))==extra,KS_BAD)
        expect(count<=4*sum(end-lo for lo,end in needed),KS_SPACE_ERROR)
    return result,extra

def ks_capacity(call,groups):
    # This query includes non-FQDN groups, which consume the same slots.
    reply=call(KS_GROUPS_QUERY)
    try:
        all_groups=reply[0]['show']['rc']['object-group']
        if all_groups==[]:all_groups={}
        expect(isinstance(all_groups,dict) and (all_groups.get('fqdn') or {})==groups and
               not reply[0].get('error') and reply[0].get('status')!='error' and
               all(isinstance(v,(dict,list)) for v in all_groups.values()),KS_CHANGED)
    except (KeyError,IndexError,TypeError):raise Stop(KS_CHANGED) from None
    other=sum(len(val) for kind,val in all_groups.items() if kind!='fqdn')
    return dict(slots=KS_GROUPS-other)

def ks_projection(job,groups,owned):
    """The VPN endpoint is shared by all active rules of this one client."""
    wanted={'d':set(),'i':set()}
    manual=set()
    for src in job['sources']:
        pins=set(src['manual']) if 'manual' in src else None
        for index,value in enumerate(src['domains']):
            if ks_is_ip(value):
                wanted['i'].add(value)
                if pins is None or index in pins:manual.add(value)
            else:wanted['d'].add(value)
    required=wanted['i']
    capacity=job.get('capacity',{})
    limit=ks_ip_limit(job)
    # Packing applies to all IPv4 sources. Only catalogue rows may be
    # aggregated, and only when they do not fit without it.
    if required==manual:return wanted,{},False
    foreign=len(groups.keys()-owned.keys())
    available=min(KS_SAVED_PARTS,capacity.get('slots',KS_GROUPS)-foreign)
    domain_parts=(len(wanted['d'])+KS_LIMIT-1)//KS_LIMIT
    budget=available-domain_parts
    if len(required)>budget*limit:
        # Leave room to stage a migration from existing full
        # groups. Keep that budget on subsequent syncs to avoid oscillation.
        previous=(job.get('sync') or {}).get('coverage',{})
        if previous.get('limit')==limit and previous['extra']:
            budget=min(budget,max(available//2-domain_parts,(previous['rows']+limit-1)//limit))
        else:budget-=min(len(owned),available//2)
    if len(required)<=max(1,budget)*limit:return wanted,{},False
    rows=budget*limit
    extra=[]
    if len(required)>rows:
        protected=set(job.get('protect',()))|set(job['ips'])|{'192.0.0.0/24'}
        for key,g in groups.items():
            if key in owned:continue
            for v in g.get('include',[]):
                try:protected.add(str(ip.IPv4Network(v['address'],strict=False)))
                except (ValueError,KeyError,TypeError):continue
        wanted['i'],extra=ks_cover(required,manual,protected,rows)
    added=sum(end-lo for lo,end in extra)
    info=dict(source=len(required),rows=len(wanted['i']),extra=added,limit=limit)
    # Never extend an automatic sync to previously unapproved neighbours.
    confirm=False
    if added:
        old=ks_ranges(v for k in owned if k in groups and ks_kind(k)=='i' and owned[k]['index']
                      for v in ks_addresses(groups[k]))
        confirm=bool(list(ks_difference(extra,old))) or not (job.get('sync') or {}).get('coverage',{}).get('extra')
    return wanted,info,confirm

def ks_access_warnings(wanted,hosts,ips):
    # Inform only. No entry is dropped, even if it covers a management address.
    hits={v for v in wanted['d'] if any(h==v or h.endswith('.'+v) for h in hosts)}
    addresses=[ip.ip_address(a) for a in ips]
    for value in wanted['i']:
        net=ip.ip_network(value)
        if any(a in net for a in addresses):hits.add(value)
    return sorted(hits)

def ks_conflicts(job,snapshot):
    """Optional, read-only report. Never called to build or apply a plan."""
    import bisect
    own=(job['sync'] or {}).get('parts',{})
    projection=ks_projection(job,snapshot[0],own)[0]
    domains=projection['d']
    networks={ip.ip_network(v) for v in projection['i']}
    # Compare parent/subdomain coverage and CIDR overlap without expanding ranges.
    def suffixes(name):
        labels=name.split('.')
        return ('.'.join(labels[i:]) for i in range(len(labels)-1))
    parents={s for name in domains for s in suffixes(name)}
    nets=sorted(ip.collapse_addresses(networks))
    starts=[int(n.network_address) for n in nets]
    def match(raw):
        try:net=ip.ip_network(raw,strict=False)
        except ValueError:
            try:name=raw.lower().rstrip('.').removeprefix('*.').encode('idna').decode('ascii')
            except UnicodeError:return False
            return name in parents or any(s in domains for s in suffixes(name))
        if net.version!=4:return False
        i=bisect.bisect_right(starts,int(net.broadcast_address))
        return i>0 and nets[i-1].overlaps(net)
    rows=[]
    remaining=90000
    total=0
    for key,group in snapshot[0].items():
        if key in own:continue
        addresses=group.get('include',[])
        expect(type(addresses) is list,KS_BAD)
        hits=set()
        for entry in addresses:
            expect(isinstance(entry,dict) and isinstance(entry.get('address'),str),KS_BAD)
            value=entry['address']
            if match(value):hits.add(value)
        if not hits:continue
        total+=1
        label=str(group.get('description') or key)[:120]
        remaining-=len(json.dumps(label))+64
        if remaining<=0:continue
        row=dict(name=label,count=len(hits),values=[])
        for value in sorted(hits):
            remaining-=len(json.dumps(value))+2
            if remaining<0:break
            row['values'].append(value)
        rows.append(row)
    return dict(matches=rows,total=total)

def ks_plan(job,pair,interface,title):
    groups,routes,policies=pair[0]
    sync=ks_validate(job['sync'] or dict(scope=job['scope'],interface=interface,parts={},auto=False,
                                        hold=False,exclusive=True,updated=0,pending=''))
    expect(sync['interface']==interface,'Привязанный VPN-интерфейс изменился. Проверьте подключение и имя интерфейса.')
    current=ks_owned(pair,sync)
    exclusive=job.get('exclusive',sync['exclusive'])
    expect(type(exclusive) is bool,KS_BAD)
    # The desired set comes entirely from this client's active rules. An
    # identical entry in another router group must survive removal of that group.
    wanted,coverage,confirm=ks_projection(job,groups,current)
    ip_limit=ks_ip_limit(job)
    if ((len(wanted['d'])+KS_LIMIT-1)//KS_LIMIT+
            (len(wanted['i'])+ip_limit-1)//ip_limit>KS_SAVED_PARTS):
        raise StagingFull(KS_SPACE_ERROR)
    sources=[]
    for src in job['sources']:
        has_names=any(not ks_is_ip(v) for v in src['domains'])
        sources.append(dict(name=src['name'],personal=src['personal'],count=len(src['domains']),
                            wider=has_names and not src['subdomains']))
    warnings=ks_access_warnings(wanted,job['hosts'],job['ips'])

    reserved=set()
    for view in pair:
        for k,g in view[0].items():
            m=re.fullmatch(r'myproxy(?:ip)? +([0-9]{1,64})',str(g.get('description') or k).strip().casefold())
            if m:reserved.add(int(m[1]))
    reserved.update(int(k[21:]) for k in sync['parts'])
    old={k:ks_addresses(groups[k]) for k in current}
    desired={}
    no=1
    for kind,tag in (('d','d'),('i','v')):
        # A change of route mode uses a fresh, verified group before the
        # previous route is retired. There is no delete-then-recreate window.
        reusable={k:v for k,v in old.items() if ks_kind(k)==kind and current[k]['exclusive']==exclusive}
        keep,new=ks_split(wanted[kind],reusable,ip_limit if kind=='i' else KS_LIMIT,
                          resize=kind=='i' and job.get('resize') and not sync['pending'])
        desired.update(keep)
        for values in new:
            while True:
                key=f"mp-{sync['scope']}-{tag}{no:02d}"
                if no not in reserved and all(key not in view[0] for view in pair) and key not in json.dumps(policies) and not any(r['group']==key for r in routes):
                    break
                no+=1
            desired[key]=values
            reserved.add(no)
    # Check the final size before the first write, even if it fits the journal.
    expect(len(desired)<=KS_SAVED_PARTS,'Слишком много списков для синхронизации с Keenetic.')
    if ('capacity' in job and desired.keys()-groups.keys() and
            len(groups.keys()|desired.keys())>job['capacity']['slots']):
        raise StagingFull(KS_SPACE_ERROR)
    pending={}
    parts=[]
    for k in sorted(set(old)|set(desired),key=lambda k:int(k[21:])):
        before,after=set(old.get(k,[])),set(desired.get(k,[]))
        index=current.get(k,{}).get('index','')
        extra=sorted(after-before)
        drop=sorted(before-after)
        hashes=list(dict.fromkeys(ks_hash(sorted(x)) for x in (before,before|after,after) if x))
        pending[k]=dict(hashes=hashes,index=index,exclusive=current[k]['exclusive'] if before else exclusive)
        action='remove' if not after else 'create' if not before else 'update' if extra or drop else 'link' if not index else 'keep'
        parts.append(dict(name=ks_label(k),count=len(after),action=action,added=len(extra),removed=len(drop),kind=ks_kind(k)))
    # Include the saved view in recovery if an earlier request lost its reply.
    for k,v in ks_parts(pair[1],sync['parts'],interface)[1].items():
        item=pending.setdefault(k,v)
        item['hashes']=list(dict.fromkeys(v['hashes']+item['hashes']))
    foreign=ks_parts(pair[0],pending,interface)[0]
    expect(ks_parts(pair[1],pending,interface)[0]==foreign,KS_CHANGED)
    if len(pending)>KS_JOURNAL_PARTS:
        raise JournalFull('Несколько замен прервались. Верните последние отправленные списки и завершите синхронизацию. '
                          'Крайний вариант — «Удалить с Keenetic списки и маршруты MyProxy» и повторная синхронизация.')
    journal=dict(sync,pending=foreign,parts=pending,exclusive=exclusive)
    # Keep the reference to the original startup view across retries. Never
    # promote a partial running view or an unrecognised saved edit to a baseline.
    if not sync['pending']:journal['rollback']=ks_hash(pair[1])
    elif journal.get('rollback')!=ks_hash(pair[1]):journal.pop('rollback',None)
    journal=ks_validate(journal)
    steps=ks_changes(old,desired,current)
    adding,linking,trimming,unlinking,removing=steps
    if job.get('relink'):
        # A lost response can leave all entries saved but the new groups
        # unlinked. Never auto-retry an edit, removal or mode change. Check
        # the same conditions on both the preview and the signed-off plan.
        expect(ks_relink_candidate(sync) and not job['clear'] and job['rulesEnabled'] and
               sync['scope']==job['scope'] and exclusive==sync['exclusive'] and
               pair[0]==pair[1] and foreign==sync['pending'] and
               sync['parts'].keys()==current.keys()==desired.keys() and
               not (adding or trimming or unlinking or removing) and
               all(not v['index'] or current[k]['index']==v['index'] for k,v in sync['parts'].items()),
               'Не удалось подтвердить прерванную запись. Сверьте списки и маршруты в разделе «Синхронизация».')
    ticket=ks_hash([job['ref'],job['rev'],job['url'],job['address'],job['peer'],job['server'],job['sources'],
                    job['clear'],job['sync'],interface,exclusive,ip_limit,desired,pair,job.get('capacity'),coverage,confirm])
    changed=bool(adding or linking or trimming or unlinking or removing or sync['pending'] or
                 coverage!=sync.get('coverage',{}))
    # Deleting the last matching rule also cleans up its routes, without
    # unbinding the router. A suspended routing service is not a deletion.
    waiting=not desired and not job['clear']
    allowed=not waiting or not (sync['parts'] or sync['pending']) or job['rulesEnabled']
    report=dict(interface=interface,title=title,ip=job['address'],gateway=job['gateway'],sources=sources,parts=parts,
                domains=len(wanted['d']),ips=len(wanted['i']),ipLimit=ip_limit,access=warnings,changed=changed,ticket=ticket,
                exclusive=exclusive,waiting=waiting,canApply=allowed)
    if coverage:report.update(coverage=coverage,confirmExpansion=confirm)
    slots=job.get('capacity',{}).get('slots',KS_GROUPS)
    peak=len(groups.keys()|desired.keys())+KS_GROUPS-slots
    writes=sum(map(len,steps))
    incoming=sum(p['added'] for p in parts)
    outgoing=sum(p['removed'] for p in parts)
    report['load']=dict(steps=writes,peakGroups=peak,slots=KS_GROUPS,
        peakIps=sum(len(v) for k,v in old.items() if ks_kind(k)=='i')+
                sum(p['added'] for p in parts if p['kind']=='i'),
        review=bool(max(incoming,outgoing)>KS_AUTO_ROWS or max(len(linking),len(unlinking))>4 or
                    (desired.keys()-groups.keys() and peak>=KS_GROUPS)))
    return report,journal,old,desired,steps

def ks_write(call,commands):
    def success(obj):
        if isinstance(obj,list):return all(success(v) for v in obj)
        if not isinstance(obj,dict):return True
        return not obj.get('error') and obj.get('status') not in ('error','failure','failed') and obj.get('level') not in ('error','critical') and all(success(v) for v in obj.values())
    reply=call(commands)
    expect(isinstance(reply,list) and len(reply)==len(commands) and all(isinstance(x,dict) for x in reply) and success(reply),
           'Keenetic не подтвердил изменение. Повторите проверку в карточке клиента.')

def ks_changes(old,desired,current):
    linked={k for k,v in current.items() if v['index']}
    adding={k for k,rows in desired.items() if set(rows)-set(old.get(k,()))}
    trimming={k for k,rows in desired.items() if set(old.get(k,()))-set(rows)}
    removed=old.keys()-desired.keys()
    return adding,desired.keys()-linked,trimming,removed&linked,removed

def ks_ips_ready(call,key,expected):
    # The group can show all configured rows before the IPv4 table is active.
    # A disabled group can also retain a stale nonzero counter. Check all three
    # properties in the same policy and count each prefix as one item.
    row,=call([{'show':{'object-group':{'fqdn':{'group':key}}}}])
    policies=row['show']['object-group']['fqdn']['policy']
    for policy in policies:
        for group in policy.get('group',[]):
            if group.get('group-name')!=key or group.get('enabled') is not True:continue
            count=group.get('ipv4-addresses-count')
            if type(count) is not int or count!=len(expected):continue
            configured=[ip.IPv4Network(e.get('fqdn-ace') or e['fqdn']) for e in group.get('entry',[])
                        if e.get('type','config')=='config']
            if len(configured)==count and set(configured)==expected:return True
    return False

def ks_ip_wait(groups,*,paced=True):
    # Preserve the time available for two confirmations and their health checks.
    return KS_IP_WAIT+(8+2*sum(KS_IP_PAUSES) if paced else 8)*groups

def ks_check_ips(call,desired,*,wait=True,checkpoint=None):
    """Poll only unconfirmed groups. Never repeat an acknowledged write."""
    from http.client import HTTPException
    pending={k:{ip.IPv4Network(v) for v in rows} for k,rows in desired.items() if ks_kind(k)=='i'}
    if not pending:return ''
    stable=set()
    deadline=time.monotonic()+ks_ip_wait(len(pending),paced=wait)
    for delay in ((0,2,2,3,4,5,7,9,10) if wait else (0,2)):
        if time.monotonic()+delay>deadline:break
        if delay:time.sleep(delay)
        for key in list(pending):
            if time.monotonic()>deadline:break
            if checkpoint:checkpoint()
            try:
                ready=ks_ips_ready(call,key,pending[key])
            except (Stop,OSError,HTTPException,ValueError,TypeError,KeyError,AttributeError):
                ready=False
            if not ready:stable.discard(key)
            elif key in stable:del pending[key]
            else:stable.add(key)
        if not pending:return ''
    return 'Keenetic пока не подтвердил все активные IP в «'+ks_label(next(iter(pending)))+'».'

def ks_totals(snapshot,parts):
    # Only call after verifying ownership, routes and the saved configuration.
    # Count configured entries, never addresses resolved by DNS or CIDR size.
    groups=snapshot[0]
    totals={'domains':0,'ips':0}
    for key in parts:
        totals['domains' if ks_kind(key)=='d' else 'ips']+=len(groups[key]['include'])
    return totals

class SyncAbort(Stop):
    """Stop advancing. Only a verified, scoped reversal may follow."""

class SyncCancelled(SyncAbort):pass
class Overloaded(SyncAbort):pass

KS_LOAD_QUERY=[{'show':{'system':{}}}]
KS_STAGES=('prepare','write','link','check','remove','cool','save','undo')

def ks_meter(job):
    # This channel is inherited only by the service worker. No router data
    # except these bounded measurements ever crosses into the progress UI.
    if 'meter' not in job:return
    import socket
    channel=socket.socket(fileno=job.pop('meter'))
    channel.settimeout(5)
    def notify(row):
        try:
            channel.sendall(json.dumps(row).encode()+b'\n')
            return channel.recv(1)==b'1'
        except OSError:return False
    job['notify']=notify
    return channel

class KSGuard:
    def __init__(self,call,job,total,undo=False):
        self.call=call
        self.notify=job.get('notify')
        self.undo=undo
        self.total=total
        self.done=0
        self.uptime=None
        self.started=False

    def sample(self):
        start=time.monotonic()
        try:
            row,=self.call(KS_LOAD_QUERY)
            info=row['show']['system']
            def number(v):
                if type(v) is int and v>=0:return v
                if isinstance(v,str) and re.fullmatch('[0-9]{1,12}',v.strip()):return int(v)
                raise ValueError
            cpu,free,up=(number(info[k]) for k in ('cpuload','memfree','uptime'))
            used,total=map(number,info['memory'].split('/'))
            if not (0<=cpu<=100 and 0<total and 0<=used<=total and 0<=free<=total):raise ValueError
        except (Stop,KeyError,AttributeError,TypeError,ValueError,OSError) as exc:
            raise SyncAbort('Keenetic не передал данные о нагрузке.') from exc
        if self.uptime is not None and up<self.uptime:
            raise SyncAbort('Keenetic перезагрузился.')
        self.uptime=up
        return cpu,round(100*used/total,1),free,min(8192,total//16),round(1000*(time.monotonic()-start))

    def gate(self,stage,*,release=False,settle=False):
        # A short spike delays the next operation. Two bad samples or a
        # critical one halt the transfer. Never flood an overloaded router.
        good=bad=0
        for attempt in range(5):
            if attempt:time.sleep(5)
            cpu,mem,free,reserve,ms=self.sample()
            critical=cpu>=95 or mem>=88 or free<reserve*2//3
            busy=cpu>=80 or mem>=80 or free<reserve or ms>=4000
            # During recovery only removal of our staged data is allowed
            # under elevated load, and only while RCI still responds promptly.
            wait=critical or busy and not (self.undo and release and ms<4000)
            phase='undo' if self.undo else 'cool' if wait and stage!='save' else stage
            if self.notify:
                ok=self.notify(dict(stage=phase,done=self.done,total=self.total,cpu=cpu,mem=mem,free=free,ms=ms))
                if not ok and not self.undo:raise SyncCancelled('Синхронизация остановлена.')
            bad=bad+1 if wait else 0
            good=0 if wait else good+1
            if good>=(2 if settle or attempt else 1):return attempt>0
            if not self.undo and (critical or bad>=2):break
        raise Overloaded(f'Высокая нагрузка на Keenetic. ЦП {cpu}%, память {mem:g}%, свободно {free//1024} МиБ, отклик {ms} мс.')

def ks_repacking(old,desired,steps):
    adding,linking,trimming,_,removing=steps
    return (bool(removing) and not trimming and all(ks_kind(k)=='i' for k in removing)
            and adding<=linking
            and {v for rows in old.values() for v in rows}=={v for rows in desired.values() for v in rows})

def ks_sequence(old,desired,steps,repack):
    """Yield one complete operation at a time, with its expected membership."""
    adding,linking,trimming,unlinking,removing=steps
    prepared=set()
    def prepare(k):
        if k in prepared:return
        prepared.add(k)
        if k in adding:
            yield 'add',k,sorted(set(old.get(k,()))|set(desired[k]))
        if k in linking:
            yield 'link',k,sorted(set(old.get(k,()))|set(desired[k]))
    def retire(k):
        if k in unlinking:yield 'unlink',k,old[k]
        yield 'remove',k,None
    # Bound overlap when repacking in either direction, even if two retired
    # groups contribute to one new group. Other changes use make-before-break.
    if repack:
        owner={v:k for k,rows in desired.items() for v in rows}
        for k in sorted(removing):
            for new in sorted({owner[v] for v in old[k]}):yield from prepare(new)
            yield from retire(k)
    for k in sorted(adding|linking):yield from prepare(k)
    for k in sorted(trimming):yield 'trim',k,desired[k]
    if not repack:
        for k in sorted(removing):yield from retire(k)

def ks_transition(call,job,pair,interface,journal,desired,guard,*,undo=False):
    """Apply changes only to witnessed group versions, never by label alone."""
    owned=journal['parts']
    foreign,current=ks_parts(pair[0],owned,interface)
    expect(foreign==journal['pending'],KS_CHANGED)
    old={k:ks_addresses(pair[0][0][k]) for k in current}
    steps=ks_changes(old,desired,current)
    active={k:p['index'] for k,p in current.items() if p['index']}
    members={k:set(v) for k,v in old.items()}
    checked=set()

    def verify(rows):
        if not rows:return
        error=ks_check_ips(call,rows,checkpoint=lambda:guard.gate('check',release=undo))
        if error:raise SyncAbort(error)
        checked.update(rows)

    def unchanged():
        expect(ks_interface(call,job)[0]==interface and ks_read(call)==pair,KS_CHANGED)

    def validate(snapshot):
        outside,parts=ks_parts(snapshot,owned,interface)
        expect(outside==journal['pending'] and parts.keys()==members.keys(),KS_CHANGED)
        for k,part in parts.items():
            expect(part['hashes']==[ks_hash(sorted(members[k]))] and
                   bool(part['index'])==(k in active) and
                   (not active.get(k) or active[k]==part['index']),KS_CHANGED)
        return parts

    retiring=False
    repack=ks_repacking(old,desired,steps)
    for action,k,rows in ks_sequence(old,desired,steps,repack):
        drop=action in ('remove','unlink','trim')
        if repack and action=='unlink':
            # Only recheck the replacements carrying this group's rows.
            verify({n:members[n] for n in desired if n in active and not members[n].isdisjoint(old[k])})
        elif not repack and drop and not retiring and not (undo and action=='trim'):
            verify({n:members[n] for n in desired if n in active and ks_kind(n)=='i'})
        retiring=drop
        if action in ('add','trim'):
            values=(set(rows)-members.get(k,set()) if action=='add' else members[k]-set(rows))
            limit=(KS_IP_MAX if undo else ks_ip_limit(job)) if ks_kind(k)=='i' else KS_LIMIT
            expect(values and len(rows)<=limit,KS_BAD)
            change={'include':[dict(address=v,no=True) if drop else dict(address=v) for v in sorted(values)]}
            if k not in members:change['description']=ks_label(k)
            command={'object-group':{'fqdn':{k:change}}}
        elif action=='link':
            route=dict(group=k,interface=interface,auto=True)
            if owned[k]['exclusive']:route['reject']=True
            command={'dns-proxy':{'route':route}}
        elif action=='unlink':
            command={'dns-proxy':{'route':[{'index':active[k],'no':True}]}}
        else:
            expect(action=='remove' and k not in active,KS_BAD)
            command={'object-group':{'fqdn':[{'name':k,'no':True}]}}
        phase='remove' if drop else 'link' if action=='link' else 'write'
        if not guard.started:guard.gate('prepare',release=drop)
        unchanged()
        if guard.gate(phase,release=drop):unchanged()
        guard.started=True
        try:ks_write(call,[command])
        except WriteUnconfirmed:
            # Do not resend. A separate read must prove the whole operation.
            expect(ks_interface(call,job)[0]==interface,KS_CHANGED)
        guard.done+=1
        guard.gate('check',release=drop,settle=not undo and (action=='link' or action=='add' and len(rows)>=KS_LIMIT))
        fresh=ks_read(call)
        if rows is None:del members[k]
        else:members[k]=set(rows)
        if action=='link':active[k]=''
        if action=='unlink':del active[k]
        observed=validate(fresh[0])
        expect(fresh[1]==pair[1] or fresh[1]==fresh[0],KS_CHANGED)
        pair=fresh
        if action=='link':active[k]=observed[k]['index']
        if k in active and ks_kind(k)=='i':verify({k:members[k]})
    expect(set(active)==members.keys()==desired.keys() and all(members[k]==set(v) for k,v in desired.items()),KS_CHANGED)
    final=validate(pair[0])
    if (any(steps) and not undo) or pair[0]!=pair[1]:
        verify({k:rows for k,rows in desired.items() if k not in checked and ks_kind(k)=='i'})
        guard.gate('check')
        unchanged()
        if guard.gate('save'):unchanged()
        guard.started=True
        try:ks_write(call,[{'system':{'configuration':{'save':{}}}}])
        except WriteUnconfirmed:
            if pair[0]==pair[1]:raise
        for delay in (1,2,4):
            time.sleep(delay)
            pair=ks_read(call)
            if pair[0]==pair[1]:break
        expect(pair[0]==pair[1] and validate(pair[0])==final,
               'Не подтверждено сохранение Keenetic. Проверьте списки повторно.')
    return pair,final

def ks_revert(call,job,journal,pair,interface,*,startup=None):
    # Only the exact startup snapshot observed before the first write is a
    # rollback source. Never load a file or restore the whole device.
    if startup is None:startup=pair[1]
    expect(journal.get('rollback')==ks_hash(startup) and interface==journal['interface'],
           'Сохранённая конфигурация изменилась. Сверьте списки в карточке Keenetic.')
    outside,saved=ks_parts(startup,journal['parts'],interface)
    foreign,current=ks_parts(pair[0],journal['parts'],interface)
    expect(outside==foreign==journal['pending'] and all(p['index'] for p in saved.values()),KS_CHANGED)
    for view in (saved,current):
        for k,part in view.items():
            allowed=journal['parts'][k]
            expect(part['hashes'][0] in allowed['hashes'],KS_MANUAL)
            if allowed['index'] and part['index'] and part['index']!=allowed['index']:
                # A second interruption may follow re-creation of an old
                # route. Adopt only a complete, already restored group. It
                # must not need any mutation and the saved proof must match.
                expect(view is current and k in saved and part['hashes']==saved[k]['hashes'],KS_MANUAL)
    target={k:ks_addresses(startup[0][k]) for k in saved}
    old={k:ks_addresses(pair[0][0][k]) for k in current}
    expect(len(pair[0][0].keys()|target.keys())<=ks_capacity(call,pair[0][0])['slots'],KS_SPACE_ERROR)
    guard=KSGuard(call,job,sum(map(len,ks_changes(old,target,current))),True)
    pair,final=ks_transition(call,job,pair,interface,journal,target,guard,undo=True)
    modes={p['exclusive'] for p in saved.values()}
    state=dict(journal,parts=final,pending='',hold=False,auto=False,exclusive=next(iter(modes),True))
    state.pop('rollback',None)
    if not final:state.pop('coverage',None)
    return dict(state=ks_validate(state),synced=ks_totals(pair[0],final),rolledBack=True)

def ks_paced_reads(call):
    """Let Keenetic settle between expensive reads, including during rollback."""
    def paced(query):
        if query in (KS_VIEW_QUERY,KS_GROUPS_QUERY):
            before,after=KS_VIEW_PAUSES
        elif len(query)==1 and 'fqdn' in query[0].get('show',{}).get('object-group',{}):
            before,after=KS_IP_PAUSES
        else:
            # In particular, never delay a write or the health sample following it.
            return call(query)
        time.sleep(before)
        reply=call(query)
        time.sleep(after)
        return reply
    return paced

def ks_sync(call,job):
    # The controller supplies a progress channel for guarded writes and recovery.
    # Previews, periodic comparisons and DNS refreshes do not use it.
    if job.get('notify'):call=ks_paced_reads(call)
    device={} if job['sources'] or not job.get('ticket') and not job.get('compare') else None
    interface,title=ks_interface(call,job,device)
    pair=ks_read(call)
    if job.get('rollback'):
        return ks_revert(call,job,ks_validate(job['sync']),pair,interface)
    if job['sources']:
        job=dict(job,capacity=ks_capacity(call,pair[0][0]))
    if job.get('compare'):
        return ks_conflicts(job,pair[0])
    report,journal,old,desired,steps=ks_plan(job,pair,interface,title)
    if not job.get('ticket'):
        if job.get('alternatives') and not job['clear']:
            try:alternate=ks_plan(dict(job,exclusive=not report['exclusive']),pair,interface,title)[0]
            except (JournalFull,StagingFull):
                # An optional change of mode must not block finishing a valid
                # interrupted plan. Ownership and drift errors still abort.
                report['alternate']=None
            else:report['alternate']={k:alternate[k] for k in ('parts','ticket','changed','exclusive','load')}
        result=dict(report=report,journal=journal)
        if device:result['device']=device
        sync=job.get('sync')
        if sync and not sync['pending'] and not sync['hold']:
            result['synced']=ks_totals(pair[0],old)
        if job.get('verifyIps') and not report['changed']:
            result['ipError']=ks_check_ips(call,desired,wait=False)
        return result
    expect(report['canApply'] and job['ticket']==report['ticket'],KS_CHANGED)
    guard=KSGuard(call,job,report['load']['steps'])
    startup=pair[1]
    committed=None
    try:
        pair,final=ks_transition(call,job,pair,interface,journal,desired,guard)
        if guard.started:
            # Keep the original validated view alive until the device has
            # settled after saving. Only this worker can reverse that save.
            committed=pair
            guard.gate('save',settle=True)
    except (SyncAbort,WriteUnconfirmed,OSError) as exc:
        reason=str(exc) if isinstance(exc,Stop) else 'Прервалась связь с Keenetic.'
        if not guard.started:return dict(untouched=True,cancelled=isinstance(exc,SyncCancelled),reason=reason)
        try:
            expect(ks_interface(call,job)[0]==interface,KS_CHANGED)
            live=ks_read(call)
            if committed is not None:
                expect(isinstance(exc,Overloaded) and live==committed,KS_CHANGED)
            return dict(ks_revert(call,job,journal,live,interface,
                                  startup=startup if committed is not None else None),reason=reason)
        except (Stop,KeyError,TypeError,ValueError,OSError):
            return dict(recoveryNeeded=True,baselineLost=committed is not None and startup!=committed[1],
                        reason=reason[:100]+' Откат не подтверждён. Сверьте списки после восстановления связи.')
    journal.pop('rollback',None)
    journal.pop('coverage',None)
    if 'coverage' in report:journal['coverage']=report['coverage']
    state=ks_validate(dict(journal,parts=final,pending='',hold=False,auto=job['auto'],updated=int(time.time())))
    return dict(state=state,synced=ks_totals(pair[0],final),
                ipError=ks_check_ips(call,desired) if report['changed'] or job.get('verifyIps') else '')


def maintain_port(st):
    import network as N
    if 'endpoint' not in st:return
    try:set_port(preferences(st)['port'])
    except Exception:
        # Never continue forwarding to an old container after a network change.
        set_port(N.OUTSIDE)
        raise
if __name__=='__main__':
    if sys.argv[1:]==['--keenetic-sync']:
        try:result=keenetic_worker(json.load(sys.stdin))
        except Stop as e:result={'error':str(e)}
        except Exception:result={'error':'Не удалось сверить данные Keenetic. Проверьте настройки и соединение.'}
        print(json.dumps(result))
        sys.exit(0)
    if sys.argv[1:]==['--keenetic-test']:
        try:result=keenetic_probe(**json.load(sys.stdin))
        except Stop as e:result={'error':str(e)}
        except Exception:result={'error':'Не удалось проверить подключение к Keenetic.'}
        print(json.dumps(result))
        sys.exit(0)
    if sys.argv[1:]==['--xray-sync']:
        configure_xray();sys.exit(0)
    if len(sys.argv)==3 and sys.argv[1]=='--site-sync':
        configure_site('' if sys.argv[2]=='-' else sys.argv[2]);sys.exit(0)
    try:report(sys.argv[1],int(sys.argv[2] or 0),sys.argv[3]=='install')
    except Select as e:say(str(e));sys.exit(42)
    except Stop as e:say(str(e));sys.exit(1)
    except Exception:say('Не удалось проверить VPN или порты. Проверьте доступ к серверу и повторите команду.');sys.exit(1)
