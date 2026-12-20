"""AmneziaWG discovery, optional public VPN port and HTTPS name."""
import hashlib,ipaddress as ip,json,re,secrets,subprocess,sys,time,socket
from pathlib import Path

from relay import cmd,put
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


KEENETIC_OPS={'keenetic_store':{'url','credential'},'keenetic_test':set(),'keenetic_forget':{'confirm'}}

def keenetic_fields(q):
    return set(q)=={'op','rev','ref','previous','address'}|KEENETIC_OPS[q['op']]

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
    """Runs under the unprivileged service user. Only fixed read-only RCI calls."""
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
        query=[{'show':{'rc':{'object-group':{'fqdn':{}}}}},
               {'show':{'rc':{'dns-proxy':{'route':{}}}}}]
        with closing(connect()) as c:
            c.request('POST','/rci/',body=json.dumps(query).encode(),headers={
                **headers,'Content-Type':'application/json','X-NDMA-TKN':token,
                'Origin':target.geturl(),'Referer':target.geturl()+'/'})
            with c.getresponse() as r:
                expect(r.status!=401,'Роутер отклонил токен. Проверьте его или создайте новый.')
                expect(r.status!=403,'Роутер запретил чтение. Проверьте права токена и удалённый доступ.')
                expect(r.status==200 and r.getheader('Content-Encoding','identity').lower()=='identity',
                       'Не удалось прочитать настройки Keenetic. Проверьте адрес и права токена.')
                limit=4*1024*1024
                data=r.read(limit+1)
                expect(len(data)<=limit and r.length in (None,0),'Получен слишком большой или неполный ответ Keenetic.')
                return keenetic_counts(json.loads(data))
    except ssl.SSLError:
        raise Stop('Не удалось проверить HTTPS. Проверьте сертификат и доменное имя роутера.') from None
    except (OSError,http.client.HTTPException):
        raise Stop('Нет связи с роутером. Проверьте домен, порт и удалённый доступ по HTTPS.') from None
    except (ValueError,RecursionError):
        raise Stop('Вместо данных Keenetic получен неверный ответ. Проверьте адрес.') from None

def maintain_port(st):
    import network as N
    if 'endpoint' not in st:return
    try:set_port(preferences(st)['port'])
    except Exception:
        # Never continue forwarding to an old container after a network change.
        set_port(N.OUTSIDE)
        raise
if __name__=='__main__':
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
