"""Read-only inventory of running AmneziaWG servers and listener conflicts."""
import hashlib,ipaddress as ip,json,re,subprocess,sys,time
from pathlib import Path

from relay import cmd,put
ROOT=Path('/etc/myproxy-panel')
NGINX=Path('/etc/nginx')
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
    if own:say('Сайт MyProxy уже установлен. Действующий пароль будет сохранён.')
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
    say('Сетевой экран хостинга с сервера не виден. Проверка с телефона — откройте https://'+address+'/ после установки через мобильный интернет.')
    if save:put(Path('.ingress.json'),json.dumps(d,sort_keys=True))
    return d
if __name__=='__main__':
    try:report(sys.argv[1],int(sys.argv[2] or 0),sys.argv[3]=='install')
    except Select as e:say(str(e));sys.exit(42)
    except Stop as e:say(str(e));sys.exit(1)
    except Exception:say('Не удалось проверить VPN или порты. Проверьте доступ к серверу и повторите команду.');sys.exit(1)
