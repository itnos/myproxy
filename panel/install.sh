#!/bin/bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
umask 022
cd "$(dirname "$0")"
test "$(id -u)" = 0
test "$(uname -m)" = x86_64
exec 9>/run/myproxy-install.lock
flock -n 9 || { echo 'Установка уже идёт'; exit 1; }
IP=$1
MODE=$2
if [[ "$MODE" = install || "$MODE" = ports ]]; then
  if ! command -v docker >/dev/null || [[ -z "$(docker ps -q 2>/dev/null)" ]]; then
    echo 'MyProxy · Не нашёл работающую AmneziaWG. Установка остановлена. Откройте AmneziaVPN, установите AmneziaWG на этот сервер, подключитесь и повторите запуск.'
    exit 1
  fi
fi
IFS= read -r INITIAL
[[ "$INITIAL" =~ ^[0-9]{10}$ ]] || exit 1
PROD=/opt/myproxy-panel
CONF=/etc/myproxy-panel
test "$(python3 -c 'import ipaddress,sys;a=ipaddress.IPv4Address(sys.argv[1]);assert a.is_global;print(a)' "$IP")" = "$IP"
install_login() (
  # Keep the old login running until the new files and tests are ready.
  install -m 0644 web.py "$PROD/web.py.next"
  for part in html js css; do
    install -m 0644 "static/studio.$part" "$PROD/static/studio.$part.next"
  done
  if systemctl is-active --quiet myproxy-web; then
    systemctl stop myproxy-web
    trap 'systemctl start myproxy-web' EXIT
  fi
  printf '%s\n' "$INITIAL" | runuser -u myproxy -- env MP_IP="$IP" /usr/bin/python3 -B "$PROD/web.py.next" init "$@"
  mv -f "$PROD/web.py.next" "$PROD/web.py"
  for part in html js css; do
    mv -f "$PROD/static/studio.$part.next" "$PROD/static/studio.$part"
  done
  trap - EXIT
)
check_login() {
  for i in {1..25}; do
    if [[ "$(curl --max-time 2 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18787/private/admin.html || :)" = 401 ]]; then break; fi
    sleep 1
  done
  test "$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18787/private/admin.js)" = 401
}
if [[ "$MODE" == auth-update || "$MODE" == reset ]]; then
  test -s "$CONF/routes.json"
  test "$(cat "$CONF/gateway")" = "$IP"
  test -s "$PROD/web.py"
  /usr/bin/python3 -B tests/test_panel.py
  if [[ "$MODE" == reset ]]; then install_login --reset; else install_login; fi
  systemctl start myproxy-web
  check_login
  curl -fsS --noproxy '*' --resolve "$IP:443:127.0.0.1" "https://$IP/" | grep -q 'mpl-user'
  echo 'HTTPS-READY'
  exit
fi
[[ "$MODE" = install || "$MODE" = ports ]]
echo 'MyProxy · Ищу AmneziaWG и проверяю, можно ли установить сайт.'
/usr/bin/python3 -B ingress.py "$IP" "${3:-0}" "$MODE"
if [[ "$MODE" = ports ]]; then exit 0; fi
if [[ -s "$CONF/gateway" && "$(cat "$CONF/gateway")" != "$IP" ]]; then
  echo 'MyProxy · Этот вход зарегистрирован с другим IPv4. Используйте перенос через панель.'
  exit 1
fi
python3 - "$IP" <<'PY'
import subprocess,sys,json,ipaddress
addr=json.loads(subprocess.check_output(['ip','-j','-4','addr','show']))
if sys.argv[1] not in [a['local'] for dev in addr for a in dev['addr_info']]:raise SystemExit('Нет публичного IPv4 на входе')
print('IP addresses verified',sys.argv[1])
PY
test -c /dev/net/tun
ENABLE=/etc/nginx/sites-enabled/default
SITE=/etc/nginx/conf.d/myproxy-ip.conf
TEST=377b0aa5a327e1aa2fc8b2dc1a6f91cccfb582ab2e875d354b5d3bc450ab81ee
echo 'MyProxy · Подготавливаю компоненты сайта. Это может занять несколько минут.'
bash deps.sh || { echo 'MyProxy · Не удалось установить программы для сайта. Проверьте интернет на сервере, свободное место и порты 80 и 443.'; exit 1; }
/usr/bin/python3 -B fetch_tools.py .ingress.json || { echo 'MyProxy · Не удалось загрузить компоненты VPN. Проверьте доступ к Docker Hub и Alpine с сервера.'; exit 1; }
/usr/bin/python3 -B - <<'PY'
from pathlib import Path
import relay as R, network as N, reverse as P, json
N.use_ingress(json.loads(Path('.ingress.json').read_text()))
N.BASE=Path.cwd()
P.release()
pid,ns,paths,port=N.namespace()
N.read_peers()
if N.CONF.exists():
    N.guard_legacy(N.settings(),paths,port)
N.nft(N.classifier({}),ns,check=True)
N.nft(N.host_block(paths,port),check=True)
for name,digest in R.HASH.items():
    if R.hashof((Path('bin')/name).read_bytes())!=digest: raise SystemExit("Incorrect binary "+name)
PY
echo 'MyProxy · Проверяю подключение и защиту на тестовых данных.'
/usr/bin/python3 -B tests/test_panel.py
/usr/bin/python3 -B tests/test_ingress.py
unshare -n /usr/bin/python3 -B tests/test_net.py
chmod 0755 bin/awg bin/musl bin/amneziawg-go
unshare -mn --propagation private /usr/bin/python3 -B tests/test_pair.py
unshare -n sh -ec 'ip link set lo up; /usr/bin/python3 -B tests/test_ssh.py'
unshare -n /usr/bin/python3 -B tests/test_features.py
echo 'MyProxy · Проверяю сертификат для защищённого входа на сайт.'
bash tls.sh "$IP" || { echo 'MyProxy · Не удалось подготовить HTTPS. Проверьте, что адрес правильный и хостинг разрешает TCP 80 и 443. Если они открыты, проверьте сообщение службы сертификатов выше.'; exit 1; }
install -d -m 0755 "$PROD/bin" "$PROD/static"
for exe in awg musl amneziawg-go; do
  if ! cmp -s "bin/$exe" "$PROD/bin/$exe"; then
    install -m 0755 "bin/$exe" "$PROD/bin/$exe.next"
    mv -f "$PROD/bin/$exe.next" "$PROD/bin/$exe"
  fi
done
install -m 0644 repository.json "$PROD/"
install -m 0600 .ingress.json "$CONF/ingress.json.next"
mv -f "$CONF/ingress.json.next" "$CONF/ingress.json"
install -m 0644 static/admin.* "$PROD/static/"
for src in ./*.py; do
  if [[ "$src" != ./web.py ]]; then install -m 0644 "$src" "$PROD/"; fi
done
install -m 0644 myproxy-control.service myproxy-fresh.service mp-tunnel@.service /etc/systemd/system/
sed "s/@IP@/$IP/g" myproxy-web.service > /etc/systemd/system/myproxy-web.service
chmod 0644 /etc/systemd/system/myproxy-web.service
echo "$IP" > "$CONF/gateway"
cd "$PROD"
/usr/bin/python3 -B control.py init
if /usr/bin/python3 -B -c 'import network as n;quit(0 if "0" in n.settings()["nodes"] else 1)'; then
/usr/bin/python3 -B - <<'PY'
import network as N
st=N.settings()
pid,ns,paths,port=N.namespace()
N.guard_legacy(st,paths,port)
peers=N.read_peers()
if not (N.ROOT/'sync').exists() and st['rev']==1 and (not peers or any(v is None for v in N.assignments(st,peers).values())):
    raise SystemExit('Неопределённое правило у существующего клиента. Установка остановлена до применения маршрутов.')
N.nft(N.classifier(N.assignments(st,peers)),ns,check=True)
print('Existing client mappings verified:',len(peers))
PY
else
  /usr/bin/python3 -B - <<'PY'
import network as N
pid,ns,paths,port=N.namespace()
contents=N.host_block(paths,port)
N.nft(contents)
N.put(N.ROOT/'fresh.nft',contents)
PY
fi
cd - >/dev/null
systemctl daemon-reload
if [[ -s "$CONF/fresh.nft" ]]; then
  systemctl enable --now myproxy-fresh.service
fi
systemctl enable myproxy-control.service myproxy-web.service
systemctl restart myproxy-control.service
install_login
systemctl start myproxy-web
check_login
for i in {1..15}; do test -e "$CONF/sync" && break; sleep 1; done
test -e "$CONF/sync"
if [[ -L "$ENABLE" && "$(sha256sum "$ENABLE" | awk '{print $1}')" = "$TEST" ]]; then
  unlink "$ENABLE"
fi
{ cat "$PROD/http.inc"; sed "s/@IP@/$IP/g" nginx-ip.in; } > "$SITE.new"
chmod 0644 "$SITE.new"
if [[ -f "$SITE" ]]; then cp -p "$SITE" "$SITE.previous"; else cp "$PROD/http.inc" "$SITE.previous"; fi
mv -f "$SITE.new" "$SITE"
if ! nginx -t || ! systemctl reload nginx; then
  mv -f "$SITE.previous" "$SITE"
  echo 'MyProxy · Не удалось запустить сайт. Предыдущие настройки сайта возвращены. Проверьте, не заняты ли 80 и 443 другой программой.'
  exit 1
fi
unlink "$SITE.previous"
sleep 1
if ! curl -fsS --noproxy '*' --resolve "$IP:443:127.0.0.1" "https://$IP/" | grep -q 'mpl-entrance'; then
  echo 'MyProxy · На сервере не отвечает защищённый сайт. Проверьте TCP 443 и сертификат.'
  exit 1
fi
test "$(curl -s --noproxy '*' --resolve "$IP:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$IP/private/admin.html")" = 401
echo 'HTTPS-READY'
echo "MyProxy · На сервере сайт отвечает. Откройте https://$IP/ с телефона без VPN. Если страница не открывается, проверьте TCP 443 в кабинете хостинга. Для продления сертификата также оставьте открытым TCP 80."
