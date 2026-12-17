#!/bin/bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
umask 022
cd "$(dirname "$0")"
source ./progress.sh
trap 'mp_stop_timer' EXIT
test "$(id -u)" = 0
test "$(uname -m)" = x86_64
exec 9>/run/myproxy-install.lock
flock -n 9 || { echo 'MyProxy · На сервере уже идёт установка или обновление. Дождитесь завершения и повторите команду.'; exit 1; }
IP=$1
MODE=$2
if [[ "$MODE" = install || "$MODE" = ports ]]; then
  if [[ "$MODE" = ports ]]; then
    mp_stage 'Проверяю AmneziaWG и доступность портов'
  else
    mp_stage '1/9 · Проверяю AmneziaWG и место для сайта'
  fi
  if ! command -v docker >/dev/null || [[ -z "$(timeout -k 2 10 docker ps -q 2>/dev/null)" ]]; then
    echo 'MyProxy · Не нашёл работающую AmneziaWG. Установка остановлена. Откройте AmneziaVPN, установите AmneziaWG на этот сервер, подключитесь и повторите запуск.'
    exit 1
  fi
fi
unset INITIAL
IFS= read -r INITIAL
if [[ "$MODE" = reset ]]; then
  mp_stage '1/3 · Проверяю установленную панель'
  if ((${#INITIAL} < 15 || ${#INITIAL} > 192)) || [[ ! "$INITIAL" =~ [^[:space:]] ]]; then
    echo 'MyProxy · Пароль не изменён. Введите от 15 до 192 символов.'
    exit 1
  fi
else
  [[ "$INITIAL" =~ ^[0-9]{10}$ ]] || exit 1
fi
PROD=/opt/myproxy-panel
CONF=/etc/myproxy-panel
test "$(python3 -c 'import ipaddress,sys;a=ipaddress.IPv4Address(sys.argv[1]);assert a.is_global;print(a)' "$IP")" = "$IP"
web_service() {
  local seconds=30
  if [[ "$1" = stop ]]; then seconds=100; fi
  timeout -k 5 "$seconds" systemctl "$1" myproxy-web || {
    echo 'MyProxy · Служба сайта не выполнила команду вовремя или вернула ошибку. Проверьте её состояние командой systemctl status myproxy-web --no-pager.'
    return 1
  }
}
install_login() (
  # Keep the old login running until the new files and tests are ready.
  # Gunicorn 25.1+ starts a control thread before forking. MyProxy does not
  # use its socket and the service sandbox deliberately protects $HOME.
  local config="$PROD/gunicorn.conf.py"
  if [[ ! -e "$config" && ! -L "$config" ]] && timeout -k 2 10 /usr/bin/gunicorn --help 2>/dev/null | grep -F -- '--no-control-socket' >/dev/null; then
    (set -C; printf 'control_socket_disable = True\n' > "$config")
  fi
  install -m 0644 web.py "$PROD/web.py.next"
  if [[ "$MODE" != reset ]]; then
    for part in html js css; do
      install -m 0644 "static/studio.$part" "$PROD/static/studio.$part.next"
    done
  fi
  # Stop the old worker before changing credentials to invalidate all sessions.
  if [[ -s "$PROD/web.py" ]]; then
    trap 'timeout -k 2 10 systemctl start --no-block myproxy-web || :' EXIT
    echo 'MyProxy · Жду остановки веб-службы. Если она зависла, это может занять до 100 секунд.'
    web_service stop
  fi
  local action=init
  if [[ "$MODE" = reset ]]; then action=set-password; fi
  printf '%s\n' "$INITIAL" | timeout -k 5 30 runuser -u myproxy -- env MP_IP="$IP" /usr/bin/python3 -B "$PROD/web.py.next" "$action" || {
    echo 'MyProxy · Не удалось подтвердить запись пароля за 30 секунд. Проверьте доступность службы и свободное место на диске.'
    exit 1
  }
  if [[ "$MODE" = reset ]]; then
    # Use the verified password writer, keeping the installed version intact.
    unlink "$PROD/web.py.next"
  else
    mv -f "$PROD/web.py.next" "$PROD/web.py"
    for part in html js css; do
      mv -f "$PROD/static/studio.$part.next" "$PROD/static/studio.$part"
    done
  fi
  trap - EXIT
)
check_login() {
  for i in {1..12}; do
    if [[ "$(curl --max-time 2 -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18787/private/admin.html || :)" = 401 ]]; then break; fi
    sleep 1
  done
  test "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:18787/private/admin.js)" = 401 || {
    echo 'MyProxy · Служба сайта не ответила как ожидалось. Проверьте её командой systemctl status myproxy-web --no-pager.'
    return 1
  }
}
if [[ "$MODE" == auth-update || "$MODE" == reset ]]; then
  if [[ "$MODE" != reset ]]; then mp_stage '1/3 · Проверяю установленную панель'; fi
  if [[ ! -s "$CONF/routes.json" || ! -s "$PROD/web.py" || ! -s "$CONF/gateway" || "$(cat "$CONF/gateway")" != "$IP" ]]; then
    echo 'MyProxy · Не нашёл установленную панель для этого IP. Проверьте адрес или завершите обычную установку.'
    exit 1
  fi
  if [[ "$MODE" = reset ]]; then
    mp_stage '2/3 · Останавливаю сайт и сохраняю новый пароль admin'
  else
    /usr/bin/python3 -B tests/test_panel.py
    mp_stage '2/3 · Подготавливаю вход в панель'
  fi
  install_login
  mp_stage '3/3 · Запускаю панель и проверяю защищённое соединение'
  web_service start
  check_login
  curl -fsS --max-time 15 --noproxy '*' --resolve "$IP:443:127.0.0.1" "https://$IP/" | grep -q 'mpl-user'
  mp_done 'Проверка входа завершена'
  echo 'HTTPS-READY'
  exit
fi
[[ "$MODE" = install || "$MODE" = ports ]]
/usr/bin/python3 -B ingress.py "$IP" "${3:-0}" "$MODE"
if [[ "$MODE" = ports ]]; then mp_done 'Проверка завершена'; exit 0; fi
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
mp_stage '2/9 · Устанавливаю программы для сайта и сертификата'
bash deps.sh || { echo 'MyProxy · Не удалось установить программы для сайта. Проверьте интернет на сервере, свободное место и порты 80 и 443.'; exit 1; }
mp_stage '3/9 · Загружаю и проверяю компоненты VPN'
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
mp_stage '4/9 · Проверяю подключение и защиту на тестовых данных'
/usr/bin/python3 -B tests/test_panel.py
/usr/bin/python3 -B tests/test_ingress.py
/usr/bin/python3 -B tests/test_update.py
/usr/bin/python3 -B tests/test_settings.py
/usr/bin/python3 -B tests/test_xray.py
/usr/bin/python3 -B tests/test_clients.py
unshare -n /usr/bin/python3 -B tests/test_net.py
chmod 0755 bin/awg bin/musl bin/amneziawg-go
unshare -mn --propagation private /usr/bin/python3 -B tests/test_pair.py
unshare -n sh -ec 'ip link set lo up; /usr/bin/python3 -B tests/test_ssh.py'
unshare -n /usr/bin/python3 -B tests/test_features.py
mp_stage '5/9 · Получаю или проверяю сертификат HTTPS'
bash tls.sh "$IP" || { echo 'MyProxy · Не удалось подготовить HTTPS. Проверьте, что адрес правильный и хостинг разрешает TCP 80 и 443. Если они открыты, проверьте сообщение службы сертификатов выше.'; exit 1; }
mp_stage '6/9 · Устанавливаю файлы панели и проверяю маршруты'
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
install -m 0644 myproxy-control.service myproxy-fresh.service myproxy-update.service mp-tunnel@.service /etc/systemd/system/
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
mp_stage '7/9 · Запускаю управление маршрутами'
systemctl daemon-reload
if [[ -s "$CONF/fresh.nft" ]]; then
  systemctl enable --now myproxy-fresh.service
fi
systemctl enable myproxy-control.service myproxy-web.service
systemctl restart myproxy-control.service
mp_stage '8/9 · Подготавливаю вход в панель'
install_login
mp_stage '9/9 · Запускаю панель и проверяю сайт по HTTPS'
web_service start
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
if ! curl -fsS --max-time 15 --noproxy '*' --resolve "$IP:443:127.0.0.1" "https://$IP/" | grep -q 'mpl-entrance'; then
  echo 'MyProxy · На сервере не отвечает защищённый сайт. Проверьте TCP 443 и сертификат.'
  exit 1
fi
test "$(curl -s --max-time 15 --noproxy '*' --resolve "$IP:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$IP/private/admin.html")" = 401
if grep -q '"xray":' "$CONF/routes.json"; then
  /usr/bin/python3 -B "$PROD/ingress.py" --xray-sync
fi
mp_done 'Установка завершена'
echo 'HTTPS-READY'
