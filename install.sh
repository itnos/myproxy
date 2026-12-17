#!/bin/bash
# MyProxy v1.1.2. Only verified regular files are materialized.
set -euo pipefail
umask 077
if [[ ${1:-} != --check ]]; then export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; fi
export LC_ALL=C.UTF-8
if [[ ${1:-} != --check && ${1:-} != --reset-password && "$(id -u)" = 0 ]]; then
  if ! command -v docker >/dev/null || [[ -z "$(docker ps -q 2>/dev/null)" ]]; then
    echo 'MyProxy · На этом сервере не нашёл работающую AmneziaWG. Установка остановлена. Ничего не изменено.'
    echo 'Откройте приложение AmneziaVPN, установите AmneziaWG на этот сервер, подключитесь и повторите команду.'
    exit 1
  fi
fi
if [[ ${1:-} != --check ]]; then
  [[ "$(id -u)" = 0 ]] || { echo 'Войдите в консоль сервера как root и повторите команду.'; exit 1; }
  [[ "$(uname -s)" = Linux && "$(uname -m)" = x86_64 && -c /dev/net/tun && -d /run/systemd/system ]] || { echo 'Сервер не подходит. Нужен VPS с Debian 13 на Intel или AMD. Попросите хостинг проверить поддержку TUN и systemd.'; exit 1; }
  if ! command -v python3 >/dev/null || ! command -v curl >/dev/null || ! command -v ip >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    echo 'MyProxy · Устанавливаю недостающие программы для загрузки и проверки файлов.'
    if ! apt-get -qq update || ! apt-get -y --no-remove --no-install-recommends install python3 curl iproute2 ca-certificates; then
      echo 'Не удалось установить нужные программы. Проверьте доступ сервера к репозиториям Debian и повторите запуск.' >&2
      exit 1
    fi
  fi
  dir=$(mktemp -d /root/mp-install.XXXXXXXX)
else
  dir=$(mktemp -d)
fi
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.1.2'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "e21aee68f85a028cfc0b9c55e0a6f07a73920ff7d77448fad96f08dad7db86a2",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "16f62a17feeaea62bae6eedeef14d933a783bc3f9aa8b26c5b36aeb828495dd3",
  "exit_profile.py": "a4896826fe84242a8390623eb1c8fc99a857154a089ee06dc2cec5484decfaca",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "8c72768268a641d8ab4d0943abc80c667874f8a573996318d9f7bf7f4109c140",
  "install.sh": "30cd87a10af6e330062d55a79e10702ab1b517e39ef7ef1f11acbb000034e3c1",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "4ba1ccdc5862e6e15de3eeefd0c82ebc9a0493d5b03184c313be585e1a9d3f28",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "relay.py": "6f969eaf890b097c634b0ff60001a2d7c91e77ed6e4961d727816890b47a5e10",
  "repository.json": "f3ffdd52736b580e78afc1b0f9986dd35814687aae4c0a9a04ebed9d7d273534",
  "reverse.py": "dbeeeaa69c6341464ea94fbbebbe776300d6db36e04be41bed85ceea8a3db165",
  "reverse_exit.py": "b8890d6e8529363819be0666d6875c23b5dac24893273c0325d64ba9ccf0b8c1",
  "sshops.py": "ee3a913ea77b97f1b1f5ce0c9c81af446b174d478686bcc8cf45a126fa2ea0f7",
  "static/admin.html": "018919517cf79f08225eb06cbd77e55decd285489ea2eb13cf9098cbf4818aad",
  "static/admin.js": "0d83647ff39e3fbc530a84128a21b1e5db0b6616de5f1f0c0f316b1e7ee0e545",
  "static/studio.css": "398733a131275c2449966ffb92ac6c1fdfc97917785b5f41d9d238d10a9e50f2",
  "static/studio.html": "5a50fa854efee26a36c5de4137e9d990b5e3a5538465753e34f3768de2276975",
  "static/studio.js": "578914f1916222138b8e89feb8770c2428bf2ea546b23df717fbf705f573061f",
  "tests/test_features.py": "5c7a38938542c854d21bfa079fd5cd6da01d6d15293b9d4495bd8d76899ed727",
  "tests/test_ingress.py": "2c6d8aba0b8cbc76d28e59e2464530193004468d81a754adbf62715ab3fd62b7",
  "tests/test_net.py": "045db29920ba83c4ee6d7631b7d95b50ebb16039c9533e7784cb7b5b46016dab",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "d01d553c6e4f677092851f938c8bd158a5cf87956b53797b72b3fdc05e564628",
  "tests/test_reverse.py": "368c1d7df378d95179607937ef3e83fcde4b1d058247586183e697b15a869200",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_ssh.py": "7e5c7c5fc53484ac153ebc8b60cf88cf4985e08d2ba31841ab8c1e13c31c46b7",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "a5b8e8eff271d5b2f68098d3182a977716148d848e6883177d2f39fc35978b79",
  "web.py": "0e1ffe91f63b75e0c271a5ee3defc9ce84a78f8804c0801d8ff09db907eb98a3"
}
with tarfile.open('source.tar.gz','r:gz') as arc:
    for member in arc:
        parts=member.name.split('/',2)
        if len(parts)!=3 or parts[1]!='panel' or parts[2] not in files:continue
        name=parts[2]
        if not member.isfile() or not (0<member.size<=262144):raise SystemExit('Invalid object '+name)
        data=arc.extractfile(member).read()
        if hashlib.sha256(data).hexdigest()!=files.pop(name):raise SystemExit('Checksum error '+name)
        path=pathlib.Path(name)
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
if files:raise SystemExit('Missing files: '+str(list(files)))
print('PASS MyProxy v1.1.2 SHA-256')
PY
if [[ ${1:-} = --check ]]; then exit 0; fi
mode=install
if [[ ${1:-} = --check-network ]]; then mode=ports; shift; fi
if [[ ${1:-} = --reset-password ]]; then mode=reset; shift; fi
[[ "$#" -le 1 && -t 1 ]] || { echo 'Запустите в интерактивном терминале root.'; exit 1; }
ip=${1:-$(ip -j -4 route get 1.1.1.1 | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["prefsrc"])')}
initial=$(python3 -c 'import secrets;print(secrets.randbelow(9000000000)+1000000000)')
if [[ "$mode" = reset ]]; then
  read -r -p "Сбросить пароль для $ip? Введите RESET " answer </dev/tty
  [[ "$answer" = RESET ]] || exit 1
fi
vpn_port=0
while true; do
  rc=0
  printf '%s\n' "$initial" | bash install.sh "$ip" "$mode" "$vpn_port" 2>&1 | tee install.log | while IFS= read -r msg; do
    if [[ "$msg" = "MyProxy · "* ]]; then printf '%s\n' "$msg"; fi
  done || rc=$?
  if [[ $rc -ne 42 ]]; then break; fi
  read -r -p 'Порт VPN из списка или Enter для отмены ' vpn_port </dev/tty
  [[ "$vpn_port" =~ ^[1-9][0-9]{0,4}$ ]] || exit 1
done
if [[ $rc -ne 0 ]]; then
  if ! tail -1 install.log | grep -q '^MyProxy · '; then tail -8 install.log; fi
  echo 'Установка остановлена. После исправления повторите команду.'
fi
if grep -qx 'PASSWORD-READY' install.log; then
  printf '\nОткройте в браузере https://%s/ и нажмите на логотип «ОБЪЁМ».\nЛогин admin\nРазовый пароль %s\nСмените его при первом входе в течение 24 часов.\n' "$ip" "$initial" >/dev/tty
elif grep -qx 'ACCOUNT-PRESERVED' install.log; then
  echo "Откройте в браузере https://$ip/ и нажмите на логотип «ОБЪЁМ». Действующий пароль сохранён."
fi
unset initial
exit "$rc"
