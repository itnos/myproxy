#!/bin/bash
# MyProxy v1.3.0. Only verified regular files are materialized.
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
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.3.0'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "454243c42a74cd8b9969bdffc2c4306019182470c03d43f9b74d3eea419e328e",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "16f62a17feeaea62bae6eedeef14d933a783bc3f9aa8b26c5b36aeb828495dd3",
  "exit_profile.py": "a4896826fe84242a8390623eb1c8fc99a857154a089ee06dc2cec5484decfaca",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "f8904c43bcd50c9b1972142b43773f0d96a690721658f65feae47264fd02584b",
  "install.sh": "9d320580d5a758ea3e6b3230fd5af9af2c087c0729776ecccb91ea2abad3cf54",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-update.service": "a9bfeedc7ac93c2bff6622840680f66a798eb640f4ffd82e47d36658c74cb44f",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "3e9d0e1f3ffdd7b2b287d2df896b34b50adba599177dc4713cd17c2a0a46ac95",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "relay.py": "6f969eaf890b097c634b0ff60001a2d7c91e77ed6e4961d727816890b47a5e10",
  "repository.json": "d978167feb095c957784e8116f6e301e6dec5a3c76c971a538a06f6805cf4baa",
  "reverse.py": "dbeeeaa69c6341464ea94fbbebbe776300d6db36e04be41bed85ceea8a3db165",
  "reverse_exit.py": "b8890d6e8529363819be0666d6875c23b5dac24893273c0325d64ba9ccf0b8c1",
  "sshops.py": "ee3a913ea77b97f1b1f5ce0c9c81af446b174d478686bcc8cf45a126fa2ea0f7",
  "static/admin.html": "3b2299acc508812935fdadf0a8a0a0e4066361f4d2f4958952f187096739a3a3",
  "static/admin.js": "98be0a2908bd027c75c9ebc038dcd34b09859248980e8bcfd21c58c3504eddde",
  "static/studio.css": "a33f4cb7f71d6de940c6606d221bd424dc5af04a039749c0987cfe94df9fbcc6",
  "static/studio.html": "5a50fa854efee26a36c5de4137e9d990b5e3a5538465753e34f3768de2276975",
  "static/studio.js": "55c7c5e7da19246fb5f2d6ba5051edd423aed590ef2328d63ad4e1c910ee7d95",
  "tests/test_client_link.py": "b1a397fac54452bd512b6f5854f9ff93cee5193f460c89aa3b7b7c54a650d5fd",
  "tests/test_clients.py": "4a1b8ad0162ee8aa9f3bb0cb464f4ae51ed33adab93320f49385867049bf1a17",
  "tests/test_features.py": "fc2644d633f7b76e972958769e76f7f074ee017c68b25c1c0e830f0f74c4024b",
  "tests/test_ingress.py": "6cd8119f6663679a1e40bf5da3a964999b016d368ff091f11ccbffb0fbbd7a3f",
  "tests/test_net.py": "9e12af8b85f9a366246182d1c6c6f3984726b7f1dc0025f8a1e7fed1ee7d3069",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "ff200a55e45fde897a7ab742e9456828506e8039ef7f48ecdf6b762d032ab878",
  "tests/test_reverse.py": "368c1d7df378d95179607937ef3e83fcde4b1d058247586183e697b15a869200",
  "tests/test_settings.py": "fd592c79f26a1c4dfe1b0ec03e4962e675cd0a8165dbc35067329536b58052c7",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_ssh.py": "7e5c7c5fc53484ac153ebc8b60cf88cf4985e08d2ba31841ab8c1e13c31c46b7",
  "tests/test_update.py": "cb3a82ff77b5c166dc5a50217d5585e6ebcfb1e0dc6e0f3e951e2b96a6c0cd18",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "0828166b0e867cbaed1c865ea5c0f13e789e96fdb9b8504b9ea1a8e22156f8c1",
  "updater.py": "31f5bb349bc67932e78802d428b073f7e42fa278241b0ab35b545de4a74cdd8a",
  "web.py": "4c83845b9ab8950efac33fb00f9215b756611f53cee55f771c8bb4deff9740df"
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
print('PASS MyProxy v1.3.0 SHA-256')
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
