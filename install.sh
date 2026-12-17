#!/bin/bash
# MyProxy v1.2.3. Only verified regular files are materialized.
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
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.2.3'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "7334a2ddb83a54583439322d439ada5a2d6f631f4d3acd01b65a5f14b19fc880",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "16f62a17feeaea62bae6eedeef14d933a783bc3f9aa8b26c5b36aeb828495dd3",
  "exit_profile.py": "a4896826fe84242a8390623eb1c8fc99a857154a089ee06dc2cec5484decfaca",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "8c72768268a641d8ab4d0943abc80c667874f8a573996318d9f7bf7f4109c140",
  "install.sh": "13b8330a42486fed6a0f69c0299b9e588bfd91ef245f26bac197ce9deaff2375",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-update.service": "a9bfeedc7ac93c2bff6622840680f66a798eb640f4ffd82e47d36658c74cb44f",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "8cff87a119952cba2a3b39bfef025c7b841f9cd75535d05049dc50eb6b9b39f0",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "relay.py": "6f969eaf890b097c634b0ff60001a2d7c91e77ed6e4961d727816890b47a5e10",
  "repository.json": "f43a5ecf8bf11025f4534f1d4ea9f3d57696ac5e23d983a4cc949e1e1069212d",
  "reverse.py": "dbeeeaa69c6341464ea94fbbebbe776300d6db36e04be41bed85ceea8a3db165",
  "reverse_exit.py": "b8890d6e8529363819be0666d6875c23b5dac24893273c0325d64ba9ccf0b8c1",
  "sshops.py": "ee3a913ea77b97f1b1f5ce0c9c81af446b174d478686bcc8cf45a126fa2ea0f7",
  "static/admin.html": "3db38f25953b6db2c1e9f8ff48a1409b259f5408070d0271d1065e931b2b2f6f",
  "static/admin.js": "59ac32bc44d1194da5c07f1463a0efcf0a3a28b114d55a18e56a88032b59a0d9",
  "static/studio.css": "bafeeb4d56e8ab15e477af3e2c4873f283831c8227c6e203c2b6905b0a3a92bc",
  "static/studio.html": "5a50fa854efee26a36c5de4137e9d990b5e3a5538465753e34f3768de2276975",
  "static/studio.js": "55c7c5e7da19246fb5f2d6ba5051edd423aed590ef2328d63ad4e1c910ee7d95",
  "tests/test_features.py": "5c7a38938542c854d21bfa079fd5cd6da01d6d15293b9d4495bd8d76899ed727",
  "tests/test_ingress.py": "6cd8119f6663679a1e40bf5da3a964999b016d368ff091f11ccbffb0fbbd7a3f",
  "tests/test_net.py": "045db29920ba83c4ee6d7631b7d95b50ebb16039c9533e7784cb7b5b46016dab",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "8cd84be7bf91e40622d6adb2e91ddfdd9bb7a609b2b7a99c54cd4ddcd8769ad5",
  "tests/test_reverse.py": "368c1d7df378d95179607937ef3e83fcde4b1d058247586183e697b15a869200",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_ssh.py": "7e5c7c5fc53484ac153ebc8b60cf88cf4985e08d2ba31841ab8c1e13c31c46b7",
  "tests/test_update.py": "cb3a82ff77b5c166dc5a50217d5585e6ebcfb1e0dc6e0f3e951e2b96a6c0cd18",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "a5b8e8eff271d5b2f68098d3182a977716148d848e6883177d2f39fc35978b79",
  "updater.py": "31f5bb349bc67932e78802d428b073f7e42fa278241b0ab35b545de4a74cdd8a",
  "web.py": "5ff08e4ff9c4fbc3b573644e9e9468174d2981f86b9288f23d3a8a8aeb6ef389"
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
print('PASS MyProxy v1.2.3 SHA-256')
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
