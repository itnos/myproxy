#!/bin/bash
# MyProxy v1.4.4. Only verified regular files are materialized.
set -euo pipefail
umask 077
if [[ ${1:-} != --check ]]; then export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; fi
export LC_ALL=C.UTF-8
# Sourced by the server installer and embedded in both download scripts.
# A private pipe wakes the timer between stages. It never reads the password,
# inherits the installation lock or needs a separate sleep process.
mp_timing=
mp_started=$SECONDS
mp_stop_timer() {
  if [[ -n "$mp_timing" ]]; then
    (printf '\n' >&8) 2>/dev/null || :
    exec 8>&-
    mp_timing=
  fi
}
mp_stage() {
  mp_stop_timer
  local label=$1 owner=${BASHPID:-$$} since=$SECONDS
  printf 'MyProxy · %s\n' "$label"
  exec 8> >(
    trap - EXIT
    exec 9>&-
    while kill -0 "$owner" 2>/dev/null; do
      tick=$SECONDS
      if IFS= read -r -t 10; then break; fi
      # End of input also stops the timer if the installer exits early.
      if ((SECONDS-tick < 10)); then break; fi
      elapsed=$((SECONDS-since))
      printf 'MyProxy · %s · прошло %02d:%02d\n' "$label" "$((elapsed/60))" "$((elapsed%60))"
    done
  )
  mp_timing=1
}
mp_done() {
  mp_stop_timer
  local elapsed=$((SECONDS-mp_started))
  printf 'MyProxy · %s за %02d:%02d\n' "$1" "$((elapsed/60))" "$((elapsed%60))"
}
trap 'mp_stop_timer' EXIT
if [[ ${1:-} != --check && ${1:-} != --reset-password && "$(id -u)" = 0 ]]; then
  containers=
  if command -v docker >/dev/null && ! containers=$(timeout -k 2 10 docker ps -q 2>/dev/null); then
    echo 'MyProxy · Не удалось получить ответ от Docker за 10 секунд. Проверьте его состояние командой systemctl status docker --no-pager.'
    exit 1
  fi
  if [[ -z "$containers" ]]; then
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
    mp_stage 'Устанавливаю программы для загрузки и проверки файлов'
    if ! apt-get -qq update || ! apt-get -y --no-remove --no-install-recommends install python3 curl iproute2 ca-certificates; then
      echo 'Не удалось установить нужные программы. Проверьте доступ сервера к репозиториям Debian и повторите запуск.' >&2
      exit 1
    fi
  fi
  dir=$(mktemp -d /root/mp-install.XXXXXXXX)
else
  dir=$(mktemp -d)
fi
trap 'mp_stop_timer; rm -rf -- "$dir"' EXIT
cd "$dir"
mp_stage 'Загружаю файлы MyProxy с GitHub и проверяю их целостность'
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.4.4'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "28e95131d170d74cad1fdd4680e7bdc0f2669ed75d13336a62a93e2c6924c503",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "16f62a17feeaea62bae6eedeef14d933a783bc3f9aa8b26c5b36aeb828495dd3",
  "exit_profile.py": "a4896826fe84242a8390623eb1c8fc99a857154a089ee06dc2cec5484decfaca",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "6aa467e4eebe9428a837a212d4b50a1e119fa50f0523a36816d375d6dfc3ed8b",
  "install.sh": "cd7d2aaa379ef8aa93e9ab3562fd5a67c3ff7569e0af734ee1ec61ec4f2db534",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-update.service": "a9bfeedc7ac93c2bff6622840680f66a798eb640f4ffd82e47d36658c74cb44f",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "c4229ca0e6451f0b67227bc46ff005c00966c29dcd041c418c1eb1a3cfab5183",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "progress.sh": "56986bdf59fe1620cc3944fd3db9b814810017005fc6bc58153a0eef7c64488d",
  "relay.py": "6f969eaf890b097c634b0ff60001a2d7c91e77ed6e4961d727816890b47a5e10",
  "repository.json": "1d09e6dcdd67c58673bc7aa4ef2fb5c122270bb6881b6ee6f48f99ec1a2febaf",
  "reverse.py": "dbeeeaa69c6341464ea94fbbebbe776300d6db36e04be41bed85ceea8a3db165",
  "reverse_exit.py": "b8890d6e8529363819be0666d6875c23b5dac24893273c0325d64ba9ccf0b8c1",
  "sshops.py": "ee3a913ea77b97f1b1f5ce0c9c81af446b174d478686bcc8cf45a126fa2ea0f7",
  "static/admin.html": "d36f8b8c98aa61c88c2e43a6e21892338b6f39c36cbd6fc841f230b2238b82cc",
  "static/admin.js": "0f12f3e938bb0bbae628c770b66dfbd4647298a71757bbbea5985f4fc402af69",
  "static/studio.css": "c6c9298ce70712ac0f0c57e68205a180d2ff1f91144b89ee1bda73b4cf161718",
  "static/studio.html": "5a50fa854efee26a36c5de4137e9d990b5e3a5538465753e34f3768de2276975",
  "static/studio.js": "0524d79a9da6123bad8a94ec81e1c76cde9b46329c5dac774283d1d12db1e7c2",
  "tests/test_client_link.py": "b1a397fac54452bd512b6f5854f9ff93cee5193f460c89aa3b7b7c54a650d5fd",
  "tests/test_clients.py": "4d6e6fec48e7a86a1f79cbfa3a635dfdda6e3f854e7ef37e237b9de002ceb810",
  "tests/test_domains.py": "b6b3d532954d92b19bf124707f724f2d2454a3a6e102c0d57e990f7a569fc577",
  "tests/test_domains_net.py": "bee57d2dce6a7d049a4f39a18ddc7aa9f920e58105d9f1df6f484ea7f28aa935",
  "tests/test_features.py": "fc2644d633f7b76e972958769e76f7f074ee017c68b25c1c0e830f0f74c4024b",
  "tests/test_ingress.py": "6cd8119f6663679a1e40bf5da3a964999b016d368ff091f11ccbffb0fbbd7a3f",
  "tests/test_net.py": "9e12af8b85f9a366246182d1c6c6f3984726b7f1dc0025f8a1e7fed1ee7d3069",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "47f16b830635e40f76355cdc6a1b547d6b8c42d2f9e0a7a5ab019a0208528126",
  "tests/test_reverse.py": "368c1d7df378d95179607937ef3e83fcde4b1d058247586183e697b15a869200",
  "tests/test_settings.py": "fd592c79f26a1c4dfe1b0ec03e4962e675cd0a8165dbc35067329536b58052c7",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_ssh.py": "7e5c7c5fc53484ac153ebc8b60cf88cf4985e08d2ba31841ab8c1e13c31c46b7",
  "tests/test_update.py": "cb3a82ff77b5c166dc5a50217d5585e6ebcfb1e0dc6e0f3e951e2b96a6c0cd18",
  "tests/test_watchdog.py": "63c70628ebf09b393adb30022984a8b947a5c847b9ffb7ec766f89811fe6f69f",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "a32e6d9baab2cfc1814acb6fd7b0b88878030d2b95b9435c7504eb7e57495ae3",
  "updater.py": "31f5bb349bc67932e78802d428b073f7e42fa278241b0ab35b545de4a74cdd8a",
  "web.py": "f1d747a19f8763834964726c0924723c6efd310251c16598d6dd71ba7ac0ae14"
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
print('PASS MyProxy v1.4.4 SHA-256')
PY
mp_stop_timer
if [[ ${1:-} = --check ]]; then exit 0; fi
mode=install
if [[ ${1:-} = --check-network ]]; then mode=ports; shift; fi
if [[ ${1:-} = --reset-password ]]; then mode=reset; shift; fi
[[ "$#" -le 1 && -t 1 ]] || { echo 'Запустите в интерактивном терминале root.'; exit 1; }
ip=${1:-$(ip -j -4 route get 1.1.1.1 | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["prefsrc"])')}
unset initial confirm
if [[ "$mode" = reset ]]; then
  initial=$(python3 -IB - "$ip" <<'PY'
import getpass,sys,warnings
def info(text):print(text,file=sys.stderr,flush=True)
def new_password(ip):
    info(f'Новый пароль для admin на {ip} заменит прежний. При вводе символы не видны.')
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        try:
            while True:
                pw=getpass.getpass('Новый пароль (от 15 до 192 символов) ')
                if not pw: raise SystemExit('Отменено. Пароль не изменён.')
                if not 15<=len(pw)<=192 or not pw.strip() or any(c in pw for c in '\r\n\0'):
                    info('Введите от 15 до 192 символов. Пароль не может состоять из одних пробелов.')
                    continue
                if pw==getpass.getpass('Повторите новый пароль '):return pw
                info('Пароли не совпадают. Попробуйте ещё раз.')
        except (EOFError,KeyboardInterrupt,getpass.GetPassWarning):
            raise SystemExit('Пароль не изменён. Для скрытого ввода используйте Терминал.')
print(new_password(sys.argv[1]))
PY
  )
else
  initial=$(python3 -c 'import secrets;print(secrets.randbelow(9000000000)+1000000000)')
fi
vpn_port=0
while true; do
  rc=0
  printf '%s\n' "$initial" | bash install.sh "$ip" "$mode" "$vpn_port" 2>&1 | tee install.log | while IFS= read -r msg; do
    if [[ "$msg" = PASSWORD-READY && "$mode" != reset ]]; then
      printf '\nЛогин admin\nВременный пароль %s\nСохраните его сейчас. Действует только последний выданный пароль. Войдите в течение 24 часов и задайте свой пароль.\n\n' "$initial" >/dev/tty || exit 1
    elif [[ "$msg" = PASSWORD-CHANGED ]]; then
      echo 'Пароль admin изменён. Дождитесь проверки сайта.'
    elif [[ "$msg" = "MyProxy · "* ]]; then
      printf '%s\n' "$msg"
    fi
  done || rc=$?
  if [[ $rc -ne 42 ]]; then break; fi
  read -r -p 'Порт VPN из списка или Enter для отмены ' vpn_port </dev/tty
  [[ "$vpn_port" =~ ^[1-9][0-9]{0,4}$ ]] || exit 1
done
if [[ $rc -ne 0 ]]; then
  if ! tail -1 install.log | grep -q '^MyProxy · '; then tail -8 install.log; fi
  if [[ "$mode" = reset ]]; then
    if grep -qx 'PASSWORD-CHANGED' install.log; then
      echo 'Новый пароль сохранён, но сайт не прошёл проверку. Проверьте, запущена ли служба myproxy-web.'
    else
      echo 'Не удалось подтвердить смену пароля. После исправления повторите команду.'
    fi
  else
    echo 'Установка остановлена. После исправления повторите команду.'
  fi
  if grep -qx 'PASSWORD-READY' install.log; then echo 'Если вы ещё не задали свой пароль, при следующей установке получите новый временный.'; fi
elif [[ "$mode" != ports ]]; then
  if [[ "$mode" = reset ]] && grep -qx 'PASSWORD-CHANGED' install.log; then
    echo 'Войдите с новым паролем. Менять его ещё раз не нужно.'
  elif grep -qx 'ACCOUNT-PRESERVED' install.log; then
    echo 'Вы уже задали свой пароль. Он сохранён.'
  elif grep -qx 'PASSWORD-READY' install.log; then
    echo 'Временный пароль показан выше. Если вы его пропустили, повторите установку до смены пароля.'
  else
    echo 'Не удалось подтвердить состояние входа. Повторите установку.'
    exit 1
  fi
  echo "Откройте https://$ip/#login и войдите как admin."
fi
unset initial
exit "$rc"
