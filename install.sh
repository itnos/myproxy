#!/bin/bash
# MyProxy v1.6.27. Only verified regular files are materialized.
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
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.6.27'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "bc14638b401a77ed5d6b5063aeb78fb1ec56629e7ee88410650cc7adb315b71d",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "6f8feaa4fe747f49119b16e4d7a48392d2843ff6b56c57c3449c53ad116263ea",
  "exit_profile.py": "ca9ee681aa2749def1ce938551a00a46227c37d7dbdaf3b026f38ba155076652",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "a42ebf0b8b7194fd76d469fa987fb565e6885777f3b546ae88346892cd97af64",
  "install.sh": "eba2e6bf4eff8cfc16fdfaf7dd56271837835697dabec2a8362bd981dff2cf17",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-update.service": "a9bfeedc7ac93c2bff6622840680f66a798eb640f4ffd82e47d36658c74cb44f",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "bfde81a348150a15fa959c81d13cc2677c636b91dd93a7e9e218bd6ce6680051",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "progress.sh": "56986bdf59fe1620cc3944fd3db9b814810017005fc6bc58153a0eef7c64488d",
  "relay.py": "6f969eaf890b097c634b0ff60001a2d7c91e77ed6e4961d727816890b47a5e10",
  "repository.json": "3e5495d92288ac831934781632a0f75d1a23d5bfae89e85f6adbe9eead01f394",
  "reverse.py": "22cc66979240d5429eaf415a5b8b8ce98c23d572a7a4a5769de78be07fff5068",
  "reverse_exit.py": "45b821b639afc82bb92606d066c1f5d8fb5f9cb3dbe44556c8c4d0685c77fbf1",
  "sshops.py": "96552b7d609538b86bce69a44959e50b3bb2d767cf856effc884ef7a905ef483",
  "static/admin.html": "438ff6f5864fd8b2b2b501cc70740571891a8f8adde51859ce7cde82e87a86ef",
  "static/admin.js": "d8a55c1161b7e99ecf1fd3f5bfafc6d2ad1e2680df81a4997d13e08c0526949e",
  "static/studio.css": "98108066a8135d8fdddb71ba8d0675fc22c98b99ef4ae0a0768de97e22a01d00",
  "static/studio.html": "5a50fa854efee26a36c5de4137e9d990b5e3a5538465753e34f3768de2276975",
  "static/studio.js": "86b9d6475407e30b9f1e43ae5f7d6413c0673a87ac8e32b911c2b93452f8f452",
  "tests/panel_https.py": "c68e90cd69df99834f473dcfe87359ae80650ea81dca374fb0154f9304ff1eb3",
  "tests/test_client_link.py": "b1a397fac54452bd512b6f5854f9ff93cee5193f460c89aa3b7b7c54a650d5fd",
  "tests/test_clients.py": "2b4219178860da944a0fa418ad780dff0b99402f8f416ed235a31db35ac6c3d3",
  "tests/test_dns.py": "5ccf28837690a342cddd27d696ada9964e73dcadf078958a83b66603ada09359",
  "tests/test_dns_xray_net.py": "c31f5e79313f762bc1a44d62efd8f514f46b7c6dfd1ee7617567c901dbf9b155",
  "tests/test_domains.py": "a6a93cf375a0ab2f9d487689985ad3ed84235eb6a0230ea8c21e05ec03b056d6",
  "tests/test_domains_net.py": "404e8a9d224cfd1d37148c98abf78ed4d7c116e66f1bece5c1c17a3dfdf853cd",
  "tests/test_ech.py": "b9398eab4843cad831ee16ea8b6e50bde31b52cfdb7a510c0f8a7309db6702bf",
  "tests/test_exit_recovery.py": "f3dca0c1d1c371cfd67e694a0a1ce8dd50ccbf9ec02959a49abbf15c96da02e1",
  "tests/test_exits.py": "c5fbfbc88aa1284a4a4bfb88631d246d966d1ada75630379742e0d4d5bee8b12",
  "tests/test_failover.py": "d0b6195a2d3009c8307fed7a66c2f1328deeae016e29fab55c670789459f15d5",
  "tests/test_features.py": "e5fe5b3b992d832766f10178aceda0b4f72cc402ecd65841acab386b7e74e462",
  "tests/test_ingress.py": "d5c8c6e505d00ba9db3db7ccd08dcf5ce116af77b04c3a361950c6957128be98",
  "tests/test_ipv6.py": "5a6010a6ceaee67bfb8763c4569a8ba33deeca1a0e676e603f154a2ed4bb0909",
  "tests/test_keenetic.py": "ff085522dde05c00853bcc1a84f2b13941ea2c70913c4932ba5fef56054def35",
  "tests/test_keenetic_sync.py": "b9db8a74a8c97db6980034d1f222b223bbb7699b8d19f490704c54905fd65044",
  "tests/test_net.py": "7902e705eb67fe162f7418ecdaa4980b631504705960e4e9610aaba47dfa3a04",
  "tests/test_outbound_awg_net.py": "eacf8749bd42ef616517f4524cd0221640cf61166e8b7b42e9c55c2781fdf7c1",
  "tests/test_outbound_backup.py": "3dc599fe166f756f6114212e97eac253ed641f77511296fa74b2e87da4927296",
  "tests/test_outbound_import.py": "410a6cdc84c3f3645b4cc31330bbf4630730278a86b01883ac68130d8add30d0",
  "tests/test_outbound_xray_net.py": "56e0bb80914544fc63c0cfd473ec9b41770521a73275ca3b894001deb9b7f913",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "21af78c5f2dff0d3a38e786a17dd90ea621e13b211968d2db9216cac751c935e",
  "tests/test_public_security.py": "3c3b5f42d7130bbd4e62b0633c51ed6227348e345c0dc402dd4950e9b3068c31",
  "tests/test_reverse.py": "368c1d7df378d95179607937ef3e83fcde4b1d058247586183e697b15a869200",
  "tests/test_settings.py": "c459e676c03fa6ee983e7239136b63275e5640fa145d7a80c4d65a5f5db9e32a",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_ssh.py": "31280e6f22c75638ac4821825272eadd177706cc00eda762d20d119177c95c19",
  "tests/test_traffic.py": "d85e97be7ead58345b5bb56e56a434a1a3a1d57250d69c2d514c6e87897b34be",
  "tests/test_update.py": "ef8f6a89e3959ab7828d644d044d19512604b6ba2bd5d9251b91826f7033643c",
  "tests/test_watchdog.py": "63c70628ebf09b393adb30022984a8b947a5c847b9ffb7ec766f89811fe6f69f",
  "tests/test_xray.py": "65a57349512e16ba95b30c8006f441e6a2208118c78b77c17ea2245a1274a74f",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "defe0fba782543efe09b1288cae044b62e1595deb620019fa67bd06b067b810e",
  "updater.py": "3f97c8613c4c58dfbb97fe7929e5328b5e536e46abe5f9440ddb5f92f8a8e504",
  "web.py": "c195758da20a95f257a6dc8decb988eebdb0100047498757e70f599f30ce6c3e"
}
with tarfile.open('source.tar.gz','r:gz') as arc:
    for member in arc:
        parts=member.name.split('/',2)
        if len(parts)!=3 or parts[1]!='panel' or parts[2] not in files:continue
        name=parts[2]
        if not member.isfile() or not (0<member.size<=1024*1024):raise SystemExit('Invalid object '+name)
        data=arc.extractfile(member).read()
        if hashlib.sha256(data).hexdigest()!=files.pop(name):raise SystemExit('Checksum error '+name)
        path=pathlib.Path(name)
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
if files:raise SystemExit('Missing files: '+str(list(files)))
print('PASS MyProxy v1.6.27 SHA-256')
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
