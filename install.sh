#!/bin/bash
# MyProxy v1.7.11. Only verified regular files are materialized.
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
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.7.11'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "1de82fd05d196a81fcaf10ea65ad7bf1842c457bff11767f03b5b45f838af345",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "ebce267ff46599ba3cd97a972bde5c22b7f317fab8b974ccb6e772e911724fde",
  "exit_profile.py": "75ec3adf723ff54f3a4cedf64613f2dd57f4a10bca7dc599ea4ec7de8adf8301",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "e8e51871d5a663159dd9e373cc7521bf2b61e1d32e172edc42e6c0983ab1da8a",
  "install.sh": "eba2e6bf4eff8cfc16fdfaf7dd56271837835697dabec2a8362bd981dff2cf17",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-update.service": "a9bfeedc7ac93c2bff6622840680f66a798eb640f4ffd82e47d36658c74cb44f",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "95f8124136a5ddda631ae6231f48b4f9c76ba6e8bd08cce2cfdd8c689cd2e0ac",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "progress.sh": "56986bdf59fe1620cc3944fd3db9b814810017005fc6bc58153a0eef7c64488d",
  "relay.py": "ce189a4fa09fb789b5ce530b5c959d82cd3fcca3aa299c90bd10cecad20f0bba",
  "repository.json": "7f581bd6d9d1d00516711082350d32ded3e17274b78ce4252201aa4740002424",
  "reverse.py": "af768c145413e9a7d5fcf9fef52d291b8315f7913f59108d42744a782815da2e",
  "reverse_exit.py": "bc76d2cb6467ae639e775a90f984a406b7f220199641ed0e485a1923bb080f89",
  "sshops.py": "39983c627f074793755f615ff72e78b8679b295ac2d8c95a6d54a0dae6eaaef8",
  "static/admin.html": "e8e508ffb5a72157ae15a196164d2eb93067a3c27d5dab49bb14f1f3043fe6dc",
  "static/admin.js": "8019fefa828caeec28918f64f47391b0a42b66edbc8e14987f64a6ff2c43899c",
  "static/studio.css": "3fdaa3a137d348b07d391989ec9f9ead3a2a9a65f7dc9246300302054edc5c8e",
  "static/studio.html": "b3f55977387a6ccaa7a36b8a03a42d1f935192d677bc0cf996e34b37d7d43d7e",
  "static/studio.js": "283186cb9997e4ef119cb5c950bba6eb9a7f4b7d30b972f3f02248cbdf5d1c8c",
  "tests/panel_https.py": "c68e90cd69df99834f473dcfe87359ae80650ea81dca374fb0154f9304ff1eb3",
  "tests/test_client_link.py": "b1a397fac54452bd512b6f5854f9ff93cee5193f460c89aa3b7b7c54a650d5fd",
  "tests/test_clients.py": "4be38e7360c3b934d2929dc1d053ffb23ab5c2f7cef5178c9e652eca3357a116",
  "tests/test_dns.py": "5ccf28837690a342cddd27d696ada9964e73dcadf078958a83b66603ada09359",
  "tests/test_dns_xray_net.py": "f3201b721c3eba6fb1c00e21baa70ec3dda274c911aae05b892e4d3929a6f91f",
  "tests/test_domains.py": "6728a17a0701cb26e2d3e82fc2c3d941b6f63ce9fd26e882fe9aab5df5a38fcc",
  "tests/test_domains_net.py": "a8e5da8960fda21448a130f0b758c60bb05f7044f3f848a782818fd7b0971733",
  "tests/test_ech.py": "b9398eab4843cad831ee16ea8b6e50bde31b52cfdb7a510c0f8a7309db6702bf",
  "tests/test_exit_recovery.py": "deabf600136e8f0e618411feec248b4faf4de4aca52c0f0f84d10a988a893eeb",
  "tests/test_exits.py": "5bf66691cd0b29f23faabfedaaad08a73120794de5c643fc1a8853e338a59d3a",
  "tests/test_failover.py": "72cf4042c45a36a68692bb05b11a1525d3bcd20b4b62483e0ce7ed79de2fc15e",
  "tests/test_features.py": "1c29b43a4769db48e94f80116c88c2ac8609c70d8c64f27489a0404e1c5b970b",
  "tests/test_ingress.py": "2b1cafedba01f7c032ab4bd45626d2bc2b4a51446a978f17fd29f1f8a267c70a",
  "tests/test_ipv6.py": "5a6010a6ceaee67bfb8763c4569a8ba33deeca1a0e676e603f154a2ed4bb0909",
  "tests/test_keenetic.py": "da1306c2963d612ee53aa83e957d9057036ff5f6ee984baf465dec1bd33b03aa",
  "tests/test_keenetic_sync.py": "e2dfaf93f090bc9a7ec6be0e3d21204dea646471cad5fcf5089f9e57e60d51f8",
  "tests/test_net.py": "7902e705eb67fe162f7418ecdaa4980b631504705960e4e9610aaba47dfa3a04",
  "tests/test_outbound_awg_net.py": "eacf8749bd42ef616517f4524cd0221640cf61166e8b7b42e9c55c2781fdf7c1",
  "tests/test_outbound_backup.py": "3dc599fe166f756f6114212e97eac253ed641f77511296fa74b2e87da4927296",
  "tests/test_outbound_import.py": "410a6cdc84c3f3645b4cc31330bbf4630730278a86b01883ac68130d8add30d0",
  "tests/test_outbound_xray_net.py": "56e0bb80914544fc63c0cfd473ec9b41770521a73275ca3b894001deb9b7f913",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "d72f31514f44b5ddcae694de41f106bf96ba99f43f4b9654506b5c023ec9b465",
  "tests/test_public_security.py": "db01f6f5eef1848e35a9739a672689ddb4ff6fd2255e99c38d8773502e07557e",
  "tests/test_reverse.py": "b1ae12e4ce02a509c6f129639017a30eb07a608b813ecf58475ebf035ef4040e",
  "tests/test_reverse_ports.py": "8b8d7fc7f9edf651555326248b544e506b054db5db46d012a308815eba6fe151",
  "tests/test_service_paths.py": "44292b25205cb8e33bef5123341a44e92289030dd53bb5bf3bb9de98f801424a",
  "tests/test_settings.py": "9060dd53f571b24266d8824da1fb10e5decba3ca2f6288900f58258e328d2f29",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_shares.py": "228118af99135110a461cdd59e5ae3b7dcf8d0ea4760eda49e0d48dbc9b7bf58",
  "tests/test_ssh.py": "c2c017ced8be745b14e7232e496d9b0bf026e313a1bef27a7170c818fb7e081a",
  "tests/test_telegram.py": "aa38fac01be2256365f30639109d673d13195973dbe74da096dcd7af72a97683",
  "tests/test_telegram_net.py": "93cf37e21b0ead8af97f019aa068d5302f4ead1d3004909d1b648183b5d66b88",
  "tests/test_traffic.py": "459d296a846e8c627a5befca1866549ea78eb05237bd4868329438a3cf411e6e",
  "tests/test_update.py": "ef8f6a89e3959ab7828d644d044d19512604b6ba2bd5d9251b91826f7033643c",
  "tests/test_watchdog.py": "63c70628ebf09b393adb30022984a8b947a5c847b9ffb7ec766f89811fe6f69f",
  "tests/test_xray.py": "23e41779def24bb577b9ca83aa4bf3effe1bdb1e07d11515ee9c15731da5b32e",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "b1da38022b4c06979e5765717c0d66145ca1b80d139c7f74f4ecba859acd248a",
  "updater.py": "3f97c8613c4c58dfbb97fe7929e5328b5e536e46abe5f9440ddb5f92f8a8e504",
  "web.py": "c507b3eba18229e28692d3d853a657baf639015c8ad1d100be1e519585732c58"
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
print('PASS MyProxy v1.7.11 SHA-256')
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
