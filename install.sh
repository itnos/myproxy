#!/bin/bash
# MyProxy v1.7.21. Only verified regular files are materialized.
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
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.7.21'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "fcab322d7189bfc67d17878cf068f65f1caf18d5b77137779c0b4406319b8dd5",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "ebce267ff46599ba3cd97a972bde5c22b7f317fab8b974ccb6e772e911724fde",
  "exit_profile.py": "75ec3adf723ff54f3a4cedf64613f2dd57f4a10bca7dc599ea4ec7de8adf8301",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "73af25dd2658314f6ad76fe6400e13391ccf7ef3485791b1e3a03c1beb6f1c72",
  "install.sh": "eba2e6bf4eff8cfc16fdfaf7dd56271837835697dabec2a8362bd981dff2cf17",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-update.service": "a9bfeedc7ac93c2bff6622840680f66a798eb640f4ffd82e47d36658c74cb44f",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "144aac3dd347846845a9f6592da8456ccedfe7f4418df7f2c14e2b19af77cb94",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "progress.sh": "56986bdf59fe1620cc3944fd3db9b814810017005fc6bc58153a0eef7c64488d",
  "relay.py": "ce189a4fa09fb789b5ce530b5c959d82cd3fcca3aa299c90bd10cecad20f0bba",
  "repository.json": "92bb6b5b4f0399a1037d448b6d59d30fb552853b5c8f7cc8055cb099b6fcac22",
  "reverse.py": "9ea939548a3d68b91e5a40a3cf8d65da3fff3b351fdb66d25aa025719d56d214",
  "reverse_exit.py": "bc76d2cb6467ae639e775a90f984a406b7f220199641ed0e485a1923bb080f89",
  "sshops.py": "f129d4d7dad6bf8ce36f3950ea040b7cc5b863c319f0fb527e15e49b55a5f5f9",
  "static/admin.html": "b0379f7e6b2e5282a819a50d94a143b78e0270ed145c06a1a141335c3580a42d",
  "static/admin.js": "f031f8b9f3e1935352b8f2d98d7b25d880ca7b7701f75f954e39c072e30f42a7",
  "static/studio.css": "061ba7e3b087650444619b07a429f2550d13f17420848623660fc173964cca03",
  "static/studio.html": "b3f55977387a6ccaa7a36b8a03a42d1f935192d677bc0cf996e34b37d7d43d7e",
  "static/studio.js": "283186cb9997e4ef119cb5c950bba6eb9a7f4b7d30b972f3f02248cbdf5d1c8c",
  "tests/panel_https.py": "c68e90cd69df99834f473dcfe87359ae80650ea81dca374fb0154f9304ff1eb3",
  "tests/test_catalog.py": "5828555bf8bc79441b33782c160b9a7eb1b49827e1628044b474b5520ef8d2dc",
  "tests/test_client_link.py": "b1a397fac54452bd512b6f5854f9ff93cee5193f460c89aa3b7b7c54a650d5fd",
  "tests/test_clients.py": "8e6b02a97a73955a1399625388d04a8e0419481afb98f3c17fc8c3ecd902a85c",
  "tests/test_dns.py": "5ccf28837690a342cddd27d696ada9964e73dcadf078958a83b66603ada09359",
  "tests/test_dns_xray_net.py": "f3201b721c3eba6fb1c00e21baa70ec3dda274c911aae05b892e4d3929a6f91f",
  "tests/test_domains.py": "7c391bca35a96eaa8e833683652240757948610df0641239c25cd15aef147fd0",
  "tests/test_domains_net.py": "a8e5da8960fda21448a130f0b758c60bb05f7044f3f848a782818fd7b0971733",
  "tests/test_ech.py": "b9398eab4843cad831ee16ea8b6e50bde31b52cfdb7a510c0f8a7309db6702bf",
  "tests/test_exit_recovery.py": "deabf600136e8f0e618411feec248b4faf4de4aca52c0f0f84d10a988a893eeb",
  "tests/test_exits.py": "9afa7a64ba68e2add5f4e6d546886274cda9a82f73b05c92602a4da84633c2b0",
  "tests/test_failover.py": "72cf4042c45a36a68692bb05b11a1525d3bcd20b4b62483e0ce7ed79de2fc15e",
  "tests/test_features.py": "8f0d3648bc522f66d86d884f99c97c49e1fe8afdb32889c2b652a6c1d2b14e5f",
  "tests/test_ingress.py": "2b1cafedba01f7c032ab4bd45626d2bc2b4a51446a978f17fd29f1f8a267c70a",
  "tests/test_ipv6.py": "59c86575958c8d3c9407b3ef9c0561a140955ddda7d0ffc435a6234c5715b7c3",
  "tests/test_keenetic.py": "dbe9f53ad89306bd9caf3e0e8c191c80c3d87ee5785f130e88202f21a51d2ebc",
  "tests/test_keenetic_sync.py": "865b6ca969b8e8f1b4d4d0be0a05be7452d6aad98dcc5bd32869f122a92f1f2b",
  "tests/test_net.py": "7902e705eb67fe162f7418ecdaa4980b631504705960e4e9610aaba47dfa3a04",
  "tests/test_outbound_awg_net.py": "eacf8749bd42ef616517f4524cd0221640cf61166e8b7b42e9c55c2781fdf7c1",
  "tests/test_outbound_backup.py": "eff80ac05e0dfcedda83eae6050c1da2c1819e7ea9a246a4d682fa3aeb003359",
  "tests/test_outbound_import.py": "410a6cdc84c3f3645b4cc31330bbf4630730278a86b01883ac68130d8add30d0",
  "tests/test_outbound_xray_net.py": "56e0bb80914544fc63c0cfd473ec9b41770521a73275ca3b894001deb9b7f913",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "795ec6d41b13af3e40bf0c9dd4c116fcdf0f1d7fdedaa01011409ee942779655",
  "tests/test_public_security.py": "db01f6f5eef1848e35a9739a672689ddb4ff6fd2255e99c38d8773502e07557e",
  "tests/test_reverse.py": "b1ae12e4ce02a509c6f129639017a30eb07a608b813ecf58475ebf035ef4040e",
  "tests/test_reverse_ports.py": "8b8d7fc7f9edf651555326248b544e506b054db5db46d012a308815eba6fe151",
  "tests/test_service_paths.py": "563602aa538b39edd048175ab79de96c90aba7223e4c53408b29782bcc0f14c9",
  "tests/test_settings.py": "7c9ec1c859309d0e7e49d31c3601cb604ecd202f725f85f18939ef800e1dc12e",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_shares.py": "228118af99135110a461cdd59e5ae3b7dcf8d0ea4760eda49e0d48dbc9b7bf58",
  "tests/test_ssh.py": "7ad0a47320fd70515c818f51d77e56956426fec6c495dce0315bfa6a4db16843",
  "tests/test_telegram.py": "aa38fac01be2256365f30639109d673d13195973dbe74da096dcd7af72a97683",
  "tests/test_telegram_net.py": "93cf37e21b0ead8af97f019aa068d5302f4ead1d3004909d1b648183b5d66b88",
  "tests/test_traffic.py": "555fabfa345c144add6c2f7e0a57c7b99a942ea8a08ce77177d2bff3e5f3982c",
  "tests/test_update.py": "396883d39ca4b0e0f4d2403d0176d9532a778c893fa4ffceb43507d170e272d3",
  "tests/test_watchdog.py": "63c70628ebf09b393adb30022984a8b947a5c847b9ffb7ec766f89811fe6f69f",
  "tests/test_xray.py": "668c7ea0cad9f935b21e10b339bfc479d82503b50ae27e7cc0b639955cb916b8",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "bb41513b9cc35841ad01898e2e0346a4b173223db9a1e22375f8661723816629",
  "updater.py": "053f30553307a4edf80022b013619589853c1a15ec637a71fefd0645417fac87",
  "web.py": "ee9592a39fd12b775e5b8081581aa5462d9045c4a606fc1a900e8f8a84777409"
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
print('PASS MyProxy v1.7.21 SHA-256')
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
