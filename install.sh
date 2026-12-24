#!/bin/bash
# MyProxy v1.7.9. Only verified regular files are materialized.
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
archive='https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.7.9'
if command -v curl >/dev/null; then
  curl -q --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL "$archive" -o source.tar.gz
else
  wget --https-only -nv -T 30 -t 3 -O source.tar.gz "$archive"
  [[ $(wc -c <source.tar.gz) -le 4194304 ]] || exit 1
fi
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "control.py": "85bcf7973175ad57c95744666c30c7ab8655980b8c034447888754f8543c2715",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "7e01631f46cd93ad3ec8b8c443366655c5985d4f162e8c5e9e94694b8cfc71bc",
  "exit_profile.py": "32e12ea6b3cf327013abdb62b09ca685ba9c5e7344d2f8fca68cde0209da8686",
  "fetch_tools.py": "1ad53ccc0afe5bca332b51ac0a81e8862ff633092fdba4d5038636efbf0ba29c",
  "ingress.py": "e8e51871d5a663159dd9e373cc7521bf2b61e1d32e172edc42e6c0983ab1da8a",
  "install.sh": "eba2e6bf4eff8cfc16fdfaf7dd56271837835697dabec2a8362bd981dff2cf17",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-update.service": "a9bfeedc7ac93c2bff6622840680f66a798eb640f4ffd82e47d36658c74cb44f",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "c994ca1d2d3acd95d2c24429b39c8fecea105458410165fa620439c45b3dff22",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "progress.sh": "56986bdf59fe1620cc3944fd3db9b814810017005fc6bc58153a0eef7c64488d",
  "relay.py": "6f969eaf890b097c634b0ff60001a2d7c91e77ed6e4961d727816890b47a5e10",
  "repository.json": "ef51795b89a3ce7373471a5abdf38f1de324d2e5f5507757a2c7458fa39f87ae",
  "reverse.py": "dc9ebf734f6f940f0d02327b332f5da7d024b9b03dbc63e15a0fc8c2059892a6",
  "reverse_exit.py": "f9c189d8b641520c074b003d794ff2bf869a4205e4f8fe44bdff0cb92eaeb6c3",
  "sshops.py": "103d71a61a887c8f40e3a3365dc16301107da3040bdc3657a2cb0e10382ada6c",
  "static/admin.html": "994efed8239e70a534b187003dce79cc3bc6762663413c52bb0df8c7b9b4f79b",
  "static/admin.js": "917fe176ea6527e665f266fb7362f6d2e977d50f85e898d2f44a5ad004737743",
  "static/studio.css": "7441052d963c2171da0baf98641ae176eef4ed6c17cde8ebf93cd404d6a94f9b",
  "static/studio.html": "b3f55977387a6ccaa7a36b8a03a42d1f935192d677bc0cf996e34b37d7d43d7e",
  "static/studio.js": "f4e80d0ee0ab945382c2ef3eede16e7d244e36126625965dc3e9b1baffcb6939",
  "tests/panel_https.py": "c68e90cd69df99834f473dcfe87359ae80650ea81dca374fb0154f9304ff1eb3",
  "tests/test_client_link.py": "b1a397fac54452bd512b6f5854f9ff93cee5193f460c89aa3b7b7c54a650d5fd",
  "tests/test_clients.py": "2b4219178860da944a0fa418ad780dff0b99402f8f416ed235a31db35ac6c3d3",
  "tests/test_dns.py": "5ccf28837690a342cddd27d696ada9964e73dcadf078958a83b66603ada09359",
  "tests/test_dns_xray_net.py": "f3201b721c3eba6fb1c00e21baa70ec3dda274c911aae05b892e4d3929a6f91f",
  "tests/test_domains.py": "6728a17a0701cb26e2d3e82fc2c3d941b6f63ce9fd26e882fe9aab5df5a38fcc",
  "tests/test_domains_net.py": "a8e5da8960fda21448a130f0b758c60bb05f7044f3f848a782818fd7b0971733",
  "tests/test_ech.py": "b9398eab4843cad831ee16ea8b6e50bde31b52cfdb7a510c0f8a7309db6702bf",
  "tests/test_exit_recovery.py": "deabf600136e8f0e618411feec248b4faf4de4aca52c0f0f84d10a988a893eeb",
  "tests/test_exits.py": "5bf66691cd0b29f23faabfedaaad08a73120794de5c643fc1a8853e338a59d3a",
  "tests/test_failover.py": "9e033c9cb3522a4e624f10ca6aa2979c0f8d21579991717b77d9612d98c02cdd",
  "tests/test_features.py": "1c29b43a4769db48e94f80116c88c2ac8609c70d8c64f27489a0404e1c5b970b",
  "tests/test_ingress.py": "d5c8c6e505d00ba9db3db7ccd08dcf5ce116af77b04c3a361950c6957128be98",
  "tests/test_ipv6.py": "5a6010a6ceaee67bfb8763c4569a8ba33deeca1a0e676e603f154a2ed4bb0909",
  "tests/test_keenetic.py": "da1306c2963d612ee53aa83e957d9057036ff5f6ee984baf465dec1bd33b03aa",
  "tests/test_keenetic_sync.py": "e2dfaf93f090bc9a7ec6be0e3d21204dea646471cad5fcf5089f9e57e60d51f8",
  "tests/test_net.py": "7902e705eb67fe162f7418ecdaa4980b631504705960e4e9610aaba47dfa3a04",
  "tests/test_outbound_awg_net.py": "eacf8749bd42ef616517f4524cd0221640cf61166e8b7b42e9c55c2781fdf7c1",
  "tests/test_outbound_backup.py": "3dc599fe166f756f6114212e97eac253ed641f77511296fa74b2e87da4927296",
  "tests/test_outbound_import.py": "410a6cdc84c3f3645b4cc31330bbf4630730278a86b01883ac68130d8add30d0",
  "tests/test_outbound_xray_net.py": "56e0bb80914544fc63c0cfd473ec9b41770521a73275ca3b894001deb9b7f913",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "5a6b80ee17854c0a685991b041298db0d037214b59412b2517de4bb67dd051f7",
  "tests/test_public_security.py": "80db11c2e74a18411701d68f2bb18f59b3ac42c4fd29651e630bba9be8b72464",
  "tests/test_reverse.py": "d69c90c2d81f8f49c97badc8e5b2f5cd29c3625b9219e052491f2ddee2005014",
  "tests/test_reverse_ports.py": "2a2b4928dde3c289dace02a7db70888b58698e4a386587b83ea378e5a9ef1bec",
  "tests/test_service_paths.py": "ecc2939af06a3e99428145ee04638032081eb9f9fa155612dc7c40fab05285b1",
  "tests/test_settings.py": "af4ca1479351997c9d6179e4ee4fe1fb803d497c8d098997747afeb5e0e256be",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_shares.py": "228118af99135110a461cdd59e5ae3b7dcf8d0ea4760eda49e0d48dbc9b7bf58",
  "tests/test_ssh.py": "8954b50ff39fb794494d730a62fb879fa925dc5b47fb09bc9a1bd6cd3ab15389",
  "tests/test_telegram.py": "aa38fac01be2256365f30639109d673d13195973dbe74da096dcd7af72a97683",
  "tests/test_telegram_net.py": "93cf37e21b0ead8af97f019aa068d5302f4ead1d3004909d1b648183b5d66b88",
  "tests/test_traffic.py": "459d296a846e8c627a5befca1866549ea78eb05237bd4868329438a3cf411e6e",
  "tests/test_update.py": "ef8f6a89e3959ab7828d644d044d19512604b6ba2bd5d9251b91826f7033643c",
  "tests/test_watchdog.py": "63c70628ebf09b393adb30022984a8b947a5c847b9ffb7ec766f89811fe6f69f",
  "tests/test_xray.py": "c2bb60ad204df32cb733f91be6c1c018cefdb255f4a2e60bbcead882bed35bf4",
  "tls.sh": "72e6b0c62c41116c9992c5e3ab7172b9b5cde09a7f1370dc5913c649213d1edc",
  "transfer.py": "4de8e703280ae174d14f444ed8e6655a9b1bff4568e5fe7ecfa4c32ee8bf50b4",
  "updater.py": "3f97c8613c4c58dfbb97fe7929e5328b5e536e46abe5f9440ddb5f92f8a8e504",
  "web.py": "886ebfc860d71eb92e86713737d8d29cdd568f4a3755844d9b8f0435db62f84e"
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
print('PASS MyProxy v1.7.9 SHA-256')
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
