#!/bin/bash
# MyProxy v1.6.20. Parse the whole function before running anything.
myproxy_setup() (
  set -euo pipefail
  umask 077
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
  local file=install.sh expected='e63e42d88a50240f40ae0185ee5f778cbb4e76d14f153246eb7ccf27debf90bb' url tmp
  if [[ "$#" -gt 0 && "$1" == --exit ]]; then
    shift
    file=install-exit.sh
    expected='268eda230fc560cae8e5cdd3cfc9ccc739a08940ccec5a0e09314059677293c8'
  fi
  if [[ "$#" -eq 0 || "$1" != --check ]]; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    if [[ "$EUID" != 0 || "$(uname -s)" != Linux ]]; then
      echo 'Запустите скрипт в консоли вашего Linux-сервера под пользователем root.' >&2
      exit 1
    fi
    if [[ "${1:-}" == --update ]]; then
      [[ "$#" == 1 && "$file" == install.sh ]] || { echo 'Используйте --update отдельно на входном сервере.' >&2; exit 1; }
      /usr/bin/python3 -IB - <<'PY'
import fcntl,json,socket,sys,time
from pathlib import Path
base=Path('/opt/myproxy-panel')
if not (base/'updater.py').is_file():
    sys.exit('Нет установленной панели с поддержкой обновлений. Используйте полную установку на входном сервере.')
sys.path.insert(0,str(base))
import updater as U

def update(ref):
    old=U.current()
    if U.version(old)>U.version(ref):
        sys.exit('Установлена более новая версия '+old+'. Понижение версии отменено.')
    if old==ref:
        print('MyProxy уже обновлён до '+ref+'.')
        return
    print('MyProxy · '+old+' → '+ref+' · загружаю и проверяю подпись',flush=True)
    U.SOURCE='https://github.com/itnos/myproxy/releases/download/'+ref+'/panel.mpupdate'
    raw=U.download()
    data=U.verify(raw)
    U.require(data['version']==ref,'Неверная версия в пакете. Обновление отменено.')
    token=U.identify(raw)
    with U.LOCK.open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:sys.exit('Уже идёт установка. Дождитесь завершения.')
        U.require(not U.running() and U.current()==old,'Версия изменилась или обновление уже запущено.')
        rev=json.loads((U.STATE.parent/'routes.json').read_text())['rev']
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(12)
            try:sock.connect(str(U.RUN/'manage.sock'))
            except OSError:
                sys.exit('Служба myproxy-control не отвечает. Установка не началась. Проверьте журнал myproxy-control.')
            U.replace(U.STAGED,raw)
            fcntl.flock(lock,fcntl.LOCK_UN)
            request=dict(op='update_install',rev=rev,target=ref,token=token)
            sock.sendall(json.dumps(request).encode()+b'\n')
            reply=json.loads(sock.makefile('rb').readline(8192))
        if 'error' in reply:sys.exit(reply['error'])
        U.require(reply['update']['token']==token,'Не удалось подтвердить запуск. Проверьте журнал myproxy-update.')
    print('MyProxy · обновление запущено. Дождитесь проверки служб.',flush=True)
    for _ in range(230):
        status=U.status()
        if not status or status['token']!=token:break
        if status['phase']=='failed':sys.exit(status['message'])
        if status['phase']=='done' and U.current()==ref:
            print('MyProxy · Установлена '+ref+'. Обновите страницу и войдите с прежним паролем.')
            return
        time.sleep(1)
    sys.exit('Не удалось подтвердить результат. Проверьте журнал myproxy-update.')
try:update('v1.6.20')
except U.UpdateError as exc:sys.exit(str(exc))
except (OSError,KeyError,TypeError,ValueError):
    sys.exit('Не удалось подтвердить обновление. Проверьте службы myproxy-control и myproxy-update и установленную версию.')
PY
      exit $?
    fi
    if [[ "$file" == install.sh ]]; then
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
    fi
    if { ! command -v wget >/dev/null && ! command -v curl >/dev/null; } || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
      mp_stage 'Подготавливаю безопасную загрузку с GitHub'
      export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
      apt-get -qq update
      apt-get -y --no-remove --no-install-recommends install wget ca-certificates
    fi
  fi
  url="https://raw.githubusercontent.com/itnos/myproxy/v1.6.20/$file"
  tmp=$(mktemp -d)
  trap 'mp_stop_timer; rm -rf -- "$tmp"' EXIT
  mp_stage 'v1.6.20 · Загружаю и проверяю установщик'
  if command -v wget >/dev/null; then
    wget --https-only -nv -T 30 -t 3 -O "$tmp/run.sh" "$url" || {
      echo 'Не удалось скачать установщик с GitHub. Проверьте интернет на сервере и повторите запуск.' >&2
      exit 1
    }
  elif command -v curl >/dev/null; then
    curl -q --proto '=https' --tlsv1.2 --retry 2 -fsSL "$url" -o "$tmp/run.sh"
  else
    echo 'Нет программы для загрузки. Установите wget и корневые сертификаты или воспользуйтесь установщиком для Mac.' >&2
    exit 1
  fi
  if ! printf '%s  %s\n' "$expected" "$tmp/run.sh" | sha256sum -c - >/dev/null; then
    echo 'Установщик не прошёл проверку целостности. Установка отменена.' >&2
    exit 1
  fi
  mp_stop_timer
  bash "$tmp/run.sh" "$@"
)
{ myproxy_setup "$@"; }
