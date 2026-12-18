#!/bin/bash
# MyProxy v1.6.10. Parse the whole function before running anything.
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
  local file=install.sh expected='fc7e3345a028ee84682faaccef7cad20d9508e308b07eed4a0cdf824a0fa9cbb' url tmp
  if [[ "$#" -gt 0 && "$1" == --exit ]]; then
    shift
    file=install-exit.sh
    expected='70522e00f2f6cf83e6de1b0c0907477d4cea1f8ff292c6b1d7b1b68d9c4816bb'
  fi
  if [[ "$#" -eq 0 || "$1" != --check ]]; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    if [[ "$EUID" != 0 || "$(uname -s)" != Linux ]]; then
      echo 'Запустите скрипт в консоли вашего Linux-сервера под пользователем root.' >&2
      exit 1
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
  url="https://raw.githubusercontent.com/itnos/myproxy/v1.6.10/$file"
  tmp=$(mktemp -d)
  trap 'mp_stop_timer; rm -rf -- "$tmp"' EXIT
  mp_stage 'v1.6.10 · Загружаю и проверяю установщик'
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
