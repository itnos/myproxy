#!/bin/bash
# MyProxy v1.2.2. Parse the whole function before running anything.
myproxy_setup() (
  set -euo pipefail
  umask 077
  local file=install.sh expected='832eccb6529e62c53d35f55bba44109ec343ce4dd50c4ab6a470e51bf80c5205' url tmp
  if [[ "$#" -gt 0 && "$1" == --exit ]]; then
    shift
    file=install-exit.sh
    expected='50273fdd61cb9f553530ef3f1af042c41c9098f5fe152a559485a6424617312e'
  fi
  if [[ "$#" -eq 0 || "$1" != --check ]]; then
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    if [[ "$EUID" != 0 || "$(uname -s)" != Linux ]]; then
      echo 'Запустите скрипт в консоли вашего Linux-сервера под пользователем root.' >&2
      exit 1
    fi
    if [[ "$file" == install.sh ]]; then
if [[ ${1:-} != --check && ${1:-} != --reset-password && "$(id -u)" = 0 ]]; then
  if ! command -v docker >/dev/null || [[ -z "$(docker ps -q 2>/dev/null)" ]]; then
    echo 'MyProxy · На этом сервере не нашёл работающую AmneziaWG. Установка остановлена. Ничего не изменено.'
    echo 'Откройте приложение AmneziaVPN, установите AmneziaWG на этот сервер, подключитесь и повторите команду.'
    exit 1
  fi
fi
    fi
    if { ! command -v wget >/dev/null && ! command -v curl >/dev/null; } || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
      echo 'MyProxy · Подготавливаю безопасную загрузку с GitHub.'
      export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
      apt-get -qq update
      apt-get -y --no-remove --no-install-recommends install wget ca-certificates
    fi
  fi
  url="https://raw.githubusercontent.com/itnos/myproxy/v1.2.2/$file"
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  echo "MyProxy v1.2.2 · Загружаю и проверяю установщик."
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
  bash "$tmp/run.sh" "$@"
)
{ myproxy_setup "$@"; }
