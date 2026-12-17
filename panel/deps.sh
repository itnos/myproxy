#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
test "$(id -u)" = 0
if ! command -v nginx >/dev/null || ! command -v nft >/dev/null || ! command -v curl >/dev/null || ! command -v iptables >/dev/null || ! command -v ping >/dev/null || ! command -v nsenter >/dev/null; then
  apt-get -qq update
  apt-get -yq --no-install-recommends --no-remove install nginx nftables curl iptables iproute2 ca-certificates iputils-ping util-linux procps
fi
systemctl is-active --quiet nginx || systemctl enable --now nginx
if ! /usr/bin/python3 -c 'import flask, argon2, paramiko, gunicorn, ensurepip, cryptography' 2>/dev/null; then
  apt-get -qq -o Acquire::Retries=2 -o DPkg::Lock::Timeout=90 update
  apt-get -yq --no-install-recommends --no-remove -o DPkg::Lock::Timeout=90 install python3-venv python3-flask python3-argon2 python3-paramiko gunicorn python3-cryptography
fi
if ! id myproxy >/dev/null 2>&1; then
  useradd --system --home /var/lib/myproxy-panel --no-create-home --shell /usr/sbin/nologin myproxy
fi
test "$(id -u myproxy)" != 0
install -d -m 0755 /opt/myproxy-panel /var/www/myproxy-acme
install -d -m 0700 /etc/myproxy-panel
install -d -m 0700 -o myproxy -g myproxy /var/lib/myproxy-panel
if ! test -x /opt/myproxy-acme/bin/certbot; then
  python3 -m venv /opt/myproxy-acme
  /opt/myproxy-acme/bin/pip install --disable-pip-version-check --only-binary=:all: 'certbot>=5.4,<7'
fi
/opt/myproxy-acme/bin/certbot --version
