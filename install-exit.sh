#!/bin/bash
# MyProxy v1.0.0. Only verified regular files are materialized.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
if [[ ${1:-} != --check ]]; then
  [[ "$(id -u)" = 0 && "$(uname -s)" = Linux && "$(uname -m)" = x86_64 && -c /dev/net/tun && -d /run/systemd/system ]] || { echo 'Нужны Debian 13 x86_64, root, TUN и systemd.'; exit 1; }
  if ! command -v python3 >/dev/null || ! command -v curl >/dev/null || ! command -v ip >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    apt-get -qq update
    apt-get -y --no-remove --no-install-recommends install python3 curl iproute2 ca-certificates
  fi
  dir=$(mktemp -d /root/mp-install.XXXXXXXX)
else
  dir=$(mktemp -d)
fi
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
curl --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 --max-filesize 4194304 -fsSL 'https://codeload.github.com/itnos/myproxy/tar.gz/refs/tags/v1.0.0' -o source.tar.gz
python3 -IB - <<'PY'
import hashlib, pathlib, tarfile
files={
  "exit_profile.py": "a4896826fe84242a8390623eb1c8fc99a857154a089ee06dc2cec5484decfaca",
  "fetch_tools.py": "3609765055fc09c4077c2dfcab755131f159b68f33e996200500ecf3f6046884",
  "relay.py": "c1f906c18a43b6247b4bbc9320bc190d4e67f008f5bb65f16c8db55a3b95955a",
  "reverse_exit.py": "b8890d6e8529363819be0666d6875c23b5dac24893273c0325d64ba9ccf0b8c1"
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
print('PASS MyProxy v1.0.0 SHA-256')
PY
if [[ ${1:-} = --check ]]; then exit 0; fi
[[ "$#" -ge 3 && -t 0 ]] || { echo 'Используйте команду из панели в интерактивной консоли выходного VPS.'; exit 1; }
python3 -B reverse_exit.py "$@"
