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
  "control.py": "a996cd823935de8309c19debe4e7c4670922ae583e897608a27f4c020a0ccb0f",
  "deps.sh": "0cdb015ee946641c303f1151c2a9c3f79f71124a52e13c8e4cf16cd14d4301a7",
  "exit_install.py": "16f62a17feeaea62bae6eedeef14d933a783bc3f9aa8b26c5b36aeb828495dd3",
  "exit_profile.py": "a4896826fe84242a8390623eb1c8fc99a857154a089ee06dc2cec5484decfaca",
  "fetch_tools.py": "3609765055fc09c4077c2dfcab755131f159b68f33e996200500ecf3f6046884",
  "install.sh": "a1973e4e3d19bc1c34052bc6ff1dcf15c9b0b8ee228d8ebe8bcd316cdfe3738e",
  "mp-tunnel@.service": "6fb3458970b2becca27a77e1da6c48075ccea4de3c8a819aeb163326dbffad99",
  "myproxy-control.service": "993e42e01a87f9771d53d728cb910e3084004a814c90b283cd5bbdff96819a23",
  "myproxy-fresh.service": "5bd2b3fe24d483b856925fc7e68d4b3d33d21351999aee0cd59440b0c98f9376",
  "myproxy-web.service": "98e0d42e3f91ca0a2d9d01555bc019b3cc3fd7f742ea849312e0a63e53775cc8",
  "network.py": "8a8623d4ed06d84b98819e02e1eef66a1dbaf2fcfb3670a37fed96f16a464b9c",
  "nginx-ip.in": "46b9219e2d5969bf41357d2c3e4777600f94c13d2ea3f12f4be5a21eebc5049d",
  "relay.py": "c1f906c18a43b6247b4bbc9320bc190d4e67f008f5bb65f16c8db55a3b95955a",
  "repository.json": "1d336e3d3a56a5471f5218acc107ce367aa1d6ed150f3aed9deba78aed063509",
  "reverse.py": "f0ca1a1c4049bf36df49b0fe91058d6a37a6efcf0830835d351d03ddb8eb7d07",
  "reverse_exit.py": "b8890d6e8529363819be0666d6875c23b5dac24893273c0325d64ba9ccf0b8c1",
  "sshops.py": "ee3a913ea77b97f1b1f5ce0c9c81af446b174d478686bcc8cf45a126fa2ea0f7",
  "static/admin.html": "018919517cf79f08225eb06cbd77e55decd285489ea2eb13cf9098cbf4818aad",
  "static/admin.js": "a5d226cfa0787d545e7edda06fd0bda6d6c8f30abb20c4f44db29b4067b2af04",
  "static/studio.css": "db4e72b7df3a5775db60f26cf7169a27e0486bc62f1bcea1882b4be14f1b40f2",
  "static/studio.html": "5a50fa854efee26a36c5de4137e9d990b5e3a5538465753e34f3768de2276975",
  "static/studio.js": "578914f1916222138b8e89feb8770c2428bf2ea546b23df717fbf705f573061f",
  "tests/test_features.py": "3459afc9c074fa1ef9c343e81f692461632deeb84d247a12e91aab8c4afeee17",
  "tests/test_net.py": "045db29920ba83c4ee6d7631b7d95b50ebb16039c9533e7784cb7b5b46016dab",
  "tests/test_pair.py": "b265fb134a56da0c23c82b709eee055076698e2a36db39c74627535bceb3beae",
  "tests/test_panel.py": "d01d553c6e4f677092851f938c8bd158a5cf87956b53797b72b3fdc05e564628",
  "tests/test_reverse.py": "368c1d7df378d95179607937ef3e83fcde4b1d058247586183e697b15a869200",
  "tests/test_shared.py": "a908575099bebb345d73119d9ece2244f8519eeb0af0ac329c33e4c3869c7081",
  "tests/test_ssh.py": "7e5c7c5fc53484ac153ebc8b60cf88cf4985e08d2ba31841ab8c1e13c31c46b7",
  "tls.sh": "8db70a9c5ed4a16f16c9e4e02ea10a90cefa2fe847c87a5284b1c25d64a30099",
  "transfer.py": "8de36e87766235fa76b13c6cd9903bfc58598050638919778ef0c579e63a695b",
  "web.py": "0e1ffe91f63b75e0c271a5ee3defc9ce84a78f8804c0801d8ff09db907eb98a3"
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
mode=install
if [[ ${1:-} = --reset-password ]]; then mode=reset; shift; fi
[[ "$#" -le 1 && -t 1 ]] || { echo 'Запустите в интерактивном терминале root.'; exit 1; }
ip=${1:-$(ip -j -4 route get 1.1.1.1 | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["prefsrc"])')}
initial=$(python3 -c 'import secrets;print(secrets.randbelow(9000000000)+1000000000)')
if [[ "$mode" = reset ]]; then
  read -r -p "Сбросить пароль для $ip? Введите RESET " answer </dev/tty
  [[ "$answer" = RESET ]] || exit 1
fi
rc=0
printf '%s\n' "$initial" | bash install.sh "$ip" "$mode" | tee install.log || rc=$?
if grep -qx 'PASSWORD-READY' install.log; then
  printf '\nПанель https://%s/ · нажмите ОБЪЁМ\nЛогин admin\nРазовый пароль %s\nСмените его при первом входе в течение 24 часов.\n' "$ip" "$initial" >/dev/tty
elif grep -qx 'ACCOUNT-PRESERVED' install.log; then
  echo "Панель https://$ip/ · действующий пароль сохранён."
fi
unset initial
exit "$rc"
