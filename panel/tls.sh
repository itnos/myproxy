#!/bin/bash
set -euo pipefail
IP=$(python3 -c 'import ipaddress,sys; v=ipaddress.IPv4Address(sys.argv[1]); assert v.is_global; print(v)' "$1")
SITE=/etc/nginx/conf.d/myproxy-ip.conf
WEB=/var/www/myproxy-acme
ACME=/opt/myproxy-acme/bin/certbot
NAME=mp-$IP
L=/etc/letsencrypt/live/$NAME
if [[ -e $SITE ]] && ! grep -Fxq "# myproxy-ip $IP" "$SITE"; then echo "IP configuration conflict"; exit 1; fi
cat > /opt/myproxy-panel/http.inc <<EOF
# myproxy-ip $IP
server {
  listen 80;
  server_name $IP;
  access_log off;
  location ^~ /.well-known/acme-challenge/ { root $WEB; try_files \$uri =404; }
  location / { return 308 https://$IP\$request_uri; }
}
EOF
if ! test -f "$L/fullchain.pem"; then
  install -m 644 /opt/myproxy-panel/http.inc "$SITE"
  nginx -t && systemctl reload nginx || exit 1
  sleep 1
  if ! "$ACME" certonly --non-interactive --agree-tos --register-unsafely-without-email --webroot --webroot-path "$WEB" --preferred-profile shortlived --ip-address "$IP" --cert-name "$NAME"; then
    echo "MyProxy · Сертификат не получен. Служба выдачи сертификатов должна открыть http://$IP/ по TCP 80. В кабинете хостинга найдите «Сетевой экран», разрешите входящий TCP 80 и повторите установку после проверки."
    exit 1
  fi
  echo 'MyProxy · Служба выдачи сертификатов подтвердила доступ к сайту из интернета по TCP 80.'
fi
openssl x509 -in "$L/fullchain.pem" -noout -dates -issuer -checkip "$IP"
cat >/opt/myproxy-panel/reload-cert <<'EOF'
#!/bin/sh
set -eu
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx
EOF
chmod 755 /opt/myproxy-panel/reload-cert
cat >/etc/systemd/system/myproxy-cert.service <<EOF
[Unit]
Description=Refresh the TLS certificate for the MyProxy IP
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=$ACME renew --non-interactive --cert-name $NAME --deploy-hook /opt/myproxy-panel/reload-cert
ExecStartPost=/usr/bin/openssl x509 -in $L/fullchain.pem -checkend 43200 -noout
EOF
cat >/etc/systemd/system/myproxy-cert.timer <<'EOF'
[Unit]
Description=Check short-lived IP certificate every six hours
[Timer]
OnCalendar=*-*-* 00,06,12,18:13:00
RandomizedDelaySec=15min
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable myproxy-cert.timer
if ! systemctl is-active --quiet myproxy-cert.timer; then
  systemctl start myproxy-cert.timer
  systemctl start --no-block myproxy-cert.service
fi
