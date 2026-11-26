#!/usr/bin/env bash
# Tau-VPN · канал tcp — VLESS + REALITY + XHTTP на 443/TCP (Xray), цель REALITY — свой nginx с настоящим
# сертификатом на своём поддомене (self-steal: SNI совпадает с IP по DNS, сертификат настоящий).
# Снаружи: 80/TCP — только выдача сертификата и редирект на https; 443/TCP — Xray. nginx-сайт слушает только 127.0.0.1:8443.
# Стадии (по порядку):
#   prep <домен>                 — nginx + certbot, сайт-заглушка (из /root/pc-tunnel/site/), конфиг только с 80; MPTCP выключен
#   cert <домен>                 — сертификат Let's Encrypt (webroot, без e-mail), затем nginx на 127.0.0.1:8443 с TLS
#   install <версия> <sha256>    — скачать Xray-linux-64.zip с GitHub, проверить SHA256, поставить /usr/local/bin/xray
#   setup                        — конфиг /root/pc-tunnel/xray-server.json → /etc/pc-tunnel-xray/config.json (0600), служба tunnel-xray
#   status | uninstall           — uninstall: остановить и удалить службу Xray; nginx и сертификат остаются
# Пишет: /etc/nginx/sites-available/pc-tunnel-site, /var/www/pc-tunnel-site, /var/www/acme, /etc/sysctl.d/91-pc-tunnel-xray.conf,
#        /usr/local/bin/xray (+ .prev), /etc/pc-tunnel-xray/config.json, /etc/systemd/system/tunnel-xray.service
# Бэкапы: /root/pc-tunnel/backup/xray-<время>/
set -euo pipefail
STAGE="${1:-status}"
W=/root/pc-tunnel
SITE=/var/www/pc-tunnel-site
ACME=/var/www/acme
NGX=/etc/nginx/sites-available/pc-tunnel-site
say(){ echo "[xray:$STAGE] $*"; }
backup(){ local d="$W/backup/xray-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$d"; for f in "$@"; do [ -e "$f" ] && cp -a "$f" "$d/" || true; done; echo "$d"; }
need_domain(){ [[ "${1:-}" =~ ^[a-z0-9.-]+\.[a-z]{2,}$ ]] || { say "нужен домен, например tunnel.example.com"; exit 2; }; }

nginx_http(){ # $1 = домен; только порт 80
  cat > "$NGX" <<EOF
# Tau-VPN — порт 80: выдача сертификата Let's Encrypt и редирект на https. Журнал посещений выключен (П5).
server {
  listen 80 default_server;
  server_name $1;
  server_tokens off;
  access_log off;
  error_log /var/log/nginx/error.log crit;   # без адресов посетителей (П5)
  location /.well-known/acme-challenge/ { root $ACME; }
  location / { return 301 https://$1\$request_uri; }
}
EOF
}

nginx_tls(){ # $1 = домен, $2 = список групп ECDH; порт 80 + 127.0.0.1:8443 (цель REALITY)
  # http2: директива "http2 on;" есть только в nginx >= 1.25.1; в старых (Debian 12 = 1.22, Ubuntu 24.04 = 1.24) — параметр listen
  local v H2LISTEN="" H2DIR="  http2 on;"
  v=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9]*\.[0-9]*\.[0-9]*\).*|\1|p')
  if [ -n "$v" ] && [ "$(printf '%s\n1.25.1\n' "$v" | sort -V | head -1)" != "1.25.1" ]; then
    H2LISTEN=" http2"; H2DIR="  # http2 включён параметром listen (nginx $v < 1.25.1)"
  fi
  nginx_http "$1"
  cat >> "$NGX" <<EOF

# Цель REALITY (Xray на 443 отдаёт сюда всех, кто не прошёл проверку). Наружу не слушает.
server {
  listen 127.0.0.1:8443 ssl default_server$H2LISTEN;
$H2DIR
  server_name $1;
  server_tokens off;
  access_log off;
  error_log /var/log/nginx/error.log crit;   # без адресов посетителей (П5)
  ssl_certificate     /etc/letsencrypt/live/$1/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/$1/privkey.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ecdh_curve $2;
  ssl_session_cache shared:pctunnel:1m;
  ssl_session_timeout 1d;
  add_header Strict-Transport-Security "max-age=31536000" always;
  root $SITE;
  index index.html;
  location / { try_files \$uri \$uri/ =404; }
}
EOF
}

case "$STAGE" in
prep)
  D="${2:-}"; need_domain "$D"
  [ -s "$W/site/index.html" ] || { say "нет $W/site/index.html (загрузить server/site/)"; exit 1; }
  b=$(backup /etc/nginx/sites-enabled/default /etc/sysctl.d/91-pc-tunnel-xray.conf); say "бэкап: $b"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq nginx certbot >/dev/null
  # MPTCP: в ядре была дыра с удалённым root через IPv4 MPTCP (Xray v26.10.31); нам MPTCP не нужен.
  echo "net.mptcp.enabled = 0" > /etc/sysctl.d/91-pc-tunnel-xray.conf
  sysctl -q -p /etc/sysctl.d/91-pc-tunnel-xray.conf || say "ВНИМАНИЕ: net.mptcp.enabled не применился"
  install -d -m 755 "$SITE" "$ACME"
  cp -f "$W"/site/* "$SITE"/ && chmod 644 "$SITE"/*
  rm -rf "$W/site"
  rm -f /etc/nginx/sites-enabled/default
  nginx_http "$D"
  ln -sf "$NGX" /etc/nginx/sites-enabled/pc-tunnel-site
  nginx -t 2>&1 | tail -1
  systemctl enable nginx >/dev/null 2>&1
  systemctl reload nginx || systemctl restart nginx
  say "nginx: $(systemctl is-active nginx); слушает: $(ss -Hltn 'sport = :80' | awk '{print $4}' | paste -sd' ')"
  say "mptcp: $(sysctl -n net.mptcp.enabled)"
  ;;

cert)
  D="${2:-}"; need_domain "$D"
  if [ ! -s "/etc/letsencrypt/live/$D/fullchain.pem" ]; then
    certbot certonly --webroot -w "$ACME" -d "$D" --non-interactive --agree-tos --register-unsafely-without-email \
      --key-type ecdsa --elliptic-curve secp256r1 --deploy-hook "systemctl reload nginx" 2>&1 | grep -vE '^\s*$' | tail -6
  elif ! openssl x509 -in "/etc/letsencrypt/live/$D/fullchain.pem" -noout -checkend 1209600 >/dev/null 2>&1; then
    # осталось меньше 14 дней (или уже истёк): продлить сейчас; certbot.timer обычно делает это сам
    say "сертификат скоро истекает или истёк — продлеваю"
    certbot renew --cert-name "$D" --non-interactive --deploy-hook "systemctl reload nginx" 2>&1 | grep -vE '^\s*$' | tail -6 || say "продление не удалось — оставляю прежний сертификат (смотри вывод выше)"
  else
    say "сертификат уже есть и действует"
  fi
  [ -s "/etc/letsencrypt/live/$D/fullchain.pem" ] || { say "сертификат не получен"; exit 1; }
  b=$(backup "$NGX"); say "бэкап: $b"
  nginx_tls "$D" "X25519MLKEM768:X25519:prime256v1"
  if ! nginx -t >/dev/null 2>&1; then
    say "nginx -t не прошёл с X25519MLKEM768 — пробую группы X25519:prime256v1 (OpenSSL без гибридной группы?)"
    nginx_tls "$D" "X25519:prime256v1"
    if ! nginx -t >/dev/null 2>&1; then
      say "ОШИБКА: nginx -t не проходит и без X25519MLKEM768 — дело не в группах:"
      nginx -t 2>&1 | tail -5
      exit 1
    fi
  fi
  systemctl reload nginx
  sleep 1
  code=$(curl -s -o /dev/null -w '%{http_code} %{ssl_verify_result}' --resolve "$D:8443:127.0.0.1" "https://$D:8443/")
  say "проверка https://$D (127.0.0.1:8443): код и проверка сертификата = $code (ожидается 200 0)"
  say "сертификат: $(openssl x509 -in /etc/letsencrypt/live/$D/fullchain.pem -noout -enddate)"
  say "продление: $(systemctl is-enabled certbot.timer 2>/dev/null) / $(systemctl is-active certbot.timer 2>/dev/null)"
  ;;

install)
  V="${2:?нужна версия, например v26.11.9}"; WANT="${3:?нужен sha256 Xray-linux-64.zip}"
  [[ "$V" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { say "версия вида v26.11.9"; exit 2; }
  Z="$W/xray-$V.zip"
  curl -fsSL --retry 3 -o "$Z" "https://github.com/XTLS/Xray-core/releases/download/$V/Xray-linux-64.zip"
  got="$(sha256sum "$Z" | cut -c1-64)"
  [ "$got" = "$WANT" ] || { say "SHA256 не совпал: $got"; rm -f "$Z"; exit 1; }
  T="$(mktemp -d)"
  python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("xray", sys.argv[2])' "$Z" "$T"
  [ -x /usr/local/bin/xray ] && cp -f /usr/local/bin/xray /usr/local/bin/xray.prev
  install -m 0755 "$T/xray" /usr/local/bin/xray
  rm -rf "$T" "$Z"
  say "xray: $(/usr/local/bin/xray version | head -1)"
  systemctl is-active -q tunnel-xray 2>/dev/null && { systemctl restart tunnel-xray; say "служба перезапущена: $(systemctl is-active tunnel-xray)"; } || true
  ;;

setup)
  [ -s "$W/xray-server.json" ] || { say "нет $W/xray-server.json"; exit 1; }
  [ -x /usr/local/bin/xray ] || { say "сначала install"; exit 1; }
  python3 - "$W/xray-server.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
ib = c["inbounds"][0]
assert ib["port"] == 443 and ib["streamSettings"]["security"] == "reality", "ожидается REALITY на 443"
assert ib["streamSettings"]["realitySettings"]["target"].startswith("127.0.0.1:"), "цель REALITY — только локальный nginx"
assert c["log"]["access"] == "none", "журнал доступа должен быть выключен (П5)"
PY
  install -d -m 700 /etc/pc-tunnel-xray
  b=$(backup /etc/pc-tunnel-xray/config.json /etc/systemd/system/tunnel-xray.service); say "бэкап: $b"
  install -m 600 "$W/xray-server.json" /etc/pc-tunnel-xray/config.json
  shred -u "$W/xray-server.json" 2>/dev/null || rm -f "$W/xray-server.json"
  /usr/local/bin/xray run -test -c /etc/pc-tunnel-xray/config.json 2>&1 | grep -vi -E 'privatekey|password' | tail -2
  cat > /etc/systemd/system/tunnel-xray.service <<'EOF'
[Unit]
Description=Tau-VPN channel tcp: Xray VLESS+REALITY+XHTTP on 443/TCP
After=network-online.target nginx.service
Wants=network-online.target

[Service]
Type=simple
LoadCredential=config.json:/etc/pc-tunnel-xray/config.json
ExecStart=/usr/local/bin/xray run -c %d/config.json
Restart=always
RestartSec=2
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
MemoryMax=256M
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable tunnel-xray >/dev/null 2>&1
  systemctl restart tunnel-xray
  sleep 2
  say "служба tunnel-xray: $(systemctl is-active tunnel-xray); слушает: $(ss -Hltnp 'sport = :443' | awk '{print $4}' | paste -sd' ')"
  journalctl -u tunnel-xray -n 5 --no-pager -o cat | grep -viE 'privatekey|password' || true
  ;;

status)
  echo "xray: $(/usr/local/bin/xray version 2>/dev/null | head -1)"
  echo "служба tunnel-xray: $(systemctl is-active tunnel-xray 2>/dev/null) (enabled: $(systemctl is-enabled tunnel-xray 2>/dev/null)); память: $(systemctl show tunnel-xray -p MemoryCurrent --value 2>/dev/null)"
  echo "nginx: $(systemctl is-active nginx 2>/dev/null); certbot.timer: $(systemctl is-active certbot.timer 2>/dev/null)"
  echo "слушают 80/443/8443: $(ss -Hltn '( sport = :80 or sport = :443 or sport = :8443 )' | awk '{print $4}' | paste -sd' ')"
  echo "mptcp: $(sysctl -n net.mptcp.enabled 2>/dev/null)"
  journalctl -u tunnel-xray -n 5 --no-pager -o cat 2>/dev/null | grep -viE 'privatekey|password' || true
  ;;

uninstall)
  systemctl disable --now tunnel-xray >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/tunnel-xray.service
  systemctl daemon-reload
  say "служба tunnel-xray удалена; /usr/local/bin/xray, /etc/pc-tunnel-xray, nginx и сертификат оставлены"
  say "полный откат nginx: rm /etc/nginx/sites-enabled/pc-tunnel-site; systemctl disable --now nginx"
  ;;

*) echo "неизвестная стадия: $STAGE"; exit 2 ;;
esac
