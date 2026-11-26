#!/usr/bin/env bash
# Tau-VPN · невидимая база: AmneziaWG 3 на сервере (userspace amneziawg-go, без модуля ядра, без Docker).
# Все ключи и параметры создаются на ПК (scripts/make_client_config.py) и приходят файлом awg-server.env —
# приватный ключ клиента на сервер не попадает вовсе.
# Стадии:
#   install <sha256 amneziawg-go>  — утилиты awg из исходников (сборочные пакеты потом удаляются), бинарник amneziawg-go
#   setup                          — конфиг из /root/pc-tunnel/awg-server.env, адрес <NET>.1, служба tunnel-awg,
#                                    правила пересылки и NAT (server/firewall.sh apply)
#   status | uninstall
# Файлы: /usr/local/bin/amneziawg-go, /usr/bin/awg, /etc/amnezia/amneziawg/awg0.conf, /etc/pc-tunnel/net.env,
#        /usr/local/sbin/tunnel-awg-up, /etc/systemd/system/tunnel-awg.service
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
STAGE="${1:-status}"
W=/root/pc-tunnel
HERE="$(cd "$(dirname "$0")" && pwd)"
say(){ echo "[awg:$STAGE] $*"; }
BK="$W/backup/$(date +%Y%m%d-%H%M%S)-awg-$STAGE"
backup(){ mkdir -p "$BK"; for f in "$@"; do [ -e "$f" ] && cp -a --parents "$f" "$BK/"; done; say "бэкап: $BK"; }

case "$STAGE" in
install)
  want="${2:?нужен sha256 amneziawg-go}"
  tools_ver="${3:-}"
  got="$(sha256sum "$W/amneziawg-go" | cut -c1-64)"
  [ "$got" = "$want" ] || { say "SHA256 amneziawg-go не совпал: $got"; exit 1; }
  apt-get update -qq
  apt-get install -y -qq nftables >/dev/null
  # Снимок «до» не перезаписываем, если он остался от прерванного запуска — иначе сборочные пакеты не удалятся.
  [ -s "$W/pkgs-before" ] || dpkg-query -W -f='${Package}\n' | LC_ALL=C sort > "$W/pkgs-before"
  apt-get install -y -qq --no-install-recommends gcc make libc6-dev >/dev/null
  dpkg-query -W -f='${Package}\n' | LC_ALL=C sort > "$W/pkgs-after"
  LC_ALL=C comm -13 <(LC_ALL=C sort "$W/pkgs-before") "$W/pkgs-after" > "$W/build-deps.txt"
  rm -rf "$W/build" && mkdir -p "$W/build"
  tar -xzf "$W/amneziawg-tools.tar.gz" -C "$W/build" --strip-components=1
  make -s -C "$W/build/src" -j2 >/dev/null
  make -s -C "$W/build/src" install PREFIX=/usr WITH_WGQUICK=no WITH_SYSTEMDUNITS=no WITH_BASHCOMPLETION=no >/dev/null
  install -m 0755 "$W/amneziawg-go" /usr/local/bin/amneziawg-go
  # версия amneziawg-tools: по ней deploy_server.py решает, нужна ли переустановка
  mkdir -p /etc/pc-tunnel && printf '%s\n' "$tools_ver" > /etc/pc-tunnel/awg-tools.version
  # сборочные пакеты убираем ровно те, что поставили
  [ -s "$W/build-deps.txt" ] && apt-get purge -y -qq $(cat "$W/build-deps.txt") >/dev/null
  rm -rf "$W/build" "$W/pkgs-before" "$W/pkgs-after" "$W/amneziawg-go" "$W/amneziawg-tools.tar.gz"
  say "удалены сборочные пакеты: $(wc -l < "$W/build-deps.txt") шт."
  say "awg: $(awg --version 2>&1 | head -1)"
  say "amneziawg-go: $(/usr/local/bin/amneziawg-go --version 2>&1 | head -1)"
  ;;

setup)
  E="$W/awg-server.env"
  [ -s "$E" ] || { say "нет $E (его загружает scripts/deploy_server.py)"; exit 1; }
  # shellcheck disable=SC1090
  . "$E"
  for v in PORT SERVER_PRIV CLIENT_PUB PSK HPK S1 S2 S3 S4 NET MTU; do
    [ -n "${!v:-}" ] || { say "в awg-server.env нет $v"; exit 1; }
  done
  [[ "$NET" =~ ^10\.73\.[0-9]{1,3}$ ]] || { say "NET=$NET — ожидается 10.73.<число>"; exit 1; }
  backup /etc/amnezia /etc/pc-tunnel
  install -d -m 700 /etc/amnezia/amneziawg
  install -d -m 755 /etc/pc-tunnel
  umask 077
  cat > /etc/amnezia/amneziawg/awg0.conf <<EOF
# Tau-VPN — формат awg setconf (адрес и MTU ставит tunnel-awg-up). Секреты — только здесь.
[Interface]
PrivateKey = $SERVER_PRIV
ListenPort = $PORT
# Jc/Jmin/Jmax у сервера свои (могут отличаться от клиента). S1–S4 ≥ 12 — нужно для Header Protection;
# S4 маленький — он в каждом пакете данных.
Jc = 4
Jmin = 64
Jmax = 800
S1 = $S1
S2 = $S2
S3 = $S3
S4 = $S4
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = $HPK
ContentPaddingAddition = 0-16

[Peer]
# ПК (клиент Tau-VPN)
PublicKey = $CLIENT_PUB
PresharedKey = $PSK
AllowedIPs = $NET.2/32
EOF
  chmod 600 /etc/amnezia/amneziawg/awg0.conf
  umask 022
  # Туннельная сеть для остальных скриптов (ss.sh, privacy.sh, firewall.sh, drill.sh) — без секретов
  printf 'NET=%s\nPORT=%s\nMTU=%s\n' "$NET" "$PORT" "$MTU" > /etc/pc-tunnel/net.env
  shred -u "$E" 2>/dev/null || rm -f "$E"

  cat > /usr/local/sbin/tunnel-awg-up <<EOF
#!/bin/sh
# Tau-VPN: настроить awg0 после запуска amneziawg-go
set -e
for i in \$(seq 100); do [ -S /var/run/amneziawg/awg0.sock ] && break; sleep 0.1; done
awg setconf awg0 /etc/amnezia/amneziawg/awg0.conf
ip address replace $NET.1/24 dev awg0
ip link set awg0 mtu $MTU up
EOF
  chmod 755 /usr/local/sbin/tunnel-awg-up

  cat > /etc/systemd/system/tunnel-awg.service <<'EOF'
[Unit]
Description=Tau-VPN base: AmneziaWG 3 (userspace amneziawg-go)
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
Environment=LOG_LEVEL=error
ExecStart=/usr/local/bin/amneziawg-go -f awg0
ExecStartPost=/usr/local/sbin/tunnel-awg-up
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
  bash "$HERE/firewall.sh" apply
  systemctl daemon-reload
  systemctl enable tunnel-awg >/dev/null 2>&1
  systemctl restart tunnel-awg
  sleep 1
  say "служба: $(systemctl is-active tunnel-awg); порт UDP: $PORT; сеть $NET.0/24"
  ;;

status)
  echo "служба tunnel-awg: $(systemctl is-active tunnel-awg 2>/dev/null) (enabled: $(systemctl is-enabled tunnel-awg 2>/dev/null))"
  awg show awg0 2>/dev/null | grep -viE 'key' || echo "awg0 нет"
  ip -br addr show awg0 2>/dev/null || true
  echo "UDP слушает: $(ss -ulpnH | grep amneziawg | awk '{print $4}')"
  echo "sysctl: $(sysctl -n net.ipv4.tcp_congestion_control) ip_forward=$(sysctl -n net.ipv4.ip_forward)"
  ;;

uninstall)
  systemctl disable --now tunnel-awg >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/tunnel-awg.service /usr/local/sbin/tunnel-awg-up
  systemctl daemon-reload
  say "служба удалена; конфиг оставлен в /etc/amnezia/amneziawg (удалить вручную при необходимости)"
  ;;

*) echo "неизвестная стадия: $STAGE"; exit 2 ;;
esac
