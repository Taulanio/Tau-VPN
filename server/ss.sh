#!/usr/bin/env bash
# Tau-VPN · канал udp: Shadowsocks-2022 ВНУТРИ туннеля AWG (слушает только <NET>.1) — Р-16.
# Зачем: TCP заканчивается на сервере, к ПК данные идут с BBR сервера. Без этого серверы с CUBIC
# на пути с потерями дают ~1 Мбит/с, с этим — ~37 Мбит/с (замер Р-16).
# Стадии:
#   install <sha256 ssserver>  — проверить и поставить /usr/local/bin/ssserver (загружен в /root/pc-tunnel/ssserver)
#   setup                      — конфиг из /root/pc-tunnel/ss-server.json → /etc/pc-tunnel-ss/config.json (0600), служба tunnel-ss
#   status | uninstall
# Пишет: /usr/local/bin/ssserver, /etc/pc-tunnel-ss/config.json, /etc/systemd/system/tunnel-ss.service
set -euo pipefail
STAGE="${1:-status}"
W=/root/pc-tunnel
say(){ echo "[ss:$STAGE] $*"; }

case "$STAGE" in
install)
  want="${2:?нужен sha256 ssserver}"
  got="$(sha256sum "$W/ssserver" | cut -c1-64)"
  [ "$got" = "$want" ] || { say "SHA256 ssserver не совпал: $got"; exit 1; }
  install -m 0755 "$W/ssserver" /usr/local/bin/ssserver
  rm -f "$W/ssserver"
  say "ssserver: $(/usr/local/bin/ssserver --version 2>&1 | head -1)"
  ;;

setup)
  [ -s "$W/ss-server.json" ] || { say "нет $W/ss-server.json"; exit 1; }
  [ -s /etc/pc-tunnel/net.env ] || { say "нет /etc/pc-tunnel/net.env — сначала server/awg.sh setup"; exit 1; }
  . /etc/pc-tunnel/net.env
  grep -q "\"server\": *\"$NET.1\"" "$W/ss-server.json" || { say "конфиг должен слушать только $NET.1"; exit 1; }
  install -d -m 700 /etc/pc-tunnel-ss
  install -m 600 "$W/ss-server.json" /etc/pc-tunnel-ss/config.json
  shred -u "$W/ss-server.json" 2>/dev/null || rm -f "$W/ss-server.json"
  cat > /etc/systemd/system/tunnel-ss.service <<'EOF'
[Unit]
Description=Tau-VPN channel udp: Shadowsocks-2022 inside the AWG tunnel (tunnel address only)
After=tunnel-awg.service
BindsTo=tunnel-awg.service

[Service]
Type=simple
Environment=RUST_LOG=warn
LoadCredential=config:/etc/pc-tunnel-ss/config.json
ExecStart=/usr/local/bin/ssserver -c %d/config
Restart=always
RestartSec=2
DynamicUser=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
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
MemoryMax=128M
LimitNOFILE=65536

[Install]
WantedBy=tunnel-awg.service multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now tunnel-ss >/dev/null 2>&1
  sleep 1
  say "служба tunnel-ss: $(systemctl is-active tunnel-ss)"
  ;;

status)
  echo "служба tunnel-ss: $(systemctl is-active tunnel-ss 2>/dev/null) (enabled: $(systemctl is-enabled tunnel-ss 2>/dev/null))"
  echo "слушает: $(ss -tulpnH | grep ssserver | awk '{print $1, $5}' | tr '\n' ' ')"
  echo "память: $(systemctl show tunnel-ss -p MemoryCurrent --value 2>/dev/null)"
  journalctl -u tunnel-ss -n 5 --no-pager -o cat 2>/dev/null | grep -viE 'password|key' || true
  ;;

uninstall)
  systemctl disable --now tunnel-ss >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/tunnel-ss.service
  systemctl daemon-reload
  say "служба удалена; /usr/local/bin/ssserver и /etc/pc-tunnel-ss оставлены (удалить вручную при необходимости)"
  ;;

*) echo "неизвестная стадия: $STAGE"; exit 2 ;;
esac
