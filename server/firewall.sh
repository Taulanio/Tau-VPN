#!/usr/bin/env bash
# Tau-VPN · правила nftables. Этот скрипт — единственный владелец /etc/nftables.conf.
# Пересылка и NAT для туннеля включены всегда (без них канал udp не выходит в интернет).
# Фильтр входящих (input) НЕОБЯЗАТЕЛЕН: по умолчанию вход открыт, как у хостера. Включить — `on`:
# снаружи тогда открыты только SSH, 80/443 (сайт и канал tcp) и UDP-порт AWG; всё остальное отброшено.
# Стадии:
#   apply   — записать правила по текущему выбору (/etc/pc-tunnel/firewall: on|off) и применить
#   on      — включить фильтр входящих («мёртвая рука» 300 с: без disarm правила вернутся сами)
#   off     — выключить фильтр входящих
#   disarm  — снять автооткат после `on`
#   status
set -euo pipefail
STAGE="${1:-status}"
W=/root/pc-tunnel
say(){ echo "[firewall:$STAGE] $*"; }
[ -s /etc/pc-tunnel/net.env ] || { say "нет /etc/pc-tunnel/net.env — сначала server/awg.sh setup"; exit 1; }
# shellcheck disable=SC1091
. /etc/pc-tunnel/net.env
MODE="$(cat /etc/pc-tunnel/firewall 2>/dev/null || echo off)"
WAN="$(ip -4 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')"
[ -n "$WAN" ] || { say "не найден интерфейс с маршрутом по умолчанию"; exit 1; }
SSH_PORTS="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | paste -sd, -)"
SSH_PORTS="${SSH_PORTS:-22}"

write_rules(){
  local input
  if [ "$1" = on ]; then
    input="    type filter hook input priority filter; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto icmp accept
    meta l4proto ipv6-icmp accept
    tcp dport { $SSH_PORTS } accept
    tcp dport { 80, 443 } accept
    udp dport $PORT accept
    iifname \"awg0\" ip saddr $NET.0/24 accept"
  else
    input="    type filter hook input priority filter; policy accept;"
  fi
  cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
# Tau-VPN — единственный источник правил файрвола этого сервера (пишет server/firewall.sh, не править вручную).
# Фильтр входящих: $1. Пересылка — только из туннеля наружу, только IPv4.
flush ruleset

table inet pctunnel {
  chain input {
$input
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    tcp flags syn tcp option maxseg size set rt mtu
    iifname "awg0" oifname "$WAN" ip saddr $NET.0/24 accept
  }
}

table ip pctunnelnat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$WAN" ip saddr $NET.0/24 masquerade
  }
}
EOF
  nft -c -f /etc/nftables.conf
  nft -f /etc/nftables.conf
  systemctl enable --now nftables >/dev/null 2>&1 || true
}

case "$STAGE" in
apply)
  write_rules "$MODE"
  say "правила применены (вход: $MODE, внешний интерфейс: $WAN, сеть $NET.0/24)"
  ;;
on)
  mkdir -p "$W/backup"; cp -a /etc/nftables.conf "$W/backup/nftables.conf.before-on" 2>/dev/null || true
  echo on > /etc/pc-tunnel/firewall
  systemctl stop tunnel-fw-deadman.timer >/dev/null 2>&1 || true
  systemctl reset-failed tunnel-fw-deadman.service tunnel-fw-deadman.timer >/dev/null 2>&1 || true
  systemd-run --quiet --unit=tunnel-fw-deadman --on-active=300 --timer-property=AccuracySec=1s \
    /bin/sh -c "echo off > /etc/pc-tunnel/firewall; bash '$(cd "$(dirname "$0")" && pwd)/firewall.sh' apply"
  write_rules on
  say "фильтр входящих включён (SSH: $SSH_PORTS, 80/443, UDP $PORT). Автооткат через 300 с, если не будет disarm"
  ;;
off)
  echo off > /etc/pc-tunnel/firewall
  write_rules off
  say "фильтр входящих выключен"
  ;;
disarm)
  systemctl stop tunnel-fw-deadman.timer >/dev/null 2>&1 || true
  systemctl reset-failed tunnel-fw-deadman.service tunnel-fw-deadman.timer >/dev/null 2>&1 || true
  say "автооткат снят; фильтр входящих: $(cat /etc/pc-tunnel/firewall 2>/dev/null || echo off)"
  ;;
status)
  echo "фильтр входящих: $MODE; внешний интерфейс: $WAN; таблицы: $(nft list tables | tr '\n' ' ')"
  echo "автооткат: $(systemctl is-active tunnel-fw-deadman.timer 2>/dev/null || true)"
  ;;
*) echo "неизвестная стадия: $STAGE"; exit 2 ;;
esac
