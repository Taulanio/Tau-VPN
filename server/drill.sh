#!/usr/bin/env bash
# Tau-VPN · учения на сервере. Каждое учение снимается само (таймер systemd), даже если SSH оборвался.
#   udp-block <сек>   — закрыть входящий UDP на порт AWG (умирают каналы udp и awg, жив только tcp на 443)
#   xray-stop <сек>   — остановить tunnel-xray (умирает tcp, udp должен остаться)
#   clear             — снять всё немедленно
#   status
# Блокировка — отдельная таблица nftables `inet pctunneldrill`, основные правила (NAT канала udp) не трогаются.
# Запуск идёт через 5 с после команды: SSH через туннель (awg) успевает закрыться сам.
set -euo pipefail
STAGE="${1:-status}"
SEC="${2:-150}"
say(){ echo "[drill:$STAGE] $*"; }
[[ "$SEC" =~ ^[0-9]+$ ]] && [ "$SEC" -ge 10 ] && [ "$SEC" -le 600 ] || { say "длительность 10–600 с"; exit 2; }

case "$STAGE" in
udp-block)
  P=$(awg show awg0 listen-port)
  systemctl reset-failed tunnel-drill tunnel-drill-guard >/dev/null 2>&1 || true
  systemd-run --quiet --unit=tunnel-drill --collect bash -c "
    sleep 5
    nft add table inet pctunneldrill
    nft 'add chain inet pctunneldrill in { type filter hook input priority -10; }'
    nft add rule inet pctunneldrill in udp dport $P drop
    sleep $SEC
    nft delete table inet pctunneldrill"
  systemd-run --quiet --unit=tunnel-drill-guard --collect --on-active=$((SEC + 60)) nft delete table inet pctunneldrill
  say "через 5 с UDP на порт AWG закрыт на $SEC с; страховка снимет через $((SEC + 60)) с"
  ;;
xray-stop)
  systemctl reset-failed tunnel-drill tunnel-drill-guard >/dev/null 2>&1 || true
  systemd-run --quiet --unit=tunnel-drill --collect bash -c "sleep 5; systemctl stop tunnel-xray; sleep $SEC; systemctl start tunnel-xray"
  systemd-run --quiet --unit=tunnel-drill-guard --collect --on-active=$((SEC + 60)) systemctl start tunnel-xray
  say "через 5 с tunnel-xray остановлен на $SEC с; страховка запустит через $((SEC + 60)) с"
  ;;
clear)
  systemctl stop tunnel-drill tunnel-drill-guard.timer >/dev/null 2>&1 || true
  nft delete table inet pctunneldrill 2>/dev/null || true
  systemctl start tunnel-xray
  say "снято"
  ;;
status)
  echo "таблица pctunneldrill: $(nft list table inet pctunneldrill >/dev/null 2>&1 && echo ЕСТЬ || echo нет)"
  echo "учение: $(systemctl is-active tunnel-drill 2>/dev/null || true); страховка: $(systemctl is-active tunnel-drill-guard.timer 2>/dev/null || true)"
  for s in tunnel-awg tunnel-ss tunnel-xray unbound nginx; do printf '%s=%s ' "$s" "$(systemctl is-active $s)"; done; echo
  ;;
*) say "неизвестная стадия"; exit 2 ;;
esac
