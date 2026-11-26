#!/usr/bin/env bash
# Tau-VPN · приватность сервера.
# Стадии:
#   dns     — свой рекурсивный резолвер unbound (без ECS, без журналов, DNSSEC) на 127.0.0.1 и <NET>.1 (DNS внутри туннеля);
#             весь сервер резолвит только через него: /etc/resolv.conf → 127.0.0.1, nsswitch hosts: files dns,
#             systemd-resolved выключен (DNS хостера больше не используется) — П2
#   logs    — journald только в памяти (2 суток), rsyslog выключен, старые журналы на диске удалены,
#             журналы входов (wtmp/btmp/lastlog, у новых систем wtmpdb/lastlog2) стираются при установке и затем каждые
#             10 минут таймером tunnel-wipe-logins: адрес ПК при входе по SSH на диске не копится — П5
#   wipe-logins — стереть журналы входов сейчас (и поставить таймер, если его нет)
#   wait-online — только замена ожидания сети при загрузке (входит в dns)
#   scan    — где на сервере записан текущий адрес ПК (берётся из awg show — адрес не печатается, только файлы)
#   status
# Откат dns:  bash privacy.sh undo-dns   (вернуть symlink resolv.conf, nsswitch, включить systemd-resolved)
# Поддерживается Ubuntu 24.04 LTS. Debian не проверен и не рекомендуется (ветки dhclient/ifupdown не отлажены).
# Бэкапы: /root/pc-tunnel/backup/privacy-<время>/
set -euo pipefail
STAGE="${1:-status}"
W=/root/pc-tunnel
BK="$W/backup/privacy-$(date +%Y%m%d-%H%M%S)-$STAGE"
say(){ echo "[privacy:$STAGE] $*"; }
net(){ [ -s /etc/pc-tunnel/net.env ] || { say "нет /etc/pc-tunnel/net.env — сначала server/awg.sh setup"; exit 1; }; . /etc/pc-tunnel/net.env; }
backup(){ mkdir -p "$BK"; for f in "$@"; do [ -e "$f" ] || [ -L "$f" ] && cp -a --parents "$f" "$BK/" 2>/dev/null || true; done; say "бэкап: $BK"; }
q(){ dig +time=3 +tries=1 +short "$@" 2>&1 | head -2 | paste -sd' '; }
wait_online(){
  # systemd 259: systemd-networkd-wait-online подключается к systemd-resolved (io.systemd.Resolve.Monitor) и без него
  # падает при каждой загрузке (найдено на учении с перезагрузкой). Замена: ждать маршрут по умолчанию, не дольше 30 с.
  # Только если сетью управляет systemd-networkd (Ubuntu 24.04); при ifupdown (Debian) эту службу не трогаем.
  systemctl is-enabled -q systemd-networkd.service 2>/dev/null || { say "systemd-networkd не используется — ожидание сети не меняю"; return 0; }
  mkdir -p /etc/systemd/system/systemd-networkd-wait-online.service.d
  cat > /etc/systemd/system/systemd-networkd-wait-online.service.d/90-pc-tunnel.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/bin/sh -c 'i=0; while [ $i -lt 60 ]; do ip -4 route show default | grep -q . && exit 0; i=$((i+1)); sleep 0.5; done; exit 0'
EOF
  systemctl daemon-reload
  systemctl reset-failed systemd-networkd-wait-online.service 2>/dev/null || true
  systemctl restart systemd-networkd-wait-online.service
  say "ожидание сети при загрузке: $(systemctl is-active systemd-networkd-wait-online.service) (без systemd-resolved)"
}

wipe_logins(){
  for f in /var/log/wtmp /var/log/btmp /var/log/lastlog; do if [ -f "$f" ] && [ ! -L "$f" ]; then : > "$f"; fi; done
  rm -f /var/log/wtmp.[0-9]* /var/log/btmp.[0-9]* /var/log/wtmp-* /var/log/btmp-* 2>/dev/null || true
  # новые системы (Debian 13, Ubuntu 25.04+): входы пишутся в базы SQLite, модули создадут их заново
  rm -f /var/lib/wtmpdb/wtmp.db* /var/lib/lastlog/lastlog2.db* 2>/dev/null || true
}
install_wipe_timer(){
  cat > /usr/local/sbin/pc-tunnel-wipe-logins <<'EOF'
#!/bin/sh
# Tau-VPN (П5): стереть журналы входов — в них остаётся адрес, с которого заходили по SSH
for f in /var/log/wtmp /var/log/btmp /var/log/lastlog; do if [ -f "$f" ] && [ ! -L "$f" ]; then : > "$f"; fi; done
rm -f /var/log/wtmp.[0-9]* /var/log/btmp.[0-9]* /var/log/wtmp-* /var/log/btmp-* 2>/dev/null
rm -f /var/lib/wtmpdb/wtmp.db* /var/lib/lastlog/lastlog2.db* 2>/dev/null
exit 0
EOF
  chmod 755 /usr/local/sbin/pc-tunnel-wipe-logins
  printf '[Unit]\nDescription=Tau-VPN: wipe login records\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/pc-tunnel-wipe-logins\n' > /etc/systemd/system/tunnel-wipe-logins.service
  printf '[Unit]\nDescription=Tau-VPN: wipe login records every 10 min\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=10min\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/tunnel-wipe-logins.timer
  systemctl daemon-reload
  systemctl enable --now tunnel-wipe-logins.timer >/dev/null 2>&1
  say "журналы входов: таймер tunnel-wipe-logins $(systemctl is-active tunnel-wipe-logins.timer || true) (каждые 10 минут)"
}

case "$STAGE" in
dns)
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -qq unbound bind9-dnsutils >/dev/null
  backup /etc/resolv.conf /etc/nsswitch.conf /etc/unbound /etc/default/unbound /etc/systemd/resolved.conf.d
  systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
  [ -f /etc/default/unbound ] && sed -i -E 's/^(RESOLVCONF|RESOLVCONF_FORWARDERS)=.*/\1=false/' /etc/default/unbound
  net
  cat > /etc/unbound/unbound.conf.d/90-pc-tunnel.conf <<EOF
# Tau-VPN — свой рекурсивный резолвер. Без пересылки (forward) куда-либо: спрашивает корневые и авторитетные
# серверы сам, с IP сервера. ECS не отправляется (модуль subnetcache не включён). Журналы запросов выключены (П5).
server:
  interface: 127.0.0.1
  interface: $NET.1           # DNS внутри туннеля (клиент: dns [<NET>.1], Р-23); адреса может не быть при старте —
  ip-freebind: yes             # ip-freebind разрешает слушать заранее
  port: 53
  do-ip6: no
  access-control: 0.0.0.0/0 refuse
  access-control: 127.0.0.0/8 allow
  access-control: $NET.0/24 allow
  verbosity: 0
  log-queries: no
  log-replies: no
  log-servfail: no
  log-local-actions: no
  hide-identity: yes
  hide-version: yes
  qname-minimisation: yes
  harden-glue: yes
  harden-dnssec-stripped: yes
  aggressive-nsec: yes
  prefetch: yes
  prefetch-key: yes
  serve-expired: yes           # RFC 8767: если авторитетный сервер тормозит — отдать из кэша, не ждать
  serve-expired-ttl: 86400
  serve-expired-client-timeout: 1800
  edns-buffer-size: 1232
  num-threads: 1
  msg-cache-size: 32m
  rrset-cache-size: 64m
EOF
  mkdir -p /etc/systemd/system/unbound.service.d
  printf '[Service]\nRestart=always\nRestartSec=2\n' > /etc/systemd/system/unbound.service.d/90-pc-tunnel.conf
  unbound-checkconf >/dev/null
  systemctl daemon-reload
  systemctl enable unbound >/dev/null 2>&1
  systemctl restart unbound
  sleep 1
  a=$(q @127.0.0.1 example.com A); say "unbound 127.0.0.1: example.com → ${a:-нет ответа}"
  b=$(q @$NET.1 example.com A); say "unbound $NET.1: example.com → ${b:-нет ответа}"
  [ -n "$a" ] && [[ "$a" != *"timed out"* ]] || { say "unbound не отвечает — системный DNS НЕ переключаю"; exit 1; }
  # Весь сервер — только через unbound
  # dhclient (не Ubuntu 24.04) перезаписывает resolv.conf при продлении аренды — запрещаем ему это
  if [ -d /etc/dhcp/dhclient-enter-hooks.d ] || command -v dhclient >/dev/null 2>&1; then
    mkdir -p /etc/dhcp/dhclient-enter-hooks.d
    printf '# Tau-VPN: не трогать resolv.conf (DNS — свой unbound)\nmake_resolv_conf(){ :; }\n' > /etc/dhcp/dhclient-enter-hooks.d/90-pc-tunnel
  fi
  rm -f /etc/resolv.conf
  printf '# Tau-VPN: весь сервер резолвит через свой unbound. Откат: privacy.sh undo-dns\nnameserver 127.0.0.1\noptions edns0 trust-ad\n' > /etc/resolv.conf
  sed -i -E 's/^hosts:.*/hosts:          files dns/' /etc/nsswitch.conf
  systemctl disable --now systemd-resolved >/dev/null 2>&1 || true
  # ssserver и Xray запоминают DNS при запуске: без перезапуска ssserver ходил в выключенный 127.0.0.53
  for s in tunnel-ss tunnel-xray; do systemctl is-active -q "$s" && systemctl restart "$s"; done
  wait_online
  say "resolv.conf → 127.0.0.1; nsswitch: $(grep '^hosts:' /etc/nsswitch.conf | tr -s ' '); systemd-resolved: $(systemctl is-active systemd-resolved || true)"
  say "проверка через систему: $(getent ahostsv4 example.com | head -1 | awk '{print $1}')"
  say "DNSSEC: $(dig +time=3 +tries=1 @127.0.0.1 example.com A +dnssec | grep -o ' ad' | head -1 | tr -d ' ' || true) (ad = проверено)"
  ;;

wait-online) wait_online ;;

undo-dns)
  rm -f /etc/dhcp/dhclient-enter-hooks.d/90-pc-tunnel
  if systemctl cat systemd-resolved.service >/dev/null 2>&1; then
    rm -f /etc/resolv.conf
    ln -s ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    sed -i -E 's/^hosts:.*/hosts:          files resolve [!UNAVAIL=return] dns/' /etc/nsswitch.conf
    systemctl enable --now systemd-resolved >/dev/null 2>&1
  else
    # нет systemd-resolved: вернуть сохранённую копию resolv.conf из самого раннего бэкапа dns
    last=$(ls -d "$W"/backup/privacy-*-dns 2>/dev/null | sort | head -1 || true)
    if [ -n "$last" ] && [ -e "$last/etc/resolv.conf" ]; then rm -f /etc/resolv.conf; cp -a "$last/etc/resolv.conf" /etc/resolv.conf
    else say "нет systemd-resolved и нет копии resolv.conf — впишите nameserver вручную"; fi
  fi
  rm -f /etc/systemd/system/systemd-networkd-wait-online.service.d/90-pc-tunnel.conf; systemctl daemon-reload
  say "системный DNS возвращён (systemd-resolved: $(systemctl is-active systemd-resolved)); unbound оставлен"
  ;;

logs)
  backup /etc/systemd/journald.conf.d
  mkdir -p /etc/systemd/journald.conf.d
  cat > /etc/systemd/journald.conf.d/90-pc-tunnel.conf <<'EOF'
# Tau-VPN (П5): журнал только в памяти, не дольше 2 суток, без передачи в syslog. После перезагрузки пусто.
[Journal]
Storage=volatile
RuntimeMaxUse=64M
MaxRetentionSec=2day
ForwardToSyslog=no
EOF
  systemctl restart systemd-journald
  systemctl disable --now rsyslog >/dev/null 2>&1 || true
  # Старые журналы на диске (там адреса входов по SSH и тысячи попыток подбора пароля)
  rm -rf /var/log/journal/*
  rm -f /var/log/auth.log* /var/log/syslog* /var/log/kern.log* /var/log/messages* 2>/dev/null || true
  wipe_logins
  install_wipe_timer
  for f in /var/log/nginx/*.log; do [ -f "$f" ] && : > "$f"; done
  rm -f /var/log/nginx/*.gz /var/log/nginx/*.log.[0-9]* 2>/dev/null || true
  say "journald: $(journalctl --header 2>/dev/null | grep -m1 'File path' | awk '{print $3}' | sed 's#/[^/]*$##'); rsyslog: $(systemctl is-active rsyslog || true)"
  say "на диске в /var/log/journal: $(ls -A /var/log/journal 2>/dev/null | wc -l) файлов"
  ;;

wipe-logins) wipe_logins; install_wipe_timer ;;

scan)
  ip=$(awg show awg0 endpoints 2>/dev/null | awk '{print $2}' | sed 's/:[0-9]*$//' | grep -E '^[0-9.]+$' | head -1 || true)
  [ -n "$ip" ] || { say "нет активного адреса пира AWG — сканировать нечего"; exit 0; }
  say "ищу текущий адрес ПК (сам адрес не печатается)…"
  hits=$(grep -rIlaF --exclude-dir=proc --exclude-dir=sys "$ip" /var/log /var/lib /run/log /etc /root /home /tmp 2>/dev/null || true)
  if [ -z "$hits" ]; then say "не найден ни в одном файле"; else echo "$hits" | sed 's/^/  найден в: /'; fi
  jn=$(journalctl --no-pager -o cat 2>/dev/null | grep -cF "$ip" || true); say "в журнале (в памяти): $jn строк"
  ;;

status)
  echo "unbound: $(systemctl is-active unbound 2>/dev/null); слушает: $(ss -Hlun 'sport = :53' | awk '{print $4}' | paste -sd' ')"
  echo "resolv.conf: $(grep -v '^#' /etc/resolv.conf | paste -sd' '); systemd-resolved: $(systemctl is-active systemd-resolved 2>/dev/null || true)"
  echo "журналы входов: таймер tunnel-wipe-logins $(systemctl is-active tunnel-wipe-logins.timer 2>/dev/null || true); wtmp $(stat -c %s /var/log/wtmp 2>/dev/null || echo -) байт"
  echo "journald: $(grep -h '^Storage' /etc/systemd/journald.conf.d/*.conf 2>/dev/null | paste -sd' '); rsyslog: $(systemctl is-active rsyslog 2>/dev/null || true)"
  ;;

*) echo "неизвестная стадия: $STAGE"; exit 2 ;;
esac
