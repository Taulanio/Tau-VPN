#!/usr/bin/env bash
# Tau-VPN · базовая настройка сервера (Ubuntu 24.04 LTS; Debian не проверен и не рекомендуется). Идемпотентно.
# Бэкапы: /root/pc-tunnel/backup/<время>-<стадия>/ (полные пути внутри).
# Стадии:
#   key <файл.pub>  — добавить публичный ключ в /root/.ssh/authorized_keys
#   base            — sysctl (BBR, fq, пересылка IPv4), журнал только в памяти, лишние службы выключены,
#                     обновления безопасности ставятся сами без перезагрузки. Файрвол здесь НЕ трогается
#                     (он необязателен: server/firewall.sh on)
#   nopass          — sshd: вход только по ключу (00-pc-tunnel.conf побеждает: в sshd первое значение главнее)
#   disarm          — снять «мёртвую руку» (автооткат)
#   status          — показать состояние
#   reboot          — перезагрузка через 3 с
# «Мёртвая рука»: nopass ставит таймер на 600 с, который сам вернёт вход по паролю, если после изменения
# не удалось войти заново по ключу и вызвать disarm (scripts/deploy_server.py делает это сам).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
STAGE="${1:-status}"
W=/root/pc-tunnel
BK="$W/backup/$(date +%Y%m%d-%H%M%S)-harden-$STAGE"
say(){ echo "[harden:$STAGE] $*"; }
backup(){ mkdir -p "$BK"; for f in "$@"; do [ -e "$f" ] && cp -a --parents "$f" "$BK/"; done; say "бэкап: $BK"; }

arm_deadman(){ # $1 = секунды, $2 = команда отката
  systemctl stop tunnel-deadman.timer >/dev/null 2>&1 || true
  systemctl reset-failed tunnel-deadman.service tunnel-deadman.timer >/dev/null 2>&1 || true
  systemd-run --quiet --unit=tunnel-deadman --on-active="$1" --timer-property=AccuracySec=1s \
    /bin/sh -c "$2; echo 'pc-tunnel deadman fired' | systemd-cat -t pc-tunnel"
  say "мёртвая рука: автооткат через $1 с, если не будет disarm"
}

case "$STAGE" in
key)
  pub="${2:?нужен файл .pub}"
  install -d -m 700 /root/.ssh
  touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys
  line="$(tr -d '\r' < "$pub")"
  [[ "$line" =~ ^ssh-ed25519\  ]] || { say "это не публичный ключ ssh-ed25519"; exit 1; }
  grep -qxF "$line" /root/.ssh/authorized_keys || echo "$line" >> /root/.ssh/authorized_keys
  rm -f "$pub"
  say "ключей в authorized_keys: $(wc -l < /root/.ssh/authorized_keys)"
  ;;

base)
  backup /etc/sysctl.d /etc/systemd/journald.conf.d /etc/apt/apt.conf.d
  apt-get update -qq
  apt-get install -y -qq nftables curl ca-certificates python3 unattended-upgrades >/dev/null

  cat > /etc/sysctl.d/90-pc-tunnel.conf <<'EOF'
# Tau-VPN: BBR на сервере — к ПК данные идут с BBR (Р-16); пересылка нужна каналу udp (NAT из туннеля)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 0
EOF
  sysctl --system >/dev/null
  say "sysctl: $(sysctl -n net.ipv4.tcp_congestion_control) $(sysctl -n net.core.default_qdisc) ip_forward=$(sysctl -n net.ipv4.ip_forward)"

  mkdir -p /etc/systemd/journald.conf.d
  cat > /etc/systemd/journald.conf.d/90-pc-tunnel.conf <<'EOF'
# Tau-VPN: журнал только в памяти, не дольше 2 суток, без передачи в syslog. После перезагрузки пусто.
[Journal]
Storage=volatile
RuntimeMaxUse=64M
MaxRetentionSec=2day
ForwardToSyslog=no
EOF
  systemctl restart systemd-journald
  rm -rf /var/log/journal/* 2>/dev/null || true
  say "journald: только в памяти"

  for s in rsyslog.service syslog.socket ModemManager.service udisks2.service upower.service multipathd.service multipathd.socket; do
    systemctl disable --now "$s" >/dev/null 2>&1 || true
  done
  # старые текстовые журналы с адресами входов
  rm -f /var/log/auth.log* /var/log/syslog* /var/log/kern.log* /var/log/messages* 2>/dev/null || true
  : > /var/log/btmp 2>/dev/null || true
  say "выключены: rsyslog, ModemManager, udisks2, upower, multipathd; старые auth/syslog удалены"

  cat > /etc/apt/apt.conf.d/52pc-tunnel-unattended <<'EOF'
// Tau-VPN: обновления безопасности ставятся сами, перезагрузка — только вручную
Unattended-Upgrade::Automatic-Reboot "false";
EOF
  [ -e /etc/apt/apt.conf.d/20auto-upgrades ] || printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
  # автообновления: пакет должен стоять, а таймеры apt — работать (на минимальных образах хостеров их нет)
  systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
  say "автообновления безопасности: unattended-upgrades $(dpkg-query -W -f='${Version}' unattended-upgrades 2>/dev/null || echo нет); apt-daily-upgrade.timer: $(systemctl is-active apt-daily-upgrade.timer || true)"
  # ufw не нужен: правила (если включены) — только в /etc/nftables.conf (server/firewall.sh)
  ufw disable >/dev/null 2>&1 || true
  systemctl disable --now ufw >/dev/null 2>&1 || true
  ;;

nopass)
  [ -s /root/.ssh/authorized_keys ] || { say "ключей нет — отказ"; exit 1; }
  backup /etc/ssh/sshd_config /etc/ssh/sshd_config.d
  install -d -m 755 /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/00-pc-tunnel.conf <<'EOF'
# Tau-VPN: вход только по ключу. Файл 00-* читается первым, а в sshd первое значение главнее.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
X11Forwarding no
AllowAgentForwarding no
MaxAuthTries 3
LoginGraceTime 20
EOF
  grep -qE '^\s*Include\s+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config || { say "в sshd_config нет Include sshd_config.d — отказ"; rm -f /etc/ssh/sshd_config.d/00-pc-tunnel.conf; exit 1; }
  sshd -t
  arm_deadman 600 'rm -f /etc/ssh/sshd_config.d/00-pc-tunnel.conf; systemctl reload ssh || systemctl reload sshd'
  systemctl reload ssh 2>/dev/null || systemctl reload sshd
  say "sshd: $(sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) ' | tr '\n' ' ')"
  ;;

disarm)
  systemctl stop tunnel-deadman.timer >/dev/null 2>&1 || true
  systemctl reset-failed tunnel-deadman.service tunnel-deadman.timer >/dev/null 2>&1 || true
  say "мёртвая рука снята"
  ;;

status)
  echo "ядро: $(uname -r); загружено: $(uptime -p)"
  echo "sshd: $(sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|port) ' | tr '\n' ' ')"
  echo "sysctl: $(sysctl -n net.ipv4.tcp_congestion_control) $(sysctl -n net.core.default_qdisc) ip_forward=$(sysctl -n net.ipv4.ip_forward)"
  echo "journald: $(grep -h '^Storage' /etc/systemd/journald.conf.d/*.conf 2>/dev/null | paste -sd' ')"
  for s in rsyslog ModemManager udisks2 upower multipathd ufw unattended-upgrades; do printf '%s=%s ' "$s" "$(systemctl is-active $s 2>/dev/null)"; done; echo
  echo "мёртвая рука: $(systemctl is-active tunnel-deadman.timer 2>/dev/null || true)"
  echo "слушают снаружи:"; ss -tulpnH | grep -vE '127\.0\.0\.|\[::1\]|%lo' || true
  ;;

reboot)
  systemd-run --quiet --on-active=3 /bin/systemctl reboot
  say "перезагрузка через 3 с"
  ;;

*) echo "неизвестная стадия: $STAGE"; exit 2 ;;
esac
