#!/bin/bash
# Tau-VPN: системный прокси macOS для активной сетевой службы (необязательно; по умолчанию программы
# ходят через переменные окружения, см. client/run.sh).
#
#   bash client/macos-proxy.sh on      включить HTTP, HTTPS и SOCKS-прокси 127.0.0.1:8891 (PC_TUNNEL_PORT) для активной службы
#   bash client/macos-proxy.sh off     выключить эти три прокси
#   bash client/macos-proxy.sh status  показать состояние
#
# Активная служба: интерфейс маршрута по умолчанию (route -n get default) -> служба из
# networksetup -listnetworkserviceorder. Обходы: localhost, 127.0.0.1, *.local.
# Внимание: если туннель не работает, при включённом прокси у программ, которые его учитывают, сети нет
# (так и задумано). Выключить: bash client/macos-proxy.sh off.
set -u
PORT="${PC_TUNNEL_PORT:-8891}"
HOST="127.0.0.1"
NS=/usr/sbin/networksetup

active_service() {
  local ifc svc
  ifc="$(/sbin/route -n get default 2>/dev/null | /usr/bin/awk '/interface:/ { print $2; exit }')"
  [ -n "$ifc" ] || { echo "нет маршрута по умолчанию (нет сети?)" >&2; return 1; }
  svc="$($NS -listnetworkserviceorder | /usr/bin/awk -v dev="$ifc" '
    /^\([0-9]+\)/ { sub(/^\([0-9]+\) /, ""); name = $0 }
    /Hardware Port:/ && index($0, "Device: " dev ")") { print name; exit }')"
  [ -n "$svc" ] || { echo "для интерфейса $ifc не найдена сетевая служба" >&2; return 1; }
  echo "$svc"
}

SVC="$(active_service)" || exit 1

case "${1:-status}" in
  on)
    $NS -setwebproxy "$SVC" "$HOST" "$PORT" off &&
    $NS -setsecurewebproxy "$SVC" "$HOST" "$PORT" off &&
    $NS -setsocksfirewallproxy "$SVC" "$HOST" "$PORT" off &&
    $NS -setproxybypassdomains "$SVC" localhost 127.0.0.1 "*.local" &&
    $NS -setwebproxystate "$SVC" on &&
    $NS -setsecurewebproxystate "$SVC" on &&
    $NS -setsocksfirewallproxystate "$SVC" on || { echo "networksetup не удался (нужны права администратора? попробуйте ещё раз и подтвердите запрос)" >&2; exit 1; }
    echo "системный прокси ВКЛЮЧЁН для службы «$SVC»: $HOST:$PORT (HTTP, HTTPS, SOCKS); обходы: localhost 127.0.0.1 *.local"
    ;;
  off)
    $NS -setwebproxystate "$SVC" off &&
    $NS -setsecurewebproxystate "$SVC" off &&
    $NS -setsocksfirewallproxystate "$SVC" off || { echo "networksetup не удался" >&2; exit 1; }
    echo "системный прокси ВЫКЛЮЧЕН для службы «$SVC»"
    ;;
  status)
    echo "активная служба: $SVC"
    echo "--- HTTP";  $NS -getwebproxy "$SVC"
    echo "--- HTTPS"; $NS -getsecurewebproxy "$SVC"
    echo "--- SOCKS"; $NS -getsocksfirewallproxy "$SVC"
    echo "--- обходы"; $NS -getproxybypassdomains "$SVC"
    ;;
  *) echo "использование: bash client/macos-proxy.sh on|off|status" >&2; exit 2 ;;
esac
