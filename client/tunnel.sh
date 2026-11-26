#!/bin/bash
# Tau-VPN: управление клиентом на Mac (аналог client/tunnel.ps1). Без root. Системный bash 3.2 достаточно.
#
#   bash client/tunnel.sh status      что запущено, какие каналы живы, есть ли автозапуск
#   bash client/tunnel.sh start       запустить сторожа (он запустит mihomo и значок)
#   bash client/tunnel.sh stop        остановить сторожа и mihomo (значок остаётся серым)
#   bash client/tunnel.sh restart     stop, затем start (например, после нового config.yaml)
#   bash client/tunnel.sh install     автозапуск при входе: LaunchAgent org.pc-tunnel.agent и org.pc-tunnel.tray
#   bash client/tunnel.sh uninstall   убрать автозапуск (запущенное не трогает)
#
# Как это устроено:
#   - LaunchAgent пользователя ~/Library/LaunchAgents/org.pc-tunnel.agent.plist запускает client/bin/tunnel-agent
#     при входе и перезапускает его, если он упал (launchctl bootstrap gui/<uid>).
#   - Сторож сам запускает client/bin/mihomo (-d client/out) и перезапускает его, если тот упал.
#   - stop создаёт client/out/agent-stop: сторож останавливает свой mihomo и выходит; пока файл есть, сторож
#     не работает (и при входе тоже). start файл удаляет.
#   - Процессы ищутся только по полному пути к файлу в этой папке: чужие программы не трогаются.
#   - Секреты — папка secrets/ рядом с client/ (или переменная PC_TUNNEL_SECRETS).
set -u
cd "$(dirname "$0")/.." || exit 1
ROOT="$(pwd)"
BIN="$ROOT/client/bin"
AGENT="$BIN/tunnel-agent"
MIHOMO="$BIN/mihomo"
TRAY="$BIN/tunnel-tray"
STOPFILE="$ROOT/client/out/agent-stop"
STATUS="$ROOT/client/out/agent-status.json"
SECRETS="${PC_TUNNEL_SECRETS:-$ROOT/secrets}"
GROUP="TUNNEL"
API="127.0.0.1:8902"
# python для status: сначала venv проекта (.venv), потом python3 из PATH (подойдёт любой 3.8+)
PY=""
for c in "$ROOT/.venv/bin/python" "$(command -v python3 2>/dev/null || true)"; do
  if [ -n "$c" ] && [ -x "$c" ]; then PY="$c"; break; fi
done
DOMAIN="gui/$(id -u)"
LA_DIR="$HOME/Library/LaunchAgents"
LABEL_AGENT="org.pc-tunnel.agent"
LABEL_TRAY="org.pc-tunnel.tray"

# PID процессов, запущенных именно из этого файла (полный путь), через пробел
own_pids() {
  /bin/ps -axwwo pid=,comm= | /usr/bin/awk -v want="$1" '{ pid=$1; sub(/^[ \t]*[0-9]+[ \t]+/, ""); if ($0 == want) printf "%s ", pid }'
}

loaded() { /bin/launchctl print "$DOMAIN/$1" >/dev/null 2>&1; }

api_up() {
  [ -r "$SECRETS/mihomo-api-secret" ] || return 1
  /usr/bin/curl -sf --noproxy '*' -m 3 -o /dev/null -H "Authorization: Bearer $(tr -d '\r\n' < "$SECRETS/mihomo-api-secret")" "http://$API/version"
}

show_status() {
  local a m t rss
  a="$(own_pids "$AGENT")"; m="$(own_pids "$MIHOMO")"; t="$(own_pids "$TRAY")"
  if [ -n "$a" ]; then echo "сторож tunnel-agent : работает (pid ${a% })"; else echo "сторож tunnel-agent : НЕ работает"; fi
  if [ -n "$m" ]; then
    rss="$(/bin/ps -o rss= -p "${m%% *}" 2>/dev/null | tr -d ' ')"
    echo "клиент mihomo       : работает (pid ${m% }, память $(( ${rss:-0} / 1024 )) МБ)"
  else echo "клиент mihomo       : НЕ работает"; fi
  if [ -n "$t" ]; then echo "значок tunnel-tray  : работает (pid ${t% })"; else echo "значок tunnel-tray  : не запущен"; fi
  if [ -e "$STOPFILE" ]; then echo "остановлен руками   : ДА (есть client/out/agent-stop; запуск — команда start)"; else echo "остановлен руками   : нет"; fi
  if [ -f "$LA_DIR/$LABEL_AGENT.plist" ]; then
    if loaded "$LABEL_AGENT"; then echo "автозапуск          : есть ($LABEL_AGENT загружен)"; else echo "автозапуск          : файл есть, но не загружен (команда install)"; fi
  else echo "автозапуск          : нет (команда install)"; fi
  if [ -n "$PY" ] && [ -r "$SECRETS/mihomo-api-secret" ]; then
    "$PY" - "$API" "$SECRETS/mihomo-api-secret" "$GROUP" <<'PY'
import json, sys, urllib.parse, urllib.request
api, secf, group = sys.argv[1:4]
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
sec = open(secf, encoding="utf-8").read().strip()
def get(path):
    rq = urllib.request.Request("http://" + api + path, headers={"Authorization": "Bearer " + sec})
    return json.load(op.open(rq, timeout=5))
try:
    v = get("/version"); g = get("/proxies/" + urllib.parse.quote(group, safe=""))
    print("API клиента         : отвечает, mihomo", v.get("version"))
    fx = g.get("fixed")
    print("активный канал      :", g.get("now"), ("  (закреплён вручную: %s)" % fx) if fx else "")
    for n in g.get("all", []):
        p = get("/proxies/" + urllib.parse.quote(n, safe=""))
        h = p.get("history") or []
        d = h[-1].get("delay", 0) if h else 0
        print("  канал %-12s: %s" % (n, ("жив, %d мс" % d) if p.get("alive") and d > 0 else "НЕТ ответа"))
except Exception:
    print("API клиента         : НЕ отвечает")
PY
  else
    if api_up; then echo "API клиента         : отвечает (подробности — нужен python3: см. ГАЙД, шаг A1)"; else echo "API клиента         : НЕ отвечает"; fi
  fi
  if [ -f "$STATUS" ] && [ -n "$PY" ]; then
    "$PY" - "$STATUS" <<'PY'
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
print("последнее событие   :", s.get("lastEvent"))
print("сеть                :", s.get("wifi"))
PY
  fi
}

start_tunnel() {
  if [ ! -x "$AGENT" ]; then
    echo "Нет $AGENT (или он не исполняемый) — собрать: GOOS=darwin GOARCH=arm64 bash scripts/build_agent.sh (Intel: amd64)" >&2
    return 1
  fi
  mkdir -p "$ROOT/logs" "$ROOT/client/out"
  rm -f "$STOPFILE" "$ROOT/client/out/tray-stop"
  if [ -n "$(own_pids "$AGENT")" ]; then echo "сторож уже работает"
  elif [ -f "$LA_DIR/$LABEL_AGENT.plist" ]; then
    if loaded "$LABEL_AGENT"; then /bin/launchctl kickstart "$DOMAIN/$LABEL_AGENT" >/dev/null 2>&1
    else /bin/launchctl bootstrap "$DOMAIN" "$LA_DIR/$LABEL_AGENT.plist"; fi
    echo "сторож запущен через LaunchAgent"
  else
    ( cd "$BIN" && nohup "$AGENT" >>"$ROOT/logs/agent.out" 2>&1 & )
    echo "сторож запущен (автозапуска нет)"
  fi
  local i ok=0
  for i in $(seq 1 20); do sleep 1; if api_up; then ok=1; break; fi; done
  if [ $ok = 1 ]; then echo "клиент отвечает"; else echo "ВНИМАНИЕ: клиент не ответил за 20 с — смотреть logs/agent.log и logs/mihomo.log"; fi
  show_status
}

stop_tunnel() {
  mkdir -p "$ROOT/client/out"; : > "$STOPFILE"
  local i exe p
  for i in $(seq 1 15); do
    if [ -z "$(own_pids "$AGENT")" ] && [ -z "$(own_pids "$MIHOMO")" ]; then break; fi
    sleep 1
  done
  for exe in "$AGENT" "$MIHOMO"; do
    p="$(own_pids "$exe")"
    if [ -n "$p" ]; then kill -9 $p 2>/dev/null; echo "принудительно остановлен: $(basename "$exe")"; fi
  done
  echo "Туннель остановлен. Значок остаётся (серый). Запуск: client/tunnel.sh start"
}

install_tunnel() {
  if [ ! -x "$AGENT" ]; then echo "Нет $AGENT (или он не исполняемый) — собрать: bash scripts/build_agent.sh" >&2; return 1; fi
  if [ ! -x "$MIHOMO" ]; then echo "Нет $MIHOMO (или он не исполняемый): положить mihomo под macOS в client/bin/mihomo и сделать chmod +x" >&2; return 1; fi
  # файлы, скачанные браузером, помечены карантином Gatekeeper — снимаем метку с наших программ
  /usr/bin/xattr -d com.apple.quarantine "$AGENT" "$MIHOMO" "$TRAY" 2>/dev/null
  mkdir -p "$LA_DIR" "$ROOT/logs" "$ROOT/client/out"
  rm -f "$STOPFILE" "$ROOT/client/out/tray-stop"
  # путь проекта в XML: экранируем & < >
  local r="${ROOT//&/&amp;}"
  r="${r//</&lt;}"; r="${r//>/&gt;}"
  local label src dst txt
  for label in "$LABEL_AGENT" "$LABEL_TRAY"; do
    src="$ROOT/client/launchd/$label.plist.template"; dst="$LA_DIR/$label.plist"
    if [ ! -f "$src" ]; then echo "Нет шаблона $src" >&2; return 1; fi
    txt="$(cat "$src")"; txt="${txt//__ROOT__/$r}"
    printf '%s\n' "$txt" > "$dst"
    /usr/bin/plutil -lint "$dst" >/dev/null || { echo "plist не прошёл проверку: $dst" >&2; return 1; }
    /bin/launchctl bootout "$DOMAIN/$label" >/dev/null 2>&1
    /bin/launchctl bootstrap "$DOMAIN" "$dst" || { echo "launchctl bootstrap не удался для $label" >&2; return 1; }
    echo "автозапуск установлен: $dst"
  done
  echo "Сторож и значок стартуют при каждом входе в macOS и запущены сейчас; проверка: client/tunnel.sh status"
}

uninstall_tunnel() {
  local label found=0
  for label in "$LABEL_AGENT" "$LABEL_TRAY"; do
    if [ -f "$LA_DIR/$label.plist" ] || loaded "$label"; then
      /bin/launchctl bootout "$DOMAIN/$label" >/dev/null 2>&1
      rm -f "$LA_DIR/$label.plist"; found=1
    fi
  done
  if [ $found = 1 ]; then echo "автозапуск убран (запущенный mihomo не тронут; остановить — client/tunnel.sh stop)"; else echo "автозапуска не было"; fi
}

case "${1:-status}" in
  status)    show_status ;;
  start)     start_tunnel ;;
  stop)      stop_tunnel ;;
  restart)   stop_tunnel; start_tunnel ;;
  install)   install_tunnel ;;
  uninstall) uninstall_tunnel ;;
  *) echo "использование: bash client/tunnel.sh status|start|stop|restart|install|uninstall" >&2; exit 2 ;;
esac
