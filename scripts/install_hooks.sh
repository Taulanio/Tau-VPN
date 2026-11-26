#!/usr/bin/env bash
# Tau-VPN: поставить страж перед коммитом (.git/hooks/pre-commit → scripts/check_no_secrets.py).
# Коммит остановится, если в нём адрес сервера, ключ, домен из secrets/forbidden.txt или «настоящий» IPv4.
#   bash scripts/install_hooks.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOOKS="$(git -C "$ROOT" rev-parse --git-path hooks)"
case "$HOOKS" in /*|[A-Za-z]:*) ;; *) HOOKS="$ROOT/$HOOKS" ;; esac
mkdir -p "$HOOKS"
HOOK="$HOOKS/pre-commit"
if [ -f "$HOOK" ] && ! grep -q check_no_secrets "$HOOK"; then
  cp "$HOOK" "$HOOK.bak-$(date +%Y%m%d-%H%M%S)"
  echo "старый pre-commit сохранён рядом (.bak-…)"
fi
cat > "$HOOK" <<'HOOK'
#!/bin/sh
# Tau-VPN: страж секретов (scripts/install_hooks.sh)
cd "$(git rev-parse --show-toplevel)" || exit 1
# Берём только тот интерпретатор, который правда запускается (на Windows python3 бывает заглушкой Microsoft Store)
for py in python3 python py; do
  if "$py" -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1; then
    if [ "$py" = py ]; then exec py -3 -I scripts/check_no_secrets.py; fi
    exec "$py" -I scripts/check_no_secrets.py
  fi
done
echo "pre-commit: нет рабочего python 3.11+ — проверка секретов не выполнена, коммит остановлен" >&2
exit 1
HOOK
chmod +x "$HOOK"
echo "pre-commit установлен: $HOOK"
