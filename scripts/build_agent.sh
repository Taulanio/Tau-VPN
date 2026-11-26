#!/usr/bin/env bash
# Tau-VPN: сборка сторожа client/bin/tunnel-agent[.exe] (вне git). Только стандартная библиотека Go — сеть не нужна
# (GOPROXY=off).
#   bash scripts/build_agent.sh                            # Windows (amd64), по умолчанию
#   GOOS=darwin GOARCH=arm64 bash scripts/build_agent.sh   # macOS (Apple Silicon); на настоящем Mac автором не проверялось
#   OUT=/путь/tunnel-agent.new.exe bash scripts/build_agent.sh   # в другой файл (подмена работающего —
#                                                                # scripts/update_binaries.ps1)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -z "${GO:-}" ]; then
  GO="$(command -v go || true)"
  [ -n "$GO" ] || GO="/c/Program Files/Go/bin/go"
fi
export GOOS="${GOOS:-windows}"
if [ "$GOOS" = darwin ]; then export GOARCH="${GOARCH:-arm64}"; else export GOARCH="${GOARCH:-amd64}"; fi
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS= CGO_ENABLED=0
cd "$ROOT/client/agent"
VER="$(git -C "$ROOT" describe --always --dirty 2>/dev/null || echo dev)"
EXT=""; LDX=""
if [ "$GOOS" = windows ]; then EXT=".exe"; LDX="-H windowsgui"; fi   # windowsgui — без окна консоли
OUT="${OUT:-$ROOT/client/bin/tunnel-agent$EXT}"
case "$OUT" in /*|[A-Za-z]:*) ;; *) OUT="$ROOT/$OUT" ;; esac   # относительный OUT — от корня проекта (скрипт делает cd)
mkdir -p "$(dirname "$OUT")"
"$GO" vet ./...
"$GO" build -trimpath -ldflags "-s -w $LDX -X main.version=$VER" -o "$OUT" .
"$GO" version
if command -v sha256sum >/dev/null; then sha256sum "$OUT"; else shasum -a 256 "$OUT"; fi
