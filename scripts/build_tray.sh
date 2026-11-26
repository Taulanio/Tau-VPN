#!/usr/bin/env bash
# Tau-VPN: сборка client/bin/tunnel-tray.exe (вне git). Только стандартная библиотека Go — сеть не нужна (GOPROXY=off).
# Запуск: bash scripts/build_tray.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -z "${GO:-}" ]; then
  GO="$(command -v go || true)"
  [ -n "$GO" ] || GO="/c/Program Files/Go/bin/go"
fi
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS= CGO_ENABLED=0 GOOS="${GOOS:-windows}"
if [ "$GOOS" = darwin ]; then export GOARCH="${GOARCH:-arm64}"; else export GOARCH="${GOARCH:-amd64}"; fi
cd "$ROOT/client/tray"
VER="$(git -C "$ROOT" describe --always --dirty 2>/dev/null || echo dev)"
LDF="-s -w -X main.version=$VER"
EXE="tunnel-tray"
if [ "$GOOS" = "windows" ]; then LDF="$LDF -H windowsgui"; EXE="tunnel-tray.exe"; fi
OUT="${OUT:-$ROOT/client/bin/$EXE}"   # OUT=... — собрать в другой файл; GOOS=darwin GOARCH=arm64 — сборка для macOS
case "$OUT" in /*|[A-Za-z]:*) ;; *) OUT="$ROOT/$OUT" ;; esac   # относительный OUT — от корня проекта (скрипт делает cd)
mkdir -p "$(dirname "$OUT")"
"$GO" vet ./...
"$GO" build -trimpath -ldflags "$LDF" -o "$OUT" .
"$GO" version
if command -v sha256sum >/dev/null; then sha256sum "$OUT"; else shasum -a 256 "$OUT"; fi
