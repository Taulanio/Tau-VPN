"""Tau-VPN: скачать и собрать серверные программы в server/out/ (вне git) — версии и SHA256 из server/versions.env.

  python -I scripts/fetch_server_bins.py [--proxy auto|none|http://127.0.0.1:8891]

Результат (его загружает scripts/deploy_server.py):
  server/out/amneziawg-go            — собран здесь из исходников (Go из go.mod сторожа, 1.27+, linux/amd64, CGO_ENABLED=0 -trimpath -ldflags "-s -w")
  server/out/amneziawg-tools.tar.gz  — исходники утилиты awg (собираются на сервере)
  server/out/ssserver                — из архива shadowsocks-rust (musl, linux/amd64)
Xray сюда не качается: сервер скачивает его сам и сверяет SHA256 (server/xray.sh install).
Любое несовпадение SHA256 — остановка, файл не сохраняется. Работает на Windows, macOS и Linux (нужен go; tar не нужен — распаковка средствами Python).
Нужна сеть: go build скачивает модули amneziawg-go — запускать при работающем туннеле (--proxy auto) или через прокси.
--proxy auto: если туннель уже работает (127.0.0.1:8891), загрузки идут через него.
"""
import argparse
import hashlib
import io
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

OUT = T.ROOT / "server" / "out"


def opener(proxy: str):
    if proxy == "auto":
        try:
            socket.create_connection(("127.0.0.1", T.DEFAULT_PORT), timeout=1).close()
            proxy = f"http://127.0.0.1:{T.DEFAULT_PORT}"
        except OSError:
            proxy = "none"
    handlers = {} if proxy == "none" else {"http": proxy, "https": proxy}
    print(f"[fetch] загрузки: {'напрямую' if proxy == 'none' else 'через ' + proxy}")
    return urllib.request.build_opener(urllib.request.ProxyHandler(handlers)), (None if proxy == "none" else proxy)


def download(op, url: str, want: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "pc-tunnel-fetch", "Accept": "application/octet-stream"})
    with op.open(req, timeout=120) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise SystemExit(f"[fetch] SHA256 не совпал для {url}\n  ожидался {want}\n  получен  {got}")
    print(f"[fetch] {url.rsplit('/', 1)[-1]}: {len(data) // 1024} КБ, SHA256 совпал")
    return data


def build_awg_go(src: bytes, proxy):
    go = shutil.which("go")
    if not go:
        raise SystemExit("[fetch] нет Go (go.dev/dl) — он нужен, чтобы собрать amneziawg-go")
    with tempfile.TemporaryDirectory(prefix="pc-tunnel-awg-") as tmp:
        with tarfile.open(fileobj=io.BytesIO(src), mode="r:gz") as tf:
            tf.extractall(tmp, filter="data")
        top = next(Path(tmp).iterdir())
        env = dict(os.environ, GOOS="linux", GOARCH="amd64", CGO_ENABLED="0", GOFLAGS="-mod=readonly")
        if proxy:
            env.update(HTTPS_PROXY=proxy, HTTP_PROXY=proxy)
        dst = OUT / "amneziawg-go"
        subprocess.run([go, "build", "-trimpath", "-ldflags", "-s -w", "-o", str(dst), "."], cwd=top, env=env, check=True)
    print(f"[fetch] amneziawg-go собран: {dst.stat().st_size // 1024} КБ, SHA256 {hashlib.sha256(dst.read_bytes()).hexdigest()}")


def main():
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--proxy", default="auto")
    a = ap.parse_args()
    v = T.read_env(T.ROOT / "server" / "versions.env")
    OUT.mkdir(parents=True, exist_ok=True)
    op, proxy = opener(a.proxy)

    src = download(op, f"https://api.github.com/repos/{v['AWG_GO_REPO']}/tarball/{v['AWG_GO_VERSION']}",
                   v["AWG_GO_SRC_SHA256"])
    build_awg_go(src, proxy)

    tools = download(op, f"https://api.github.com/repos/{v['AWG_TOOLS_REPO']}/tarball/{v['AWG_TOOLS_VERSION']}",
                     v["AWG_TOOLS_SRC_SHA256"])
    (OUT / "amneziawg-tools.tar.gz").write_bytes(tools)

    arc = download(op, f"https://github.com/shadowsocks/shadowsocks-rust/releases/download/{v['SS_VERSION']}/"
                       f"{v['SS_ARCHIVE']}", v["SS_ARCHIVE_SHA256"])
    with tarfile.open(fileobj=io.BytesIO(arc), mode="r:xz") as tf:
        data = tf.extractfile("ssserver").read()
    if hashlib.sha256(data).hexdigest() != v["SSSERVER_SHA256"]:
        raise SystemExit("[fetch] SHA256 ssserver внутри архива не совпал с server/versions.env")
    (OUT / "ssserver").write_bytes(data)
    print(f"[fetch] ssserver: SHA256 совпал. Готово: {OUT}")


if __name__ == "__main__":
    main()
