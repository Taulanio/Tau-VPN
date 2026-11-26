#!/usr/bin/env python3
"""Tau-VPN: проверка, что утилиты ходят через туннель: git (https и ssh), ssh, python (Windows: run.cmd, ssh.cmd).

  python -I scripts/check_tools.py [--ssh-repo git@github.com:<вы>/<репозиторий>.git]

Порт — как у run.cmd (PC_TUNNEL_PORT, иначе 8891). Во время проверки опрашивает API mihomo (/connections) и
показывает, какие процессы и куда прошли через туннель. Нейтральные адреса: github.com, cloudflare trace.
Адреса не печатаются. ssh к GitHub без своего ключа там даёт «Permission denied» — для проверки пути этого хватает.
"""
import argparse
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

ROOT = T.ROOT
RUN = ROOT / "client" / "run.cmd"
SSH = ROOT / "client" / "ssh.cmd"
GIT_SSH = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "usr" / "bin" / "ssh.exe"
REPO_SSH = "git@github.com:git/git.git"
S = None
API_PORT = T.DEFAULT_API_PORT
fails = 0


def ok(cond, msg):
    global fails
    fails += 0 if cond else 1
    print(("[ OK ] " if cond else "[FAIL] ") + msg)


def run(args, timeout=60):
    p = subprocess.run(args, capture_output=True, timeout=timeout)
    out = (p.stdout + p.stderr).decode("utf-8", "replace")
    return p.returncode, out


seen = {}
stop = threading.Event()


def watch():
    while not stop.is_set():
        try:
            data = T.api(S, "GET", "/connections", port=API_PORT, timeout=3)   # API — напрямую, мимо прокси
            for c in data.get("connections") or []:
                m = c.get("metadata", {})
                key = (m.get("process") or "?", m.get("host") or "(адрес)", m.get("destinationPort"), " → ".join(reversed(c.get("chains") or [])))
                seen[key] = seen.get(key, 0) + 1
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.15)


def main() -> int:
    global S, API_PORT
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description="утилиты через туннель")
    ap.add_argument("--ssh-repo", default=REPO_SSH, help="репозиторий для git по ssh (нужен ваш ключ на GitHub)")
    ap.add_argument("--api-port", type=int, default=T.DEFAULT_API_PORT)
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    a = ap.parse_args()
    if os.name != "nt":
        print("[FAIL] проверка для Windows (client\\run.cmd, client\\ssh.cmd); на macOS — HTTP(S)_PROXY и ssh -o ProxyCommand")
        return 2
    S, API_PORT = T.secrets_root(a.secrets), a.api_port
    t = threading.Thread(target=watch, daemon=True)
    t.start()

    # 1. Без туннеля ssh не соединяется: ProxyCommand на мёртвый порт — отказ, а не прямой выход
    rc, out = run([str(GIT_SSH), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                   "-o", "ProxyCommand=/mingw64/bin/connect.exe -H 127.0.0.1:9 %h %p", "-T", "git@github.com"], 40)
    ok(rc != 0 and "successfully authenticated" not in out, "ssh с ProxyCommand на мёртвый порт — не соединился (прямого пути нет)")

    # 2. Обычный ssh через client\ssh.cmd
    rc, out = run(["cmd", "/c", str(SSH), "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "git@github.com"], 60)
    authed = "successfully authenticated" in out
    ok(authed or "Permission denied" in out, "client\\ssh.cmd -T git@github.com — " +
       ("вход по ключу прошёл" if authed else "сервер ответил (ключ не принят — для проверки пути это неважно)"))

    # 3. git по ssh через run.cmd
    rc, out = run(["cmd", "/c", str(RUN), "git", "ls-remote", a.ssh_repo, "HEAD"], 90)
    got = rc == 0 and bool(out.split()) and len(out.split()[0]) == 40
    ok(got or "Permission denied" in out, "client\\run.cmd git ls-remote (ssh) — " +
       ("ответ получен" if got else "сервер ответил (ключ не принят — для проверки пути это неважно)"))

    # 4. git по https через run.cmd
    rc, out = run(["cmd", "/c", str(RUN), "git", "ls-remote", "https://github.com/git/git.git", "HEAD"], 90)
    ok(rc == 0 and bool(out.split()) and len(out.split()[0]) == 40, "client\\run.cmd git ls-remote (https) — ответ получен")

    # 5. python через run.cmd
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "trace.py"
        f.write_text("import urllib.request\n"
                     "t = urllib.request.urlopen('https://www.cloudflare.com/cdn-cgi/trace', timeout=20).read().decode()\n"
                     "print('loc=' + t.split('loc=')[1][:2])\n", encoding="utf-8")
        rc, out = run(["cmd", "/c", str(RUN), sys.executable, "-I", str(f)], 60)
    loc = out.split("loc=")[1][:2] if "loc=" in out else "?"
    ok(rc == 0 and loc not in ("RU", "?"), f"client\\run.cmd python — страна выхода {loc}")

    time.sleep(0.5)
    stop.set()
    t.join(2)
    print("       через туннель замечено (процесс, куда, порт, канал):")
    for (proc, host, port, chain), n in sorted(seen.items()):
        if host and ("github" in host or "cloudflare" in host):
            print(f"         {proc:<22} {host}:{port}  {chain}")
    via = {p for (p, h, port, _), _n in seen.items() if h and "github" in h and str(port) == "22"}
    ok(bool(via), "соединения с github.com:22 (ssh) прошли через туннель: " + (", ".join(sorted(via)) or "не замечены"))
    print(("[ OK ] " if not fails else "[FAIL] ") + f"итог: ошибок {fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
