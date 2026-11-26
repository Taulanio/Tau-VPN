"""Tau-VPN: установка сервера <id> по шагам — одна SSH-сессия, скрипты server/*.sh.

  python -I scripts/deploy_server.py <id> all [--accept-new-host-key] [--firewall]
  python -I scripts/deploy_server.py <id> <шаг> [<шаг> …]

Шаги (all = key base nopass awg ss xray privacy [firewall] check):
  key       — вход по паролю root (secrets/servers/<id>/root-password.txt), записать ключ secrets/servers/<id>/ssh_key.pub.
              Пропускается сам, если вход по ключу уже работает
  base      — server/harden.sh base: BBR, пересылка, журнал в памяти, лишние службы выключены
  nopass    — вход только по ключу; затем новый вход по ключу и снятие «мёртвой руки» (иначе пароль вернётся через 10 мин)
  awg       — AmneziaWG: бинарники из server/out/ (scripts/fetch_server_bins.py), настройки из secrets/servers/<id>/out/
  ss        — Shadowsocks-2022 внутри туннеля
  xray      — nginx + сертификат Let's Encrypt для DOMAIN (A-запись DOMAIN уже должна указывать на IPV4) + Xray
  privacy   — свой DNS (unbound) и журналы
  firewall  — НЕОБЯЗАТЕЛЬНО: фильтр входящих (server/firewall.sh on) с автооткатом; в all — только с --firewall
  check     — scripts/check_server.py <id>
  status    — состояние всех частей (ничего не меняет)
  reboot    — перезагрузить сервер

Перед первым запуском: scripts/server.py add …, scripts/make_client_config.py, scripts/fetch_server_bins.py.
Путь до сервера — как у remote.py (--via auto: свой туннель → туннель другого сервера → напрямую через физический адаптер).
"""
import argparse
import hashlib
import shlex
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402
from remote import ConnectError, Remote  # noqa: E402

W = "/root/pc-tunnel"
SERVER = T.ROOT / "server"
BINS = SERVER / "out"
ORDER = ["key", "base", "nopass", "awg", "ss", "xray", "privacy", "firewall", "check"]
SCRIPTS = ["harden.sh", "awg.sh", "ss.sh", "xray.sh", "privacy.sh", "firewall.sh", "drill.sh"]


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Deploy:
    def __init__(self, a):
        self.a = a
        self.S = T.secrets_root(a.secrets)
        self.sid = T.pick_server(self.S, a.id)
        self.srv = T.load_server(self.S, self.sid)
        self.out = self.srv["dir"] / "out"
        self.ver = T.read_env(SERVER / "versions.env")
        self.r = None

    # --- сессия ---
    def connect(self, auth="key"):
        if self.r:
            self.r.close()
        self.r = Remote(self.S, self.sid, auth=auth, via=self.a.via, accept_new=self.a.accept_new_host_key).connect()
        self.upload_scripts()

    def upload_scripts(self):
        for n in SCRIPTS:
            self.r.put(SERVER / n, f"{W}/{n}", 0o700)

    def sh(self, line: str, timeout=1800):
        print(f"--- {line}", flush=True)
        rc = self.r.run(f"cd {W} && bash {line}", timeout=timeout)
        if rc != 0:
            raise SystemExit(f"[deploy] {self.sid}: «{line.split()[0]} {line.split()[1] if len(line.split()) > 1 else ''}» "
                             f"завершился с кодом {rc} — остановлено")

    def need(self, p: Path, hint: str):
        if not p.exists():
            raise SystemExit(f"[deploy] нет {p} — {hint}")
        return p

    def remote_sha(self, path: str) -> str:
        rc, out = self.r.run(f"sha256sum {shlex.quote(path)} 2>/dev/null | cut -c1-64", capture=True)
        return out.strip() if rc == 0 else ""

    # --- шаги ---
    def step_key(self):
        try:
            self.connect("key")
            print(f"[deploy] {self.sid}: вход по ключу уже работает — шаг key пропущен")
            return
        except ConnectError as ex:
            if "неизвестен" in str(ex):
                raise SystemExit(f"[deploy] {ex}")
            print(f"[deploy] вход по ключу не работает ({ex}); вхожу по паролю")
        self.connect("password")
        self.r.put(self.srv["dir"] / "ssh_key.pub", f"{W}/key.pub", 0o600)
        self.sh(f"harden.sh key {W}/key.pub")
        self.connect("key")
        print(f"[deploy] {self.sid}: вход по ключу работает")

    def step_base(self):
        self.sh("harden.sh base")

    def step_nopass(self):
        self.sh("harden.sh nopass")
        self.reconnect_and_disarm("harden.sh disarm", "через 10 минут вход по паролю вернётся сам")

    def reconnect_and_disarm(self, disarm: str, fallback: str):
        for attempt in range(1, 4):
            try:
                time.sleep(2)
                self.connect("key")
                self.sh(disarm)
                return
            except ConnectError as ex:
                print(f"[deploy] новый вход не удался (попытка {attempt}): {ex}")
        raise SystemExit(f"[deploy] {self.sid}: после изменения войти заново не удалось — {fallback}")

    def step_awg(self):
        go = self.need(BINS / "amneziawg-go", "сначала: python -I scripts/fetch_server_bins.py")
        tools = self.need(BINS / "amneziawg-tools.tar.gz", "сначала: python -I scripts/fetch_server_bins.py")
        env = self.need(self.out / "awg-server.env", "сначала: python -I scripts/make_client_config.py")
        want = sha256(go)
        # awg (amneziawg-tools) ставится вместе с amneziawg-go; версия tools записана в маркер на сервере
        tv = self.ver.get("AWG_TOOLS_VERSION", "")
        _, tools_cur = self.r.run("cat /etc/pc-tunnel/awg-tools.version 2>/dev/null", capture=True)
        tools_ok = bool(tv) and tools_cur.strip() == tv
        if self.remote_sha("/usr/local/bin/amneziawg-go") == want and tools_ok:
            print("[deploy] amneziawg-go и awg уже стоят этой версии — установка пропущена")
        else:
            self.r.put(go, f"{W}/amneziawg-go")
            self.r.put(tools, f"{W}/amneziawg-tools.tar.gz")
            self.sh(f"awg.sh install {want} {shlex.quote(tv)}")
        self.r.put(env, f"{W}/awg-server.env", 0o600)
        self.sh("awg.sh setup")

    def step_ss(self):
        ss = self.need(BINS / "ssserver", "сначала: python -I scripts/fetch_server_bins.py")
        cfg = self.need(self.out / "ss-server.json", "сначала: python -I scripts/make_client_config.py")
        want = sha256(ss)
        if self.ver.get("SSSERVER_SHA256") and want != self.ver["SSSERVER_SHA256"]:
            raise SystemExit("[deploy] server/out/ssserver не совпадает с SSSERVER_SHA256 из server/versions.env")
        if self.remote_sha("/usr/local/bin/ssserver") != want:
            self.r.put(ss, f"{W}/ssserver")
            self.sh(f"ss.sh install {want}")
        self.r.put(cfg, f"{W}/ss-server.json", 0o600)
        self.sh("ss.sh setup")

    def step_xray(self):
        cfg = self.need(self.out / "xray-server.json", "сначала: python -I scripts/make_client_config.py")
        d = self.srv["domain"]
        for f in sorted((SERVER / "site").iterdir()):
            if f.is_file():
                self.r.put(f, f"{W}/site/{f.name}")
        self.sh(f"xray.sh prep {shlex.quote(d)}")
        self.sh(f"xray.sh cert {shlex.quote(d)}")
        v, h = self.ver["XRAY_VERSION"], self.ver["XRAY_ZIP_SHA256"]
        rc, cur = self.r.run("/usr/local/bin/xray version 2>/dev/null | head -1", capture=True)
        if f"Xray {v.lstrip('v')} " not in cur + " ":
            self.sh(f"xray.sh install {v} {h}")
        self.r.put(cfg, f"{W}/xray-server.json", 0o600)
        self.sh("xray.sh setup")

    def step_privacy(self):
        self.sh("privacy.sh dns")
        self.sh("privacy.sh logs")

    def step_firewall(self):
        self.sh("firewall.sh on")
        self.reconnect_and_disarm("firewall.sh disarm", "через 5 минут фильтр входящих выключится сам")

    def step_check(self):
        import check_server
        rc = check_server.run_checks(self.r, self.srv)
        if rc:
            raise SystemExit(rc)

    def step_status(self):
        for s in ("harden.sh status", "awg.sh status", "ss.sh status", "xray.sh status", "privacy.sh status",
                  "firewall.sh status"):
            print(f"--- {s}", flush=True)
            self.r.run(f"cd {W} && bash {s}")

    def step_reboot(self):
        self.sh("harden.sh reboot")

    def run(self, steps):
        if steps == ["all"]:
            steps = [s for s in ORDER if s != "firewall" or self.a.firewall]
        for s in steps:
            print(f"=== {self.sid}: {s}", flush=True)
            if s != "key" and self.r is None:
                self.connect("key")
            getattr(self, "step_" + s)()
        if self.r:
            # наш собственный вход по SSH тоже мог записаться в журнал входов — стираем (если privacy.sh уже стоит)
            self.r.run(f"test -x /usr/local/sbin/pc-tunnel-wipe-logins && /usr/local/sbin/pc-tunnel-wipe-logins; true", echo=False)
            self.r.close()
        print(f"[deploy] {self.sid}: готово ({' '.join(steps)})")


def main():
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n", 2)[2])
    ap.add_argument("id", help="id сервера (из secrets/servers.txt)")
    ap.add_argument("steps", nargs="*", default=None,
                    choices=["all", *ORDER, "status", "reboot"], metavar="шаг")
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    ap.add_argument("--via", choices=["auto", "tunnel", "proxy", "direct", "default"], default="auto")
    ap.add_argument("--accept-new-host-key", action="store_true", help="первый вход: записать ключ хоста")
    ap.add_argument("--firewall", action="store_true", help="в all включить и фильтр входящих")
    a = ap.parse_args()
    a.steps = a.steps or ["all"]
    if "all" in a.steps and len(a.steps) > 1:
        raise SystemExit("all — только отдельно")
    try:
        Deploy(a).run(a.steps)
    except ConnectError as ex:
        print(f"[deploy] {ex}")
        return 255
    return 0


if __name__ == "__main__":
    sys.exit(main())
