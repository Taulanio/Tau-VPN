#!/usr/bin/env python3
"""Tau-VPN — анонимный браузер Camoufox для Claude Code (MCP) и его проверки. Необязательная часть.

Запускать python из client\\browser\\.venv (там закреплены camoufox 0.5.9 и playwright 1.62: версии должны
совпадать с Playwright MCP из client\\browser\\mcp):

  tunnel_browser.py mcp          MCP-сервер для Claude Code (stdio). Браузер поднимается по первому запросу Claude
                                 и закрывается вместе с Claude Code (на Windows — объект задания).
  tunnel_browser.py check        проверки: адрес выхода, страна, часовой пояс, язык, WebRTC, обрыв прокси.
  tunnel_browser.py mcp-test     вся цепочка так, как её видит Claude Code: MCP → Playwright MCP → Camoufox → прокси.
  tunnel_browser.py show         окно браузера (закрыть — Ctrl+C в консоли).

Цепочка: Claude Code → Playwright MCP 0.0.78 (node, client\\browser\\mcp) → сервер Camoufox → прокси туннеля.
Прокси — http://127.0.0.1:8891 (вход туннеля). Другой порт — переменная PC_TUNNEL_BROWSER_PORT.
Окно вместо фонового режима — PC_TUNNEL_BROWSER_HEADED=1.
Журнал — logs\\browser.log. Адреса (выход, дом) никогда не печатаются.
"""
import argparse
import ctypes
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent                    # client\browser
ROOT = HERE.parent.parent                                 # корень проекта
OUT = HERE / "out"
LOG = ROOT / "logs" / "browser.log"
MCP_CLI = HERE / "mcp" / "node_modules" / "@playwright" / "mcp" / "cli.js"
DEFAULT_PORT = 8891
NO_PROXY = "localhost,127.0.0.1,::1"
CREATE_NO_WINDOW = 0x08000000
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
# Страны с одним часовым поясом: для них проверяется точное совпадение пояса браузера со страной выхода.
EXIT_TZ = {"NL": "Europe/Amsterdam", "DE": "Europe/Berlin", "FI": "Europe/Helsinki", "SE": "Europe/Stockholm",
           "PL": "Europe/Warsaw", "FR": "Europe/Paris", "GB": "Europe/London", "CH": "Europe/Zurich",
           "AT": "Europe/Vienna", "CZ": "Europe/Prague", "EE": "Europe/Tallinn", "LV": "Europe/Riga",
           "LT": "Europe/Vilnius", "BG": "Europe/Sofia", "RO": "Europe/Bucharest"}

# Дополнительно к настройкам Camoufox: никаких сетевых запросов браузера мимо страницы.
PREFS = {
    "network.connectivity-service.enabled": False,   # проверка сети Firefox (свой DNS-запрос)
    "network.captive-portal-service.enabled": False,
    "network.dns.disablePrefetch": True,
    "network.prefetch-next": False,
    "network.predictor.enabled": False,
    "network.dns.disableIPv6": True,
}


def log(msg: str) -> None:
    LOG.parent.mkdir(exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")


def proxy_port() -> int:
    return int(os.environ.get("PC_TUNNEL_BROWSER_PORT") or DEFAULT_PORT)


def child_env(port: int) -> dict:
    """Окружение дочерних процессов (python-лаунчер, node Playwright MCP, node сервера Camoufox):
    любые их собственные загрузки (база GeoIP раз в неделю и т. п.) — через тот же прокси, что у браузера."""
    e = {k: v for k, v in os.environ.items() if k.upper() not in
         ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")}
    p = f"http://127.0.0.1:{port}"
    e.update(HTTP_PROXY=p, HTTPS_PROXY=p, ALL_PROXY=p, NO_PROXY=NO_PROXY, PYTHONIOENCODING="utf-8",
             NODE_USE_ENV_PROXY="1")   # node 24: без этого флага встроенные fetch/http переменные прокси не слушают
    return e


def browser_kwargs(port: int, headless: bool, geoip: bool = True) -> dict:
    return dict(
        os={"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux"),   # как у ПК: отпечаток согласован
        geoip=geoip,             # часовой пояс и геолокация — по адресу выхода
        locale="en-US",          # язык не выдаёт Россию; для страны выхода обычен
        block_webrtc=True,       # WebRTC (UDP) мимо HTTP-прокси не пойдёт вовсе
        headless=headless,
        proxy={"server": f"http://127.0.0.1:{port}"},
        firefox_user_prefs=PREFS,
    )


def kill_children_with_me() -> bool:
    """Объект задания Windows: сервер Camoufox, node и сам браузер умирают вместе с этим процессом."""
    if os.name != "nt":
        return False
    from ctypes import wintypes as wt

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD)]

    class Io(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in ("R", "W", "O", "RB", "WB", "OB")]

    class Ext(ctypes.Structure):
        _fields_ = [("Basic", Basic), ("Io", Io), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wt.HANDLE
    k32.GetCurrentProcess.restype = wt.HANDLE
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return False
    info = Ext()
    info.Basic.LimitFlags = 0x2000                         # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    ok = (k32.SetInformationJobObject(wt.HANDLE(job), 9, ctypes.byref(info), ctypes.sizeof(info)) and
          k32.AssignProcessToJobObject(wt.HANDLE(job), wt.HANDLE(k32.GetCurrentProcess())))
    globals()["_JOB"] = job                                # держать описатель до конца процесса
    return bool(ok)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class LazyBrowser:
    """Вход 127.0.0.1:<случайный порт>/<токен>. Первое подключение запускает сервер Camoufox, дальше — просто пересылка.
    Токен в пути не даёт другим программам ПК управлять браузером."""

    def __init__(self, port: int, headless: bool):
        self.port, self.headless = port, headless
        self.token = secrets.token_urlsafe(18)
        self.front = socket.socket()
        self.front.bind(("127.0.0.1", 0))
        self.front.listen(16)
        self.back_port = 0
        self.proc = None
        self.lock = threading.Lock()

    @property
    def endpoint(self) -> str:
        return f"ws://127.0.0.1:{self.front.getsockname()[1]}/{self.token}"

    def ensure(self) -> None:
        with self.lock:
            if self.proc and self.proc.poll() is None:
                return
            self.back_port = free_port()
            cmd = [sys.executable, "-I", "-X", "utf8", str(Path(__file__)), "_serve", "--port", str(self.back_port),
                   "--path", self.token, "--proxy-port", str(self.port)] + ([] if self.headless else ["--headed"])
            t0 = time.time()
            logf = LOG.open("a", encoding="utf-8")
            self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                                         env=child_env(self.port), creationflags=CREATE_NO_WINDOW)
            while time.time() - t0 < 120:
                if self.proc.poll() is not None:
                    raise RuntimeError("сервер Camoufox завершился при запуске — см. logs/browser.log")
                try:
                    socket.create_connection(("127.0.0.1", self.back_port), 1).close()
                    log(f"браузер запущен за {time.time() - t0:.1f} с (прокси 127.0.0.1:{self.port})")
                    return
                except OSError:
                    time.sleep(0.3)
            raise RuntimeError("сервер Camoufox не поднялся за 120 с")

    def handle(self, c: socket.socket) -> None:
        try:
            self.ensure()
            s = socket.create_connection(("127.0.0.1", self.back_port), 10)
        except Exception as ex:  # noqa: BLE001
            log(f"браузер не запущен: {ex}")
            c.close()
            return
        threading.Thread(target=pipe, args=(c, s), daemon=True).start()
        threading.Thread(target=pipe, args=(s, c), daemon=True).start()

    def serve_forever(self) -> None:
        while True:
            c, _ = self.front.accept()
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()


# ---------------- команды ----------------
def cmd_mcp(_a) -> int:
    jobbed = kill_children_with_me()
    OUT.mkdir(exist_ok=True)
    port = proxy_port()
    lb = LazyBrowser(port, headless=not os.environ.get("PC_TUNNEL_BROWSER_HEADED"))
    threading.Thread(target=lb.serve_forever, daemon=True).start()
    cfg = {"browser": {"browserName": "firefox", "remoteEndpoint": {"endpoint": lb.endpoint, "timeout": 120000}},
           "outputDir": str(OUT / "files")}
    cfgfile = OUT / f"mcp-config-{os.getpid()}.json"
    cfgfile.write_text(json.dumps(cfg), encoding="utf-8")
    node = shutil.which("node") or r"C:\Program Files\nodejs\node.exe"
    log(f"MCP старт: прокси 127.0.0.1:{port}, объект задания: {'да' if jobbed else 'нет'}")
    errf = LOG.open("a", encoding="utf-8")
    rc = 1
    try:
        p = subprocess.Popen([node, str(MCP_CLI), "--config", str(cfgfile)], stdin=sys.stdin, stdout=sys.stdout,
                             stderr=errf, env=child_env(port))
        rc = p.wait()
    finally:
        cfgfile.unlink(missing_ok=True)
        if lb.proc and lb.proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(lb.proc.pid), "/T", "/F"], capture_output=True)
    log(f"MCP стоп: код {rc}")
    return rc


def cmd_serve(a) -> int:
    from camoufox.server import launch_server
    launch_server(**browser_kwargs(a.proxy_port, headless=not a.headed), port=a.port, ws_path=a.path, host="127.0.0.1")
    return 0


def direct_ip():
    """Домашний адрес — только для сравнения в памяти, не печатается. Запрос напрямую (без прокси)."""
    try:
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        t = op.open(TRACE, timeout=10).read().decode()
        return dict(l.split("=", 1) for l in t.splitlines() if "=" in l).get("ip")
    except Exception:  # noqa: BLE001
        return None


class Report:
    def __init__(self):
        self.fails = 0

    def __call__(self, ok, text):
        if not ok:
            self.fails += 1
        print(("[ OK ] " if ok else "[FAIL] ") + text, flush=True)


RU_TZ = ("Europe/Moscow", "Europe/Samara", "Europe/Volgograd", "Europe/Kaliningrad", "Europe/Kirov",
         "Europe/Astrakhan", "Europe/Saratov", "Europe/Ulyanovsk")

JS_PROBE = """() => ({
  tz: Intl.DateTimeFormat().resolvedOptions().timeZone, lang: navigator.language, langs: navigator.languages,
  ua: navigator.userAgent, platform: navigator.platform, webdriver: navigator.webdriver,
  rtc: typeof RTCPeerConnection, cores: navigator.hardwareConcurrency, screen: [screen.width, screen.height],
  intlLocale: Intl.DateTimeFormat().resolvedOptions().locale })"""


def cmd_check(a) -> int:
    from camoufox.sync_api import Camoufox
    port = a.port or proxy_port()
    r = Report()
    home = direct_ip()
    print(f"[ .. ] прокси браузера 127.0.0.1:{port}; домашний адрес для сравнения: {'получен' if home else 'не получен'}")
    os.environ.update({k: v for k, v in child_env(port).items() if k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")})
    t0 = time.time()
    with Camoufox(**browser_kwargs(port, headless=True)) as b:
        print(f"[ .. ] браузер запущен за {time.time() - t0:.1f} с")
        page = b.new_page()
        page.goto(TRACE, timeout=60000)
        tr = dict(l.split("=", 1) for l in page.inner_text("body").splitlines() if "=" in l)
        loc = tr.get("loc", "?")
        r(bool(tr.get("ip")) and tr.get("ip") != home, "адрес выхода — не домашний")
        r(loc not in ("RU", "?"), f"страна выхода: {loc}")
        j = page.evaluate(JS_PROBE)
        r(j["tz"] not in RU_TZ and not j["tz"].startswith("Asia/"), f"часовой пояс: {j['tz']}")
        if loc in EXIT_TZ:
            r(j["tz"] == EXIT_TZ[loc], f"часовой пояс совпадает со страной выхода ({loc} → {EXIT_TZ[loc]})")
        langs = [x.lower() for x in (j["langs"] or [])]
        r(not any(x.startswith("ru") for x in langs + [j["lang"].lower(), j["intlLocale"].lower()]),
          f"язык: {j['lang']} {j['langs']}, Intl: {j['intlLocale']}")
        r(j["webdriver"] in (False, None), f"navigator.webdriver: {j['webdriver']}")
        r(j["rtc"] == "undefined", f"WebRTC: {'выключен' if j['rtc'] == 'undefined' else 'ЕСТЬ'}")
        print(f"[ .. ] отпечаток: {j['ua']}; platform {j['platform']}; ядер {j['cores']}; экран {j['screen']}")
        for name, url in (("BrowserLeaks IP", "https://browserleaks.com/ip"),
                          ("CreepJS", "https://abrahamjuliot.github.io/creepjs/")):
            try:
                page.goto(url, timeout=60000, wait_until="load")
                page.wait_for_timeout(12000 if name == "CreepJS" else 5000)
                text = page.inner_text("body")
                shot = OUT / f"check-{name.split()[0].lower()}.png"
                OUT.mkdir(exist_ok=True)
                page.screenshot(path=str(shot), full_page=True)
                leak = (home and home in text) or ("192.168." in text)
                r(not leak, f"{name}: на странице нет домашнего и локального адреса (снимок {shot.relative_to(ROOT)})")
                if name == "CreepJS":
                    lines = [l.strip() for l in text.splitlines() if l.strip()]
                    keep = [l for l in lines if any(k in l.lower() for k in ("lies", "trash", "headless", "stealth", "like headless"))]
                    print("[ .. ] CreepJS: " + " | ".join(keep[:8]))
            except Exception as ex:  # noqa: BLE001
                r(False, f"{name}: не открылся ({type(ex).__name__})")
    # Без прокси сети нет: браузер с мёртвым прокси не должен открыть страницу напрямую.
    with Camoufox(**browser_kwargs(9, headless=True, geoip=False)) as b:
        page = b.new_page()
        try:
            page.goto(TRACE, timeout=20000)
            r(False, "прокси мёртв, а страница открылась — браузер ходит мимо прокси!")
        except Exception:  # noqa: BLE001
            r(True, "прокси мёртв → страница не открывается (мимо прокси браузер не ходит)")
    print(("[ OK ] " if not r.fails else "[FAIL] ") + f"итог: ошибок {r.fails}")
    return 1 if r.fails else 0


def cmd_mcp_test(a) -> int:
    """Говорит с `tunnel_browser.py mcp` по протоколу MCP (JSON-RPC построчно), как Claude Code."""
    r = Report()
    home = direct_ip()
    env = dict(os.environ)
    if a.port:
        env["PC_TUNNEL_BROWSER_PORT"] = str(a.port)
    t0 = time.time()
    p = subprocess.Popen([sys.executable, "-I", "-X", "utf8", str(Path(__file__)), "mcp"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, env=env, creationflags=CREATE_NO_WINDOW)
    nid = [0]

    def call(method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            nid[0] += 1
            msg["id"] = nid[0]
        p.stdin.write((json.dumps(msg) + "\n").encode())
        p.stdin.flush()
        if notify:
            return None
        while True:
            line = p.stdout.readline()
            if not line:
                raise RuntimeError("MCP закрыл вывод")
            m = json.loads(line)
            if m.get("id") == nid[0]:
                return m

    try:
        init = call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                   "clientInfo": {"name": "tunnel-mcp-test", "version": "1"}})
        info = init.get("result", {}).get("serverInfo", {})
        r(bool(info), f"MCP ответил: {info.get('name')} {info.get('version')}")
        call("notifications/initialized", notify=True)
        tools = [t["name"] for t in call("tools/list")["result"]["tools"]]
        r("browser_navigate" in tools, f"инструментов: {len(tools)} (есть browser_navigate, browser_snapshot, browser_click …)")
        t1 = time.time()
        res = call("tools/call", {"name": "browser_navigate", "arguments": {"url": TRACE}})
        text = "\n".join(c.get("text", "") for c in res.get("result", {}).get("content", []) if c.get("type") == "text")
        ok_nav = not res.get("result", {}).get("isError") and "Page URL: " + TRACE in text
        r(ok_nav, f"browser_navigate на Cloudflare trace за {time.time() - t1:.1f} с (с запуском браузера)")
        # После перехода MCP 0.0.78 кладёт снимок страницы в файл (out/files/page-*.yml);
        # прямо в ответе текст страницы отдаёт только явный browser_snapshot.
        res = call("tools/call", {"name": "browser_snapshot", "arguments": {}})
        text += "\n" + "\n".join(c.get("text", "") for c in res.get("result", {}).get("content", []) if c.get("type") == "text")
        if not ok_nav or "loc=" not in text:
            print("       ответ MCP: " + (text or json.dumps(res, ensure_ascii=False))[:900].replace(home or "\0", "<HOME>"))
        loc = next((l.split("loc=", 1)[1][:2] for l in text.splitlines() if "loc=" in l), "?")
        r(loc not in ("RU", "?"), f"страна выхода по данным страницы: {loc}")
        r(not (home and home in text), "домашнего адреса в ответе нет")
        res = call("tools/call", {"name": "browser_evaluate",
                                  "arguments": {"function": "() => Intl.DateTimeFormat().resolvedOptions().timeZone + ' ' + navigator.language + ' rtc=' + typeof RTCPeerConnection"}})
        txt = "\n".join(c.get("text", "") for c in res.get("result", {}).get("content", []) if c.get("type") == "text")
        line = next((l for l in txt.splitlines() if "rtc=" in l), "?").strip().strip('"')
        r("rtc=undefined" in line and "ru" not in line.lower().split("rtc=")[0], f"в браузере MCP: {line[:80]}")
        call("tools/call", {"name": "browser_close", "arguments": {}})
    except Exception as ex:  # noqa: BLE001
        r(False, f"ошибка: {type(ex).__name__}: {ex}")
    finally:
        p.stdin.close()
        try:
            p.wait(20)
        except subprocess.TimeoutExpired:
            p.kill()
    time.sleep(3)
    left = subprocess.run(["tasklist", "/FI", "IMAGENAME eq camoufox.exe", "/NH"], capture_output=True).stdout  # OEM-кодировка
    r(b"camoufox.exe" not in left.lower(), "после закрытия MCP процессов camoufox.exe не осталось")
    print(("[ OK ] " if not r.fails else "[FAIL] ") + f"итог: ошибок {r.fails}, всего {time.time() - t0:.0f} с")
    return 1 if r.fails else 0


def cmd_show(a) -> int:
    from camoufox.sync_api import Camoufox
    port = a.port or proxy_port()
    with Camoufox(**browser_kwargs(port, headless=False)) as b:
        b.new_page().goto(TRACE)
        print("окно открыто; закрыть — Ctrl+C")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("mcp")
    for n in ("check", "mcp-test", "show"):
        sp = sub.add_parser(n)
        sp.add_argument("--port", type=int, default=0, help="порт прокси (по умолчанию 8891 или PC_TUNNEL_BROWSER_PORT)")
    sp = sub.add_parser("_serve")
    sp.add_argument("--port", type=int, required=True)
    sp.add_argument("--path", required=True)
    sp.add_argument("--proxy-port", type=int, required=True)
    sp.add_argument("--headed", action="store_true")
    a = ap.parse_args()
    return {"mcp": cmd_mcp, "_serve": cmd_serve, "check": cmd_check, "mcp-test": cmd_mcp_test,
            "show": cmd_show}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
