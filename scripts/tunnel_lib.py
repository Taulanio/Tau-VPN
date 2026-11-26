"""Tau-VPN: общие функции скриптов (папка secrets/, список серверов, адаптер, маскировка адресов).

Скрипты запускаются как `python -I scripts/<имя>.py`; в режиме -I папка скрипта не попадает в sys.path,
поэтому каждый скрипт сам добавляет её перед `import tunnel_lib`.

Папка секретов: флаг --secrets <папка>, иначе переменная PC_TUNNEL_SECRETS, иначе <корень>/secrets.
Формат (подробно — docs, раздел «Папка secrets»):
  secrets/servers.txt            — id серверов по порядку, по одному в строке (# — комментарий); первый — основной
  secrets/servers/<id>/server.env — IPV4, DOMAIN, LABEL, SSH_PORT, NET, MTU (пишет scripts/server.py add)
  secrets/servers/<id>/*.env      — ключи, их создаёт scripts/make_client_config.py
  secrets/mihomo-api-secret       — пароль API клиента (общий)
  secrets/forbidden.txt           — значения, которые нельзя коммитить (дописывают генераторы)
"""
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ID_RE = re.compile(r"^[a-z0-9]{1,8}$")
DOC_NETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")  # адреса для документации и проверок (RFC 5737)
DEFAULT_PORT = 8891      # вход для программ (mixed HTTP + SOCKS5)
DEFAULT_API_PORT = 8902  # API mihomo
DEFAULT_TRAY_PORT = 8903 # панель значка
DEFAULT_MTU = 1360       # внешний пакет AWG ≤ 1450 — проходит и через шлюзы, которые режут всё больше 1456


def utf8_stdout():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass


def secrets_root(arg=None) -> Path:
    p = arg or os.environ.get("PC_TUNNEL_SECRETS") or str(ROOT / "secrets")
    return Path(p).resolve()


def client_out(arg=None) -> Path:
    p = arg or os.environ.get("PC_TUNNEL_CLIENT_OUT") or str(ROOT / "client" / "out")
    return Path(p).resolve()


def read_env(p: Path) -> dict:
    out = {}
    if not p.exists():
        return out
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def write_env(p: Path, vals: dict, header: str = ""):
    p.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(f"# {h}\n" for h in header.splitlines() if h) + "".join(f"{k}={v}\n" for k, v in vals.items())
    p.write_text(text, encoding="utf-8", newline="\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def set_env_value(p: Path, key: str, value: str):
    """Заменить (или дописать) одну строку KEY=… в .env, остальное — как было."""
    lines = p.read_text(encoding="utf-8-sig").splitlines() if p.exists() else []
    done = False
    for i, line in enumerate(lines):
        if line.split("=", 1)[0].strip() == key and not line.lstrip().startswith("#"):
            lines[i] = f"{key}={value}"
            done = True
    if not done:
        lines.append(f"{key}={value}")
    p.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def server_ids(S: Path) -> list:
    """Порядок серверов: secrets/servers.txt; если его нет — папки secrets/servers/* по имени."""
    lst = S / "servers.txt"
    if lst.exists():
        ids = [l.split("#", 1)[0].strip() for l in lst.read_text(encoding="utf-8-sig").splitlines()]
        ids = [i for i in ids if i]
    else:
        d = S / "servers"
        ids = sorted(p.name for p in d.iterdir() if p.is_dir()) if d.exists() else []
    for i in ids:
        if not ID_RE.match(i):
            raise SystemExit(f"плохой id сервера {i!r}: только a-z и 0-9, до 8 знаков")
    if len(set(ids)) != len(ids):
        raise SystemExit("в secrets/servers.txt повторяется id сервера")
    return ids


def server_dir(S: Path, sid: str) -> Path:
    if not ID_RE.match(sid or ""):
        raise SystemExit(f"плохой id сервера {sid!r}: только a-z и 0-9, до 8 знаков")
    return S / "servers" / sid


def default_net(k: int) -> str:
    """Туннельная сеть k-го сервера (k с 1): 10.73.<18+k>; сервер .1, ПК .2."""
    if not 1 <= k <= 200:
        raise SystemExit("серверов слишком много (до 200)")
    return f"10.73.{18 + k}"


def load_server(S: Path, sid: str, ids=None) -> dict:
    """server.env + производные значения. NET берётся из server.env (его пишет server.py add),
    иначе — по номеру в списке."""
    ids = ids if ids is not None else server_ids(S)
    d = server_dir(S, sid)
    env = read_env(d / "server.env")
    if not env:
        raise SystemExit(f"нет {d / 'server.env'} — сначала: python -I scripts/server.py add {sid} --ip … --domain …")
    for k in ("IPV4", "DOMAIN"):
        if not env.get(k):
            raise SystemExit(f"{sid}: в server.env нет {k}")
    try:
        ip = ipaddress.IPv4Address(env["IPV4"])
    except ValueError:
        raise SystemExit(f"{sid}: IPV4 в server.env — не адрес IPv4")
    if not ip.is_global and not any(ip in ipaddress.ip_network(n) for n in DOC_NETS):
        raise SystemExit(f"{sid}: IPV4 в server.env — не публичный адрес")
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", env["DOMAIN"]):
        raise SystemExit(f"{sid}: DOMAIN в server.env — нужен поддомен латиницей, строчными буквами, вида tunnel.example.com (не .рф и не заглавные)")
    k = ids.index(sid) + 1 if sid in ids else len(ids) + 1
    net = env.get("NET") or default_net(k)
    if not re.match(r"^10\.73\.\d{1,3}$", net) or not 1 <= int(net.split(".")[2]) <= 254:
        raise SystemExit(f"{sid}: NET в server.env — ожидается 10.73.<число>")
    return {
        "id": sid, "dir": d, "env": env, "ipv4": env["IPV4"], "domain": env["DOMAIN"],
        "label": env.get("LABEL") or sid, "ssh_port": int(env.get("SSH_PORT") or 22),
        "net": net, "server_ip": net + ".1", "client_ip": net + ".2",
        "mtu": int(env.get("MTU") or DEFAULT_MTU),
    }


def pick_server(S: Path, sid=None) -> str:
    """id из аргумента; без аргумента — единственный (или первый) сервер."""
    ids = server_ids(S)
    if sid:
        if sid not in ids:
            raise SystemExit(f"сервера {sid!r} нет в secrets/servers.txt (есть: {', '.join(ids) or 'никого'})")
        return sid
    if not ids:
        raise SystemExit("серверов нет — сначала: python -I scripts/server.py add <id> --ip … --domain …")
    return ids[0]


def physical_iface():
    """(имя, номер) адаптера с маршрутом по умолчанию — им mihomo выходит в интернет (interface-name).
    Windows — Get-NetRoute (pwsh 7), macOS — netstat/route, Linux — ip route. (None, 0), если не найден."""
    system = platform.system()
    try:
        if system == "Windows":
            cmd = ["pwsh.exe", "-NoProfile", "-Command",
                   "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
                   "Get-NetRoute -DestinationPrefix 0.0.0.0/0 -AddressFamily IPv4 | Sort-Object RouteMetric | "
                   "Select-Object -First 1 InterfaceAlias, ifIndex | ConvertTo-Json"]
            out = subprocess.run(cmd, capture_output=True, timeout=30).stdout.decode("utf-8", "replace")
            j = json.loads(out)
            return j["InterfaceAlias"], int(j["ifIndex"])
        if system == "Darwin":
            name = None
            # Сначала маршрут по умолчанию не через туннельные интерфейсы других программ (utun, ipsec, ppp)
            out = subprocess.run(["netstat", "-rn", "-f", "inet"], capture_output=True, text=True, timeout=15).stdout
            for line in out.splitlines():
                f = line.split()
                if f and f[0] == "default" and len(f) >= 4 and not re.match(r"^(utun|ipsec|ppp|gif|stf)", f[3]):
                    name = f[3]
                    break
            if not name:
                out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=15).stdout
                m = re.search(r"interface:\s*(\S+)", out)
                name = m.group(1) if m else None
            return (name, socket.if_nametoindex(name)) if name else (None, 0)
        out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=15).stdout
        m = re.search(r"\bdev\s+(\S+)", out)
        return (m.group(1), socket.if_nametoindex(m.group(1))) if m else (None, 0)
    except Exception:  # noqa: BLE001 — нет pwsh/route: пусть mihomo выбирает адаптер сам
        return None, 0


def bind_to_iface(sock: socket.socket, ifindex: int):
    """Сокет выходит только через этот адаптер (мимо маршрутов других VPN): Windows IP_UNICAST_IF, macOS IP_BOUND_IF."""
    import struct
    system = platform.system()
    if system == "Windows":
        sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", ifindex))   # IP_UNICAST_IF, номер в сетевом порядке
    elif system == "Darwin":
        sock.setsockopt(socket.IPPROTO_IP, 25, ifindex)                     # IP_BOUND_IF
    else:
        name = socket.if_indextoname(ifindex)
        sock.setsockopt(socket.SOL_SOCKET, 25, name.encode())              # SO_BINDTODEVICE (нужен root)


def masker(servers):
    """Функция, заменяющая адреса серверов в выводе на <id:IP>/<id:IPV6>."""
    pairs = []
    for s in servers:
        pairs.append((s["ipv4"], f"<{s['id']}:IP>"))
        if s["env"].get("IPV6"):
            pairs.append((s["env"]["IPV6"], f"<{s['id']}:IPV6>"))

    def mask(t: str) -> str:
        for v, m in pairs:
            t = t.replace(v, m)
        return t
    return mask


def add_forbidden(S: Path, values):
    """Дописать значения в secrets/forbidden.txt (их ловит scripts/check_no_secrets.py перед коммитом)."""
    forb = S / "forbidden.txt"
    have = set(forb.read_text(encoding="utf-8").splitlines()) if forb.exists() else set()
    new = [v for v in dict.fromkeys(values) if v and len(v) >= 6 and v not in have]
    if new:
        with forb.open("a", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(new) + "\n")


GROUP = "TUNNEL"   # группа каналов в конфиге mihomo; каналы — <id>/udp и <id>/tcp (и скрытый <id>/awg)


def api(S: Path, method: str, path: str, body=None, port: int = DEFAULT_API_PORT, timeout: float = 10):
    """Запрос к API mihomo на 127.0.0.1 (мимо любых прокси); пароль — secrets/mihomo-api-secret."""
    import urllib.request
    secret = (S / "mihomo-api-secret").read_text(encoding="utf-8").strip()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw) if raw else {}


def channels(S: Path, port: int = DEFAULT_API_PORT) -> list:
    """Каналы группы TUNNEL по порядку (как в конфиге): ['nl1/udp', 'nl1/tcp', 'de1/udp', …]."""
    return list(api(S, "GET", f"/proxies/{GROUP}", port=port).get("all", []))
