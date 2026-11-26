#!/usr/bin/env python3
"""Tau-VPN: есть ли A-запись домена сервера прямо у авторитетных DNS зоны (мимо кэшей публичных резолверов).

Нужна после того, как у регистратора добавили запись <поддомен> → IPv4 сервера: показывает, что NS уже отдают её,
и сервер можно ставить (сертификат и маска REALITY ждут этой записи).

Запрос идёт DNS-over-TCP через уже работающий прокси (HTTP CONNECT на 127.0.0.1:<порт>, по умолчанию 8891):
с некоторых сетей порт 53 наружу закрыт. Список NS зоны и их адреса — через DoH dns.google (тоже через прокси).
Без работающего прокси (первый сервер ещё не поставлен) — проверить у регистратора или любым онлайн-сервисом DNS.

  python -I scripts/check_dns.py                     # первый сервер: DOMAIN и IPV4 из secrets/servers/<id>/server.env
  python -I scripts/check_dns.py de1 --wait-min 90   # ждать появления записи до 90 минут
  python -I scripts/check_dns.py --name tunnel.example.com --expect 203.0.113.10 --ns ns1.example.net,ns2.example.net
Адрес сервера в выводе — <id:IP>. Код выхода: 0 — у всех NS запись есть и совпадает; 1 — нет; 2 — ошибка проверки.
"""
import argparse
import json
import socket
import struct
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

PROXY = ("127.0.0.1", T.DEFAULT_PORT)
RCODES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def doh(name: str, typ: str = "A") -> list[str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": f"http://{PROXY[0]}:{PROXY[1]}"}))
    req = urllib.request.Request(f"https://dns.google/resolve?name={name}&type={typ}", headers={"accept": "application/dns-json"})
    with opener.open(req, timeout=10) as r:
        data = json.load(r)
    code = {"A": 1, "NS": 2}[typ]
    return [a["data"].rstrip(".") for a in data.get("Answer", []) if a.get("type") == code]


def zone_ns(name: str) -> list[str]:
    """NS ближайшей зоны: tunnel.example.com → example.com → com."""
    parts = name.rstrip(".").split(".")
    for k in range(1, len(parts) - 1):
        ns = doh(".".join(parts[k:]), "NS")
        if ns:
            return sorted(ns)
    return []


def connect_via_proxy(host: str, port: int, timeout: float = 10) -> socket.socket:
    s = socket.create_connection(PROXY, timeout=timeout)
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(1024)
        if not chunk:
            raise OSError("прокси закрыл соединение")
        buf += chunk
    status = buf.split(b"\r\n", 1)[0]
    if b" 200" not in status:
        raise OSError("прокси: " + status.decode(errors="replace"))
    return s


def recv_exact(s: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise OSError("соединение оборвалось")
        out += chunk
    return out


def build_query(name: str, qid: int) -> bytes:
    hdr = struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0)  # RD=0: спрашиваем авторитетный сервер
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"
    return hdr + q + struct.pack(">HH", 1, 1)  # A, IN


def skip_name(msg: bytes, off: int) -> int:
    while True:
        ln = msg[off]
        if ln == 0:
            return off + 1
        if ln & 0xC0 == 0xC0:
            return off + 2
        off += 1 + ln


def parse(msg: bytes) -> tuple[int, bool, list[tuple[str, int]]]:
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        off = skip_name(msg, off) + 4
    ips = []
    for _ in range(an):
        off = skip_name(msg, off)
        typ, _, ttl, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        if typ == 1 and rdlen == 4:
            ips.append((socket.inet_ntoa(msg[off:off + 4]), ttl))
        off += rdlen
    return flags & 0xF, bool(flags & 0x0400), ips


def ask(ns_ip: str, name: str) -> tuple[int, bool, list[tuple[str, int]]]:
    q = build_query(name, int(time.time()) & 0xFFFF)
    with connect_via_proxy(ns_ip, 53) as s:
        s.sendall(struct.pack(">H", len(q)) + q)
        ln = struct.unpack(">H", recv_exact(s, 2))[0]
        return parse(recv_exact(s, ln))


def check_once(name: str, expect: str, ns_ips: dict[str, str], mask) -> bool:
    ok_all = True
    stamp = time.strftime("%H:%M:%S")
    for host, ip in ns_ips.items():
        try:
            rcode, aa, ips = ask(ip, name)
            got = mask(", ".join(f"{a} (TTL {t})" for a, t in ips)) or "—"
            good = rcode == 0 and any(a == expect for a, _ in ips)
            print(f"{stamp} {host} [{ip}]: {RCODES.get(rcode, rcode)}{' AA' if aa else ''} → {got}{'  ✓' if good else ''}", flush=True)
            ok_all &= good
        except OSError as e:
            print(f"{stamp} {host} [{ip}]: ошибка — {e}", flush=True)
            ok_all = False
    return ok_all


def main() -> int:
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description="A-запись домена сервера у авторитетных DNS")
    ap.add_argument("id", nargs="?", help="id сервера (по умолчанию — первый из secrets/servers.txt)")
    ap.add_argument("--name", help="имя (по умолчанию DOMAIN сервера)")
    ap.add_argument("--expect", help="ожидаемый IPv4 (по умолчанию IPV4 сервера)")
    ap.add_argument("--ns", help="NS через запятую (по умолчанию — NS зоны по DoH)")
    ap.add_argument("--port", type=int, default=T.DEFAULT_PORT, help="порт прокси на 127.0.0.1 (8891)")
    ap.add_argument("--wait-min", type=float, default=0, help="ждать появления записи до N минут")
    ap.add_argument("--every-s", type=float, default=180, help="пауза между проверками")
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    a = ap.parse_args()
    global PROXY
    PROXY = ("127.0.0.1", a.port)
    mask = lambda t: t  # noqa: E731
    if not (a.name and a.expect):
        S = T.secrets_root(a.secrets)
        srv = T.load_server(S, T.pick_server(S, a.id))
        a.name = a.name or srv["domain"]
        a.expect = a.expect or srv["ipv4"]
        mask = T.masker([srv])
    try:
        hosts = [h.strip() for h in a.ns.split(",") if h.strip()] if a.ns else zone_ns(a.name)
        if not hosts:
            raise OSError("NS зоны не найдены")
        ns_ips = {h: doh(h)[0] for h in hosts}
    except Exception as e:  # noqa: BLE001
        print(f"не удалось узнать NS зоны (прокси 127.0.0.1:{a.port} работает?): {e}", file=sys.stderr)
        return 2
    deadline = time.monotonic() + a.wait_min * 60
    while True:
        if check_once(a.name, a.expect, ns_ips, mask):
            print(f"готово: {a.name} → {mask(a.expect)} у всех NS")
            return 0
        if time.monotonic() + a.every_s > deadline:
            print("запись у NS не появилась за отведённое время")
            return 1
        time.sleep(a.every_s)


if __name__ == "__main__":
    sys.exit(main())
