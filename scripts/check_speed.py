"""Tau-VPN: скорость и задержка — напрямую через физический адаптер и через туннель, к одним и тем же адресам.

  python -I scripts/check_speed.py speed [direct|proxy|both] [--mb 50]   # скачивание первых N МБ (Range)
  python -I scripts/check_speed.py latency [--n 8]    # по каждому каналу: новое соединение и повторный запрос
  python -I scripts/check_speed.py load [--n 12]      # то же во время большой загрузки (тормозит ли тяжёлый трафик лёгкий)

Только нейтральные адреса: зеркала Ubuntu, Cloudflare speed, www.gstatic.com/generate_204.
direct: сокет привязан к физическому адаптеру (мимо туннеля и чужих VPN); имена — DoH через тот же адаптер.
proxy:  HTTP CONNECT через 127.0.0.1:<порт> (по умолчанию 8891); имена резолвит сервер.
latency/load закрепляют каналы через API mihomo (127.0.0.1:8902) по очереди; в конце закрепление снимается.
"""
import argparse
import http.client
import json
import re
import socket
import ssl
import statistics
import sys
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

DOH_IP = "8.8.8.8"  # dns.google (DoH JSON)
TARGETS = {
    "nl-leaseweb": "https://mirror.nl.leaseweb.net/ubuntu-releases/noble/ubuntu-24.04.4-desktop-amd64.iso",
    "nl-nluug": "https://ftp.nluug.nl/os/Linux/distr/ubuntu-releases/noble/ubuntu-24.04.4-desktop-amd64.iso",
    "ru-yandex": "https://mirror.yandex.ru/ubuntu-releases/noble/ubuntu-24.04.4-desktop-amd64.iso",
    "cloudflare": "https://speed.cloudflare.com/__down?bytes=100000000",
}
LOAD_URL = TARGETS["nl-leaseweb"]
HOST = "www.gstatic.com"
DEADLINE_S = 15  # не дольше стольких секунд на один замер
PROXY = ("127.0.0.1", T.DEFAULT_PORT)
_IFINDEX = None


def ifindex():
    global _IFINDEX
    if _IFINDEX is None:
        _IFINDEX = T.physical_iface()[1]
        if not _IFINDEX:
            raise RuntimeError("не найден физический адаптер с маршрутом по умолчанию")
    return _IFINDEX


def bound_socket(kind):
    s = socket.socket(socket.AF_INET, kind)
    T.bind_to_iface(s, ifindex())
    s.settimeout(20)
    return s


def resolve_direct(host):
    # Системный DNS может быть подменён другим VPN (fake-IP), а порт 53 мимо него закрыт — DoH Google через тот же адаптер.
    s = bound_socket(socket.SOCK_STREAM)
    s.connect((DOH_IP, 443))
    tls = ssl.create_default_context().wrap_socket(s, server_hostname="dns.google")
    tls.sendall(f"GET /resolve?name={host}&type=A HTTP/1.1\r\nHost: dns.google\r\nConnection: close\r\n\r\n".encode())
    buf = b""
    while True:
        b = tls.recv(65536)
        if not b:
            break
        buf += b
    tls.close()
    body = buf.partition(b"\r\n\r\n")[2]
    if b"chunked" in buf.partition(b"\r\n\r\n")[0].lower():
        out, rest = b"", body
        while rest:
            size_s, _, rest = rest.partition(b"\r\n")
            n = int(size_s.split(b";")[0], 16)
            if n == 0:
                break
            out, rest = out + rest[:n], rest[n + 2:]
        body = out
    for a in json.loads(body).get("Answer", []):
        if a.get("type") == 1:
            return a["data"]
    raise RuntimeError(f"DNS: нет A-записи для {host}")


def open_tls(mode, host, port_proxy):
    if mode == "direct":
        s = bound_socket(socket.SOCK_STREAM)
        s.connect((resolve_direct(host), 443))
    else:
        s = socket.create_connection(("127.0.0.1", port_proxy), timeout=20)
        s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(4096)
            if not chunk:
                raise RuntimeError("прокси закрыл соединение")
            resp += chunk
        if b" 200" not in resp.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"прокси: {resp.split(chr(13).encode(), 1)[0]!r}")
    return ssl.create_default_context().wrap_socket(s, server_hostname=host)


def fetch(mode, url, nbytes, port_proxy):
    for _ in range(4):
        m = re.match(r"https://([^/]+)(/.*)", url)
        host, path = m.group(1), m.group(2)
        t0 = time.perf_counter()
        tls = open_tls(mode, host, port_proxy)
        t_conn = time.perf_counter()
        rng = "" if "__down" in path else f"Range: bytes=0-{nbytes - 1}\r\n"  # Cloudflare на Range отвечает 403
        tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n{rng}"
                    "User-Agent: curl/8.18.0\r\nConnection: close\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = tls.recv(65536)
            if not chunk:
                break
            buf += chunk
        head, _, body = buf.partition(b"\r\n\r\n")
        t_first = time.perf_counter()
        status = head.split(b"\r\n", 1)[0].decode(errors="replace")
        loc = re.search(rb"(?im)^location:\s*(\S+)", head)
        if status.split()[1].startswith("3") and loc:
            tls.close()
            url = loc.group(1).decode()
            continue
        got = len(body)
        while got < nbytes and time.perf_counter() - t_first < DEADLINE_S:
            chunk = tls.recv(65536)
            if not chunk:
                break
            got += len(chunk)
        dt = time.perf_counter() - t_first
        tls.close()
        return status, host, got, dt, (t_conn - t0) * 1000, (t_first - t_conn) * 1000
    raise RuntimeError("слишком много редиректов")


def one_round() -> tuple[float, float]:
    """Новое соединение через прокси: CONNECT + TLS + GET; затем повторный GET в том же соединении. Время в мс."""
    t0 = time.perf_counter()
    c = http.client.HTTPSConnection(HOST, 443, timeout=10, context=ssl.create_default_context())
    c.set_tunnel(HOST, 443)
    c._create_connection = lambda addr, timeout=None, source_address=None: socket.create_connection(PROXY, timeout)
    c.request("GET", "/generate_204")
    r = c.getresponse(); r.read()
    t_new = (time.perf_counter() - t0) * 1000
    t1 = time.perf_counter()
    c.request("GET", "/generate_204")
    r = c.getresponse(); r.read()
    t_rep = (time.perf_counter() - t1) * 1000
    c.close()
    return t_new, t_rep



def cmd_speed(a):
    modes = ["direct", "proxy"] if a.mode == "both" else [a.mode]
    for name, url in TARGETS.items():
        for mode in modes:
            try:
                st, host, got, dt, conn, ttfb = fetch(mode, url, a.mb * 1_000_000, PROXY[1])
                print(f"{name:12} {mode:6}: {got / 1e6:5.1f} МБ за {dt:5.1f} с = {got * 8 / dt / 1e6:6.1f} Мбит/с "
                      f"| соединение {conn:4.0f} мс, первый байт {ttfb:4.0f} мс | {st} ({host})")
            except Exception as e:  # noqa: BLE001 — замер, печатаем и идём дальше
                print(f"{name:12} {mode:6}: ошибка {type(e).__name__}: {e}")
    return 0


def pinned(S, api_port):
    """По очереди закрепляет каждый канал группы TUNNEL; отдаёт имя канала. В конце закрепление снимается."""
    try:
        for ch in T.channels(S, api_port):
            T.api(S, "PUT", f"/proxies/{T.GROUP}", {"name": ch}, port=api_port)
            if T.api(S, "GET", f"/proxies/{T.GROUP}", port=api_port).get("now") != ch:
                print(f"{ch:10}: канал не жив — пропускаю")
                continue
            yield ch
    finally:
        T.api(S, "DELETE", f"/proxies/{T.GROUP}", port=api_port)


def cmd_latency(a, S):
    for ch in pinned(S, a.api_port):
        one_round()  # прогрев: первое соединение канала не считаем
        news, reps = [], []
        for _ in range(a.n):
            x, y = one_round()
            news.append(x)
            reps.append(y)
            time.sleep(0.3)
        print(f"{ch:10}: новое соединение мед {statistics.median(news):5.0f} мс (мин {min(news):4.0f}), "
              f"повторный запрос мед {statistics.median(reps):4.0f} мс (мин {min(reps):4.0f})")
    return 0


def cmd_load(a, S):
    """По каждому каналу — большая загрузка в фоне и одновременно замеры нового/повторного запроса.
    Показывает, тормозит ли тяжёлый трафик лёгкие запросы (у TCP-канала все соединения внутри общих TCP — риск HOL)."""
    for ch in pinned(S, a.api_port):
        got = {"bytes": 0, "t": 0.0}

        def dl() -> None:
            op = urllib.request.build_opener(urllib.request.ProxyHandler({"https": f"http://{PROXY[0]}:{PROXY[1]}"}))
            req = urllib.request.Request(LOAD_URL, headers={"Range": "bytes=0-157286399"})  # 150 МБ
            t = time.perf_counter()
            try:
                with op.open(req, timeout=30) as r:
                    while (chunk := r.read(262144)) and time.perf_counter() - t < 25:
                        got["bytes"] += len(chunk)
            finally:
                got["t"] = time.perf_counter() - t

        th = threading.Thread(target=dl, daemon=True)
        th.start()
        time.sleep(2)
        news, reps = [], []
        for _ in range(a.n):
            if not th.is_alive():
                break
            try:
                x, y = one_round()
                news.append(x)
                reps.append(y)
            except Exception as e:  # noqa: BLE001
                print(f"{ch:10}: ошибка запроса под нагрузкой — {e!r}"[:160])
            time.sleep(0.3)
        th.join(40)
        mbit = got["bytes"] * 8 / 1e6 / got["t"] if got["t"] else 0
        if news:
            print(f"{ch:10}: под загрузкой {mbit:4.0f} Мбит/с — новое соединение мед {statistics.median(news):5.0f} мс "
                  f"(макс {max(news):5.0f}), повторный мед {statistics.median(reps):4.0f} мс (макс {max(reps):5.0f}), "
                  f"замеров {len(news)}")
    return 0


def main():
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description="скорость и задержка туннеля")
    ap.add_argument("cmd", nargs="?", choices=["speed", "latency", "load"], default="speed")
    ap.add_argument("mode", nargs="?", choices=["direct", "proxy", "both"], default="both", help="для speed")
    ap.add_argument("--mb", type=int, default=50, help="speed: сколько МБ качать с каждого адреса")
    ap.add_argument("--n", type=int, default=0, help="latency/load: замеров на канал (8 / 12)")
    ap.add_argument("--port", type=int, default=T.DEFAULT_PORT, help="вход туннеля на 127.0.0.1 (8891)")
    ap.add_argument("--api-port", type=int, default=T.DEFAULT_API_PORT)
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    a = ap.parse_args()
    global PROXY
    PROXY = ("127.0.0.1", a.port)
    if a.cmd == "speed":
        return cmd_speed(a)
    S = T.secrets_root(a.secrets)
    if a.cmd == "latency":
        a.n = a.n or 8
        return cmd_latency(a, S)
    a.n = a.n or 12
    return cmd_load(a, S)


if __name__ == "__main__":
    sys.exit(main())
