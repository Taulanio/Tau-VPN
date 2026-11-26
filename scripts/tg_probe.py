"""Tau-VPN: проба дата-центров Telegram через туннель (только чтение).
Первый запрос Telegram (req_pq_multi) к DC2, DC4, DC5 двумя способами: как Telegram через HTTP-прокси
(POST /api на порт 80) и обычный TCP на 443 через SOCKS5. Ответ resPQ — сервер Telegram доступен.
  python -I scripts/tg_probe.py            # вход туннеля 127.0.0.1:8891
  python -I scripts/tg_probe.py 8891       # другой порт
Адреса DC — общеизвестные адреса Telegram (check_no_secrets: allow-ip)."""
import os, socket, statistics, struct, sys, time

if sys.argv[1:2] in (['-h'], ['--help']):
    print(__doc__)
    sys.exit(0)

PROXY = ('127.0.0.1', int(sys.argv[1]) if len(sys.argv) > 1 else 8891)
DCS = {'DC2': '149.154.167.51', 'DC4': '149.154.167.91', 'DC5': '91.108.56.130'}
RESPQ = struct.pack('<I', 0x05162463)


def req_pq():
    msg_id = (int(time.time() * 2**32)) & ~3
    return struct.pack('<qqi', 0, msg_id, 20) + struct.pack('<I', 0xbe7e8ef1) + os.urandom(16)


def recv_all(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            break
        b += c
    return b


def via_http(ip):
    body = req_pq()
    t0 = time.perf_counter()
    s = socket.create_connection(PROXY, timeout=15)
    s.sendall((f'POST http://{ip}/api HTTP/1.1\r\nHost: {ip}\r\nContent-Type: application/octet-stream\r\n'
               f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body)
    data = b''
    while True:
        c = s.recv(4096)
        if not c:
            break
        data += c
    s.close()
    dt = time.perf_counter() - t0
    head, _, payload = data.partition(b'\r\n\r\n')
    ok = head.startswith(b'HTTP/1.1 200') and payload[20:24] == RESPQ
    return ok, dt, head.split(b'\r\n')[0].decode(errors='replace')


def via_socks_tcp(ip):
    t0 = time.perf_counter()
    s = socket.create_connection(PROXY, timeout=15)
    s.sendall(b'\x05\x01\x00')
    assert recv_all(s, 2) == b'\x05\x00'
    s.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(ip) + struct.pack('>H', 443))
    rep = recv_all(s, 10)
    if len(rep) < 2 or rep[1] != 0:
        return False, time.perf_counter() - t0, f'SOCKS отказ {rep[1:2].hex()}'
    t_conn = time.perf_counter() - t0
    body = req_pq()
    s.sendall(b'\xee\xee\xee\xee' + struct.pack('<I', len(body)) + body)   # транспорт «intermediate»
    n = struct.unpack('<I', recv_all(s, 4))[0]
    payload = recv_all(s, n)
    s.close()
    dt = time.perf_counter() - t0
    return payload[20:24] == RESPQ, dt, f'соединение {t_conn*1000:.0f} мс'


for st in (sys.stdout, sys.stderr):
    try:
        st.reconfigure(encoding='utf-8')
    except (AttributeError, ValueError):
        pass

for name, ip in DCS.items():
    for label, fn in (('HTTP :80 (как Telegram с HTTP-прокси)', via_http), ('TCP :443 через SOCKS5', via_socks_tcp)):
        res = []
        for _ in range(3):
            try:
                res.append(fn(ip))
            except Exception as e:
                res.append((False, 0.0, f'{type(e).__name__}: {e}'))
            time.sleep(0.3)
        good = [r[1] for r in res if r[0]]
        med = f'{statistics.median(good)*1000:.0f} мс' if good else '—'
        print(f'{name} {label}: ответ Telegram {len(good)}/3, медиана {med}; {res[-1][2]}')
