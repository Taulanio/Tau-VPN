"""Tau-VPN: наблюдение за клиентом во время учения (на сервере — server/drill.sh, перекрывает канал на время).

  python -I scripts/drill.py <секунд> [метка] [--port 8891] [--api-port 8902]

Каждую секунду — какой канал выбран в группе TUNNEL; без перерыва — запросы через 127.0.0.1:<порт>
(новое соединение, как у браузера; таймаут 6 с) к нейтральному адресу. Печатает только перемены и итог:
сколько секунд запросы не проходили, когда группа ушла на запасной канал и когда вернулась.
"""
import argparse
import sys
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

URL = "https://www.gstatic.com/generate_204"


def main() -> None:
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description="наблюдение за клиентом во время учения")
    ap.add_argument("seconds", nargs="?", type=int, default=200)
    ap.add_argument("label", nargs="?", default="учение")
    ap.add_argument("--port", type=int, default=T.DEFAULT_PORT, help="вход туннеля на 127.0.0.1 (8891)")
    ap.add_argument("--api-port", type=int, default=T.DEFAULT_API_PORT)
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    a = ap.parse_args()
    S = T.secrets_root(a.secrets)
    dur, label = a.seconds, a.label
    VIA = urllib.request.build_opener(urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{a.port}"}))

    def group_now() -> str:
        try:
            return T.api(S, "GET", f"/proxies/{T.GROUP}", port=a.api_port, timeout=2).get("now", "?")
        except Exception:  # noqa: BLE001
            return "API?"

    t0 = time.time()
    rel = lambda: time.time() - t0  # noqa: E731
    probes: list[tuple[float, float, bool, float]] = []  # начало, конец, успех, мс
    stop = threading.Event()

    def prober() -> None:
        while not stop.is_set():
            s = rel()
            ok = False
            try:
                with VIA.open(urllib.request.Request(URL, headers={"User-Agent": "curl/8.10"}), timeout=6) as r:
                    ok = r.status == 204
            except Exception:  # noqa: BLE001
                pass
            e = rel()
            probes.append((s, e, ok, (e - s) * 1000))
            time.sleep(max(0.0, 1.0 - (e - s)))

    th = threading.Thread(target=prober, daemon=True)
    th.start()
    print(f"== {label}: {dur} с наблюдения, канал группы и запросы через туннель (127.0.0.1:{a.port})")
    last_now, changes = None, []
    last_ok = None
    while rel() < dur:
        n = group_now()
        if n != last_now:
            changes.append((rel(), n))
            print(f"  {rel():6.1f} с  канал группы → {n}")
            last_now = n
        if probes and probes[-1][2] != last_ok:
            last_ok = probes[-1][2]
            p = probes[-1]
            print(f"  {p[1]:6.1f} с  запрос {'проходит' if last_ok else 'НЕ проходит'} ({p[3]:.0f} мс)")
        time.sleep(1)
    stop.set()
    th.join(8)
    fails = [p for p in probes if not p[2]]
    oks = [p for p in probes if p[2]]
    print(f"== итог: запросов {len(probes)}, не прошло {len(fails)}")
    if fails:
        first_fail = fails[0][0]
        after = [p for p in oks if p[0] > first_fail]
        back = after[0][1] if after else None
        print(f"  первый неудачный запрос начат на {first_fail:.1f} с; "
              + (f"первый удачный после него закончен на {back:.1f} с → перерыв {back - first_fail:.1f} с" if back else "удачных после него нет"))
        # самый длинный подряд перерыв
        longest, cur = 0.0, None
        for p in probes:
            if not p[2]:
                cur = p[0] if cur is None else cur
            elif cur is not None:
                longest = max(longest, p[1] - cur); cur = None
        print(f"  самый длинный перерыв подряд: {longest:.1f} с")
    if oks:
        ms = sorted(p[3] for p in oks)
        print(f"  удачные: медиана {ms[len(ms) // 2]:.0f} мс, 95% {ms[int(len(ms) * 0.95) - 1]:.0f} мс")
    print("  смены канала: " + ", ".join(f"{t:.0f} с → {n}" for t, n in changes))


if __name__ == "__main__":
    main()
