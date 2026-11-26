"""Tau-VPN: сводка работы туннеля по logs/health-*.csv (их пишет сторож tunnel-agent раз в минуту).

  python -I scripts/health_report.py [с ГГГГ-ММ-ДДTЧЧ:ММ] [по ГГГГ-ММ-ДДTЧЧ:ММ]

Считает: долю минут, когда запрос через туннель прошёл; самый длинный перерыв; задержку нового соединения
(медиана и 95%); сколько времени работал каждый канал; сколько раз каналы были мертвы; запуски mihomo и
перечитывания конфига сторожем. Ничего не отправляет по сети.
"""
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    for st in (sys.stdout, sys.stderr):
        try:
            st.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    since = datetime.fromisoformat(sys.argv[1]) if len(sys.argv) > 1 else datetime.min
    until = datetime.fromisoformat(sys.argv[2]) if len(sys.argv) > 2 else datetime.max
    rows = []
    for f in sorted((ROOT / "logs").glob("health-*.csv")):
        for line in f.read_text(encoding="utf-8").splitlines()[1:]:
            p = line.split(";")
            if len(p) < 8:
                continue
            t = datetime.fromisoformat(p[0])
            if since <= t <= until:
                rows.append((t, p[1] == "1", p[2], p[3], p[4], int(p[5]), int(p[6]), int(p[7])))
    if not rows:
        print("нет строк за этот период"); return
    rows.sort()
    ok = [r for r in rows if r[5] >= 0]
    print(f"период: {rows[0][0]:%d.%m %H:%M} — {rows[-1][0]:%d.%m %H:%M}, строк {len(rows)} (раз в минуту)")
    gaps = [(a[0], b[0]) for a, b in zip(rows, rows[1:]) if b[0] - a[0] > timedelta(minutes=3)]
    if gaps:
        print(f"  пропуски записи (сторож не работал или ПК спал): {len(gaps)}; "
              + ", ".join(f"{a:%H:%M}–{b:%H:%M}" for a, b in gaps[:8]))
    print(f"  запрос через туннель прошёл: {len(ok)}/{len(rows)} = {100 * len(ok) / len(rows):.2f}%")
    nowifi = sum(1 for r in rows if not r[1])
    if nowifi:
        print(f"  из них сети не было: {nowifi} мин")
    longest, cur = 0, 0
    for r in rows:
        cur = cur + 1 if r[5] < 0 else 0
        longest = max(longest, cur)
    print(f"  самый длинный перерыв подряд: {longest} мин")
    if ok:
        ms = sorted(r[5] for r in ok)
        print(f"  новое соединение через туннель: медиана {ms[len(ms) // 2]} мс, 95% {ms[max(0, int(len(ms) * 0.95) - 1)]} мс, макс {ms[-1]} мс")
    act = Counter(r[2] or "—" for r in rows)
    print("  активный канал: " + ", ".join(f"{k} {100 * v / len(rows):.1f}%" for k, v in act.most_common()))
    dead = Counter()
    for r in rows:
        for m in r[4].split():
            name, _, d = m.partition("=")
            if d == "dead":
                dead[name] += 1
    if dead:
        print("  минут, когда канал был мёртв: " + ", ".join(f"{k} {v}" for k, v in dead.most_common()))
    fixed = sum(1 for r in rows if r[3])
    if fixed:
        print(f"  канал закреплён вручную: {fixed} мин")
    starts = max(r[6] for r in rows)
    reloads = max(r[7] for r in rows)
    print(f"  запусков mihomo сторожем (с последнего старта сторожа): {starts}; перечитываний конфига: {reloads}")


if __name__ == "__main__":
    main()
