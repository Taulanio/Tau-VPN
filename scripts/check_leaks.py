"""Tau-VPN: проверка утечек через туннель — по каждому каналу (закрепление через API, в конце снимается).

  python -I scripts/check_leaks.py                    # все каналы группы TUNNEL
  python -I scripts/check_leaks.py nl1/udp,nl1/tcp    # только эти
  python -I scripts/check_leaks.py --country NL       # ожидаемая страна выхода (иначе COUNTRY из server.env, если есть)

Что проверяется:
  1. Адрес выхода и страна в разных базах: ipinfo, ip-api, geojs (MaxMind GeoLite2), ipwho.is, ip2location.io.
     Ожидается: у всех адрес именно того сервера, чей канал закреплён, и одна страна (заданная — если задана).
  2. IPv6 наружу: api6.ipify.org должен быть недоступен.
  3. DNS: какие резолверы видит сайт (bash.ws, тест dnsleak) — имена резолвит сервер своим unbound, ожидаются
     только адреса сервера, никаких резолверов провайдера и никакой страны, откуда вы выходите (--home-country, RU).
Только нейтральные адреса. Адреса серверов в выводе — <id:IP>.
"""
import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

OP = None
UA = {"User-Agent": "curl/8.10"}
mask = str
HOME = {"RU": ("Russia", "Russian Federation")}


def get_json(url: str, timeout: float = 12) -> dict:
    with OP.open(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return json.loads(r.read())


GEO = [
    ("ipinfo", "https://ipinfo.io/json", lambda j: (j.get("ip"), j.get("country"), j.get("city"), j.get("org"))),
    ("ip-api", "http://ip-api.com/json/?fields=query,countryCode,city,as", lambda j: (j.get("query"), j.get("countryCode"), j.get("city"), j.get("as"))),
    # MaxMind GeoLite2 через geojs: ifconfig.co тоже на GeoLite2, но бывает со старой копией базы.
    ("MaxMind (geojs)", "https://get.geojs.io/v1/ip/geo.json", lambda j: (j.get("ip"), j.get("country_code"), j.get("city"), j.get("organization_name"))),
    ("ipwho.is", "https://ipwho.is/", lambda j: (j.get("ip"), j.get("country_code"), j.get("city"), (j.get("connection") or {}).get("org"))),
    ("ip2location", "https://api.ip2location.io/", lambda j: (j.get("ip"), j.get("country_code"), j.get("city_name"), j.get("as"))),
]


def geo_check(expect_ip: str, country: str) -> bool:
    ok, seen = True, set()
    for name, url, pick in GEO:
        try:
            ip, cc, city, org = pick(get_json(url))
            good = ip == expect_ip and (not country or cc == country)
            seen.add(cc)
            ok &= good
            print(f"    {'✓' if good else '✗'} {name:22} {mask(ip):12} {cc} {city or '—'} · {org or '—'}")
        except Exception as e:  # noqa: BLE001
            print(f"    ? {name:22} ошибка: {mask(repr(e))[:90]}")
    if len(seen) > 1:
        print(f"    ✗ базы расходятся в стране: {', '.join(sorted(map(str, seen)))} — часть сайтов увидит другую страну")
        ok = False
    try:
        with OP.open(urllib.request.Request("https://api6.ipify.org", headers=UA), timeout=8) as r:
            print(f"    ✗ IPv6 наружу ЕСТЬ: {r.read().decode()[:60]}")
            ok = False
    except Exception:  # noqa: BLE001
        print("    ✓ IPv6 наружу недоступен")
    return ok


def dns_check(home: str) -> bool:
    try:
        with OP.open(urllib.request.Request("https://bash.ws/id", headers=UA), timeout=12) as r:
            test_id = r.read().decode().strip()
    except Exception as e:  # noqa: BLE001
        print(f"    ? DNS-тест: не получил id ({mask(repr(e))[:80]})"); return False
    for i in range(1, 9):  # имена резолвит сервер — сайт видит, кто к нему пришёл за ними
        try:
            OP.open(urllib.request.Request(f"http://{i}.{test_id}.bash.ws", headers=UA), timeout=4).close()
        except Exception:  # noqa: BLE001
            pass
    time.sleep(1)
    try:
        res = get_json(f"https://bash.ws/dnsleak/test/{test_id}?json")
    except Exception as e:  # noqa: BLE001
        print(f"    ? DNS-тест: нет результата ({mask(repr(e))[:80]})"); return False
    dns = [r for r in res if r.get("type") == "dns"]
    ok = bool(dns)
    for r in dns:
        good = r.get("country_name") not in HOME.get(home, (home,))
        ok &= good
        print(f"    {'✓' if good else '✗'} резолвер {mask(r.get('ip')):16} {r.get('country_name')} · {r.get('asn')}")
    if not dns:
        print("    ? DNS-тест: резолверы не увидены")
    return ok


def main() -> int:
    global OP, mask
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description="проверка утечек через туннель")
    ap.add_argument("channels", nargs="?", help="каналы через запятую (по умолчанию — все в группе TUNNEL)")
    ap.add_argument("--country", help="ожидаемая страна выхода, код ISO (NL, DE …)")
    ap.add_argument("--home-country", default="RU", help="страна, резолверов которой быть не должно (RU)")
    ap.add_argument("--port", type=int, default=T.DEFAULT_PORT, help="вход туннеля на 127.0.0.1 (8891)")
    ap.add_argument("--api-port", type=int, default=T.DEFAULT_API_PORT)
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    a = ap.parse_args()
    S = T.secrets_root(a.secrets)
    ids = T.server_ids(S)
    servers = {i: T.load_server(S, i, ids) for i in ids}
    mask = lambda t: T.masker(servers.values())(str(t))  # noqa: E731
    proxy = f"http://127.0.0.1:{a.port}"
    OP = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    chans = a.channels.split(",") if a.channels else T.channels(S, a.api_port)
    total = True
    try:
        for ch in chans:
            sid = ch.split("/", 1)[0]
            if sid not in servers:
                print(f"== {ch}: сервера {sid!r} нет в secrets/servers.txt — пропускаю")
                total = False
                continue
            T.api(S, "PUT", f"/proxies/{T.GROUP}", {"name": ch}, port=a.api_port)
            if T.api(S, "GET", f"/proxies/{T.GROUP}", port=a.api_port).get("now") != ch:
                print(f"== {ch}: канал не жив — пропускаю")
                total = False
                continue
            country = (a.country or servers[sid]["env"].get("COUNTRY") or "").upper()
            print(f"== {ch} (выход {mask(servers[sid]['ipv4'])}{', страна ' + country if country else ''})")
            total &= geo_check(servers[sid]["ipv4"], country)
            total &= dns_check(a.home_country.upper())
    finally:
        T.api(S, "DELETE", f"/proxies/{T.GROUP}", port=a.api_port)
    print("ИТОГ:", "чисто" if total else "есть замечания (см. ✗ и ?)")
    return 0 if total else 1


if __name__ == "__main__":
    sys.exit(main())
