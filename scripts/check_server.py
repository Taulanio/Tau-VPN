"""Tau-VPN: проверка сервера <id> по SSH — службы, порты, вход только по ключу, сертификат, DNS, журналы.

  python -I scripts/check_server.py [<id>] [--via auto|tunnel|proxy|direct|default]
  python -I scripts/check_server.py [<id>] --outside   # что видит посторонний: прямое подключение к 443 и 80

Без id — первый (единственный) сервер. Ничего не меняет. Код выхода 0 — всё в порядке, 1 — есть ошибки.
Обычные проверки идут на сервере (своими средствами сервера), с ПК — только SSH.
--outside — прямо с ПК через физический адаптер (мимо туннеля и чужих VPN): 443 со своим именем (настоящий сайт с
сертификатом), 443 с чужим именем (self-steal: отдаётся тот же свой сайт-заглушка, не чужой), порт 80 (перенаправление на https). Адрес — <id:IP>.
"""
import argparse
import socket
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

CHECK = r'''
set -u
ok(){ echo "OK|$1|$2"; }
bad(){ echo "FAIL|$1|$2"; }
warn(){ echo "WARN|$1|$2"; }
chk(){ if eval "$2" >/dev/null 2>&1; then ok "$1" "$3"; else bad "$1" "$4"; fi; }
D=__DOMAIN__
[ -s /etc/pc-tunnel/net.env ] && . /etc/pc-tunnel/net.env || { bad net.env "нет /etc/pc-tunnel/net.env (awg.sh setup)"; NET=; PORT=; }
for s in tunnel-awg tunnel-ss tunnel-xray unbound nginx nftables; do
  chk "служба $s" "systemctl is-active -q $s" "работает" "не работает: $(systemctl is-active $s 2>/dev/null)"
done
[ -n "$PORT" ] && chk "AWG UDP $PORT" "ss -Hulpn 'sport = :$PORT' | grep -q amneziawg" "слушает" "не слушает"
[ -n "$NET" ] && chk "адрес $NET.1" "ip -4 addr show awg0 | grep -q 'inet $NET.1/'" "на awg0" "нет на awg0"
SSP=$(python3 -c 'import json;print(json.load(open("/etc/pc-tunnel-ss/config.json"))["server_port"])' 2>/dev/null || true)
[ -n "$SSP" ] && chk "SS $NET.1:$SSP" "ss -Htlpn 'sport = :$SSP' | grep -q '$NET.1:$SSP'" "слушает только внутри туннеля" "не слушает на $NET.1"
[ -n "$SSP" ] && { if ss -Htlpn "sport = :$SSP" | grep -vq "$NET.1:$SSP"; then bad "SS снаружи" "слушает не только на $NET.1"; else ok "SS снаружи" "закрыт"; fi; }
chk "Xray TCP 443" "ss -Htlpn 'sport = :443' | grep -q xray" "слушает" "не слушает"
chk "nginx 127.0.0.1:8443" "ss -Htln 'sport = :8443' | grep -q '127.0.0.1:8443'" "только локально" "не слушает"
if ss -Htln 'sport = :8443' | grep -vq '127.0.0.1:8443'; then bad "nginx 8443 снаружи" "слушает не только 127.0.0.1"; fi
chk "вход по паролю" "sshd -T | grep -qx 'passwordauthentication no'" "выключен" "ВКЛЮЧЁН (deploy_server.py <id> nopass)"
chk "вход root" "sshd -T | grep -qE '^permitrootlogin (prohibit-password|without-password)$'" "только по ключу" "не только по ключу"
chk "мёртвая рука" "! systemctl is-active -q tunnel-deadman.timer" "снята" "ВЗВЕДЕНА — вызвать harden.sh disarm"
C=/etc/letsencrypt/live/$D/fullchain.pem
if [ -s "$C" ]; then
  chk "сертификат $D" "openssl x509 -in $C -noout -checkend 1209600" "действует ещё ≥ 14 дней ($(openssl x509 -in $C -noout -enddate | cut -d= -f2))" "истекает меньше чем через 14 дней"
  chk "сертификат для имени" "openssl x509 -in $C -noout -checkhost $D | grep -q 'does match'" "совпадает с $D" "не для $D"
  chk "продление" "systemctl is-active -q certbot.timer" "certbot.timer работает" "certbot.timer не работает"
  code=$(curl -s -o /dev/null -w '%{http_code} %{ssl_verify_result}' --max-time 10 --resolve "$D:8443:127.0.0.1" "https://$D:8443/" 2>/dev/null || true)
  [ "$code" = "200 0" ] && ok "сайт https://$D" "200, сертификат проверен" || bad "сайт https://$D" "ответ: ${code:-нет}"
else
  bad "сертификат $D" "нет (xray.sh cert $D)"
fi
WANIP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}')
DNSIP=$(getent ahostsv4 "$D" 2>/dev/null | awk 'NR==1{print $1}')
[ -n "$DNSIP" ] && [ "$DNSIP" = "$WANIP" ] && ok "A-запись $D" "указывает на этот сервер" || warn "A-запись $D" "указывает не на этот сервер (или не резолвится): поменять у регистратора"
[ -n "$NET" ] && chk "DNS $NET.1" "dig +time=3 +tries=1 +short @$NET.1 example.com A | grep -qE '^[0-9.]+$'" "unbound отвечает в туннеле" "unbound не отвечает"
chk "системный DNS" "grep -qx 'nameserver 127.0.0.1' /etc/resolv.conf" "только свой unbound" "не свой unbound (privacy.sh dns)"
chk "BBR" "[ \"\$(sysctl -n net.ipv4.tcp_congestion_control)\" = bbr ]" "включён" "выключен (harden.sh base)"
chk "пересылка IPv4" "[ \"\$(sysctl -n net.ipv4.ip_forward)\" = 1 ]" "включена" "выключена"
chk "MPTCP" "[ \"\$(sysctl -n net.mptcp.enabled 2>/dev/null || echo 0)\" = 0 ]" "выключен" "включён"
chk "NAT туннеля" "nft list table ip pctunnelnat | grep -q masquerade" "есть" "нет (firewall.sh apply)"
chk "журнал" "grep -qh '^Storage=volatile' /etc/systemd/journald.conf.d/*.conf" "только в памяти" "пишется на диск"
chk "rsyslog" "! systemctl is-active -q rsyslog" "выключен" "работает"
chk "автообновления" "dpkg -s unattended-upgrades >/dev/null 2>&1 && systemctl is-enabled -q apt-daily-upgrade.timer" "unattended-upgrades стоит, таймер включён" "нет автообновлений (harden.sh base)"
chk "журналы входов" "systemctl is-active -q tunnel-wipe-logins.timer" "стираются каждые 10 минут" "таймер не работает (privacy.sh logs)"
echo "INFO|фильтр входящих|$(cat /etc/pc-tunnel/firewall 2>/dev/null || echo off) (необязателен: firewall.sh on)"
echo "INFO|xray|$(/usr/local/bin/xray version 2>/dev/null | head -1 | cut -d' ' -f1-2)"
echo "INFO|ssserver|$(/usr/local/bin/ssserver --version 2>/dev/null | head -1)"
echo "INFO|снаружи слушают|$(ss -tulnH | awk '{print $1"/"$5}' | grep -vE '/(127[.]|\[::1\]|'"${NET:-x}"'[.]1:)' | sort -u | paste -sd' ')"
'''


def run_checks(r, srv: dict) -> int:
    rc, out = r.run(CHECK.replace("__DOMAIN__", srv["domain"]), capture=True, timeout=120)
    bad = warn = 0
    for line in out.splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            print("  " + line)
            continue
        st, name, detail = parts
        mark = {"OK": "ok  ", "FAIL": "ОШИБКА", "WARN": "внимание", "INFO": "    "}.get(st, st)
        bad += st == "FAIL"
        warn += st == "WARN"
        print(f"  {mark:8} {name}: {detail}")
    print(f"[check] {srv['id']}: ошибок {bad}, замечаний {warn}")
    return 1 if bad else 0


def bound_conn(ip: str, port: int, idx: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if idx:
        T.bind_to_iface(s, idx)   # мимо туннеля и маршрутов других VPN
    s.settimeout(10)
    s.connect((ip, port))
    return s


def outside(srv: dict) -> int:
    """Как сервер выглядит снаружи (бывшая проверка «probe»). Ошибка — только если не ответил сайт со своим именем."""
    ip, sni, mask = srv["ipv4"], srv["domain"], T.masker([srv])
    name, idx = T.physical_iface()
    print(f"[outside] {srv['id']} ({mask(ip)}) через адаптер {name or 'по умолчанию'}")
    bad = 0
    for label, server_name, verify in (("своё имя", sni, True), ("чужое имя www.microsoft.com", "www.microsoft.com", False)):
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with ctx.wrap_socket(bound_conn(ip, 443, idx), server_hostname=server_name) as t:
                cert = t.getpeercert(binary_form=False) or {}
                subj = dict(x[0] for x in cert.get("subject", ())).get("commonName", "—") if verify else "не проверялся"
                print(f"  443 {label}: TLS {t.version()}, ALPN {t.selected_alpn_protocol()}, сертификат CN={subj}")
        except Exception as e:  # noqa: BLE001
            bad += verify
            print(mask(f"  443 {label}: ошибка — {e!r}")[:200])
    try:  # сайт по HTTP/1.1 с проверкой сертификата — видно содержимое страницы
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["http/1.1"])
        with ctx.wrap_socket(bound_conn(ip, 443, idx), server_hostname=sni) as t:
            t.sendall(f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while chunk := t.recv(4096):
                data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        title = body.split(b"<title>", 1)[-1].split(b"</title>", 1)[0].decode(errors="replace") if b"<title>" in body else "—"
        srv_hdr = [h.decode(errors="replace") for h in head.split(b"\r\n") if h.lower().startswith(b"server:")]
        first = head.split(b"\r\n", 1)[0].decode(errors="replace")
        print(f"  443 страница: {first}, <title>{title}</title>, {srv_hdr[0] if srv_hdr else 'без заголовка Server'}")
    except Exception as e:  # noqa: BLE001
        bad += 1
        print(mask(f"  443 страница: ошибка — {e!r}")[:200])
    try:
        with bound_conn(ip, 80, idx) as s:
            s.sendall(f"GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
            head = s.recv(1000).split(b"\r\n\r\n", 1)[0].split(b"\r\n")
        loc = [h.decode(errors="replace") for h in head if h.lower().startswith(b"location:")]
        print(f"  80: {head[0].decode(errors='replace')} {loc[0] if loc else ''}")
    except Exception as e:  # noqa: BLE001
        print(mask(f"  80: ошибка — {e!r}")[:200])
    print(f"[outside] {srv['id']}: ошибок {bad}")
    return 1 if bad else 0


def main():
    T.utf8_stdout()
    from remote import ConnectError, Remote
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("id", nargs="?", help="id сервера (по умолчанию — первый)")
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    ap.add_argument("--via", choices=["auto", "tunnel", "proxy", "direct", "default"], default="auto")
    ap.add_argument("--outside", action="store_true", help="проверка снаружи: 443 и 80 прямо с ПК, без SSH")
    a = ap.parse_args()
    S = T.secrets_root(a.secrets)
    if a.outside:
        return outside(T.load_server(S, T.pick_server(S, a.id)))
    r = Remote(S, a.id, via=a.via)
    try:
        r.connect()
        return run_checks(r, r.srv)
    except ConnectError as ex:
        print(f"[check] {ex}")
        return 255
    finally:
        r.close()


if __name__ == "__main__":
    sys.exit(main())
