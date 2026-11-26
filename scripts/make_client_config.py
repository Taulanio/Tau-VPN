"""Tau-VPN: собрать конфиги клиента и серверов из secrets/ (один сервер или несколько).

  python -I scripts/make_client_config.py [--secrets DIR] [--out DIR] [--log warning] [--iface auto|none|<имя адаптера>]

Читает secrets/servers.txt (порядок серверов) и secrets/servers/<id>/server.env (пишет scripts/server.py add).
Ключи каждого сервера создаются здесь, на ПК, один раз (если файла ещё нет) и дальше не меняются:
  secrets/servers/<id>/awg.env   — AmneziaWG: ключи сервера и ПК, PSK, ключ защиты заголовков, S1–S4, порт UDP
  secrets/servers/<id>/ss.env    — Shadowsocks-2022: порт и пароль
  secrets/servers/<id>/xray.env  — REALITY: UUID, ключи x25519, shortId, путь XHTTP
  secrets/mihomo-api-secret      — пароль API клиента (общий)
Пишет:
  client/out/config.yaml         — конфиг mihomo (вне git; шаблон client/config.template.yaml)
  client/out/servers.json        — список серверов и каналов для панели значка (без секретов и адресов)
  secrets/servers/<id>/out/      — awg-server.env, ss-server.json, xray-server.json: их загружает
                                   scripts/deploy_server.py <id>
Каждое секретное значение (и адрес, и домен сервера) дописывается в secrets/forbidden.txt — их ловит
проверка перед коммитом (scripts/check_no_secrets.py).
--secrets / PC_TUNNEL_SECRETS и --out / PC_TUNNEL_CLIENT_OUT — другие папки (например, для проверки на фиктивных
секретах).
"""
import argparse
import base64
import json
import secrets as rnd
import string
import sys
import os
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat  # noqa: E402


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def wg_keypair():
    """Пара ключей Curve25519 в формате WireGuard/AmneziaWG (как `awg genkey | awg pubkey`)."""
    raw = bytearray(rnd.token_bytes(32))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    k = X25519PrivateKey.from_private_bytes(bytes(raw))
    return b64(bytes(raw)), b64(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def awg_secrets(path: Path) -> dict:
    """AmneziaWG 3: все ключи и параметры этой установки. S1–S4 ≥ 12 (нужно для защиты заголовков),
    S1+56 ≠ S2 и S1 ≠ S2 (иначе пакеты рукопожатия одной длины), S4 маленький — он в каждом пакете данных."""
    if not path.exists():
        spriv, spub = wg_keypair()
        cpriv, cpub = wg_keypair()
        while True:
            s1, s2 = 16 + rnd.randbelow(49), 16 + rnd.randbelow(49)
            if s1 + 56 != s2 and s1 != s2:
                break
        T.write_env(path, {
            "AWG_PORT": 20000 + rnd.randbelow(40000),   # случайный высокий порт UDP (Р-19)
            "AWG_SERVER_PRIV": spriv, "AWG_SERVER_PUB": spub,
            "AWG_CLIENT_PRIV": cpriv, "AWG_CLIENT_PUB": cpub,
            "AWG_PSK": b64(rnd.token_bytes(32)), "AWG_HPK": b64(rnd.token_bytes(32)),
            "AWG_S1": s1, "AWG_S2": s2, "AWG_S3": 12 + rnd.randbelow(37), "AWG_S4": 12 + rnd.randbelow(9),
        }, "Tau-VPN: AmneziaWG этого сервера (создан make_client_config.py; не менять — иначе заново deploy awg)")
    return T.read_env(path)


def ss_secrets(path: Path) -> dict:
    """Shadowsocks-2022 внутри AWG (Р-16): порт и пароль (16 байт для 2022-blake3-aes-128-gcm)."""
    if not path.exists():
        T.write_env(path, {"SS_PORT": 20000 + rnd.randbelow(40000), "SS_PASSWORD": b64(rnd.token_bytes(16))},
                    "Tau-VPN: Shadowsocks-2022 этого сервера (создан make_client_config.py)")
    return T.read_env(path)


def xray_secrets(path: Path) -> dict:
    """VLESS + REALITY + XHTTP: ключи REALITY, UUID, shortId и путь XHTTP."""
    if not path.exists():
        k = X25519PrivateKey.generate()
        priv = k.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pub = k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        T.write_env(path, {"XRAY_UUID": uuid.uuid4(), "XRAY_PRIV": b64url(priv), "XRAY_PBK": b64url(pub),
                           "XRAY_SID": rnd.token_hex(8), "XRAY_PATH": "/" + rnd.token_hex(6)},
                    "Tau-VPN: REALITY этого сервера (создан make_client_config.py)")
    return T.read_env(path)


def xray_server_config(x: dict, domain: str) -> dict:
    """Конфиг Xray на сервере: REALITY на 443, цель — свой nginx на 127.0.0.1:8443, журнал доступа выключен,
    выход только IPv4, частные и локальные адреса закрыты (до адресов туннеля и 127.0.0.1 через tcp не дойти)."""
    private = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
               "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::/0"]
    return {
        "log": {"loglevel": "error", "access": "none", "dnsLog": False},
        "inbounds": [{
            "tag": "tcp-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
            "settings": {"clients": [{"id": x["XRAY_UUID"]}], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": {"path": x["XRAY_PATH"], "mode": "auto"},
                "security": "reality",
                "realitySettings": {"target": "127.0.0.1:8443", "xver": 0, "serverNames": [domain],
                                    "privateKey": x["XRAY_PRIV"], "shortIds": [x["XRAY_SID"]]},
            },
        }],
        # Только IPv4: иначе IPIfNonMatch получает и AAAA, адрес IPv6 попадает под ::/0 и блокируется весь сайт
        # (так и было при первом запуске). ::/0 в правилах остаётся — для запросов прямо на IPv6-адрес.
        "dns": {"servers": ["localhost"], "queryStrategy": "UseIPv4"},
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {},
             "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}}},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch",
                    "rules": [{"type": "field", "ip": private, "outboundTag": "block"}]},
    }


def private(p: Path, dir_mode: int = 0):
    """Файл с секретами — только владельцу (0600), его папка — 0700; на Windows chmod почти без эффекта."""
    try:
        os.chmod(p, 0o600)
        if dir_mode:
            os.chmod(p.parent, dir_mode)
    except OSError:
        pass


def server_outputs(srv: dict, awg: dict, ss: dict, xr: dict):
    """Файлы для сервера (загружает scripts/deploy_server.py): secrets/servers/<id>/out/."""
    out = srv["dir"] / "out"
    out.mkdir(parents=True, exist_ok=True)
    T.write_env(out / "awg-server.env", {
        "PORT": awg["AWG_PORT"], "SERVER_PRIV": awg["AWG_SERVER_PRIV"], "CLIENT_PUB": awg["AWG_CLIENT_PUB"],
        "PSK": awg["AWG_PSK"], "HPK": awg["AWG_HPK"],
        "S1": awg["AWG_S1"], "S2": awg["AWG_S2"], "S3": awg["AWG_S3"], "S4": awg["AWG_S4"],
        "NET": srv["net"], "MTU": srv["mtu"],
    }, f"Tau-VPN: AmneziaWG сервера {srv['id']} (для server/awg.sh setup)")
    (out / "ss-server.json").write_text(json.dumps({
        "server": srv["server_ip"], "server_port": int(ss["SS_PORT"]), "method": "2022-blake3-aes-128-gcm",
        "password": ss["SS_PASSWORD"], "mode": "tcp_and_udp", "no_delay": True, "timeout": 300,
    }, indent=2) + "\n", encoding="utf-8", newline="\n")
    (out / "xray-server.json").write_text(json.dumps(xray_server_config(xr, srv["domain"]), indent=2) + "\n",
                                          encoding="utf-8", newline="\n")
    for f in ("ss-server.json", "xray-server.json"):
        private(out / f)
    private(out / "awg-server.env", 0o700)


def split_template(text: str):
    b, e = "#@server-begin\n", "#@server-end\n"
    i, j = text.find(b), text.find(e)
    if i < 0 or j < i:
        raise SystemExit("в шаблоне нет блока #@server-begin … #@server-end")
    return text[:i], text[i + len(b):j], text[j + len(e):]


def main():
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    ap.add_argument("--out", help="папка конфига клиента (иначе PC_TUNNEL_CLIENT_OUT или client/out/)")
    ap.add_argument("--log", default="warning", choices=["silent", "error", "warning", "info", "debug"])
    ap.add_argument("--iface", default="auto",
                    help="адаптер для выхода в интернет: auto (маршрут по умолчанию), none (не задавать), или имя")
    a = ap.parse_args()
    # Порты неизменны: 8891/8902/8903 зашиты в агенте, значке, tunnel.ps1/.sh, apps.ps1, whatsapp.ps1 и рецептах.
    a.port, a.api_port, a.tray_port = T.DEFAULT_PORT, T.DEFAULT_API_PORT, T.DEFAULT_TRAY_PORT

    S = T.secrets_root(a.secrets)
    ids = T.server_ids(S)
    if not ids:
        raise SystemExit(f"в {S} нет серверов — сначала: python -I scripts/server.py add <id> --ip … --domain …")
    servers = [T.load_server(S, i, ids) for i in ids]
    for key, what in (("ipv4", "адрес IPv4"), ("net", "туннельная сеть NET"), ("domain", "домен")):
        vals = [s[key] for s in servers]
        if len(set(vals)) != len(vals):
            raise SystemExit(f"у двух серверов одинаковый {what} — проверьте server.env")

    api_file = S / "mihomo-api-secret"
    if not api_file.exists():
        api_file.write_text(rnd.token_urlsafe(24), encoding="utf-8")
        private(api_file)
    api_secret = api_file.read_text(encoding="utf-8").strip()

    if a.iface == "auto":
        iface, _ = T.physical_iface()
    else:
        iface = None if a.iface == "none" else a.iface
    if iface:
        iface_line = f'interface-name: "{iface}"     # физический адаптер: выход мимо маршрутов других VPN'
        iface_proxy = f'    interface-name: "{iface}"'
    else:
        iface_line = "# interface-name не задан: адаптер выбирает система"
        iface_proxy = "    # interface-name: как у системы"

    head, block, tail = split_template((T.ROOT / "client" / "config.template.yaml").read_text(encoding="utf-8"))
    blocks, members, rules, panel, secret_vals = [], [], [], [], [api_secret]
    for srv in servers:
        d = srv["dir"]
        awg, ss, xr = awg_secrets(d / "awg.env"), ss_secrets(d / "ss.env"), xray_secrets(d / "xray.env")
        server_outputs(srv, awg, ss, xr)
        vals = {**awg, **ss, **xr, "ID": srv["id"], "LABEL": srv["label"], "IPV4": srv["ipv4"],
                "DOMAIN": srv["domain"], "NET": srv["net"], "MTU": srv["mtu"], "IFACE_PROXY_LINE": iface_proxy}
        blocks.append(string.Template(block).substitute(vals))
        members += [f'"{srv["id"]}/udp"', f'"{srv["id"]}/tcp"']
        rules.append(f'  - IP-CIDR,{srv["net"]}.0/24,{srv["id"]}/awg,no-resolve')
        panel.append({"id": srv["id"], "label": srv["label"], "subnet": srv["net"] + ".0/24",
                      "channels": [{"name": f"{srv['id']}/udp", "mask": "udp"},
                                   {"name": f"{srv['id']}/tcp", "mask": "tcp"}]})
        secret_vals += [awg[k] for k in ("AWG_SERVER_PRIV", "AWG_CLIENT_PRIV", "AWG_PSK", "AWG_HPK",
                                         "AWG_SERVER_PUB", "AWG_CLIENT_PUB")]
        secret_vals += [ss["SS_PASSWORD"]] + [xr[k] for k in ("XRAY_UUID", "XRAY_PRIV", "XRAY_PBK", "XRAY_SID",
                                                             "XRAY_PATH")]
        secret_vals += [srv["ipv4"], srv["domain"], srv["env"].get("IPV6", "")]

    common = {"PORT": a.port, "API_PORT": a.api_port, "TRAY_PORT": a.tray_port, "LOG_LEVEL": a.log,
              "API_SECRET": api_secret, "IFACE_LINE": iface_line,
              "GROUP_PROXIES": ", ".join(members), "SERVER_RULES": "\n".join(rules)}
    text = (string.Template(head).substitute(common) + "".join(blocks)
            + string.Template(tail).substitute(common))

    out_dir = T.client_out(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "config.yaml").write_text(text, encoding="utf-8", newline="\n")
    private(out_dir / "config.yaml", 0o700)
    (out_dir / "servers.json").write_text(json.dumps(panel, ensure_ascii=False, indent=2) + "\n",
                                          encoding="utf-8", newline="\n")
    T.add_forbidden(S, secret_vals)

    print(f"config: {out_dir / 'config.yaml'}")
    print(f"  вход 127.0.0.1:{a.port}, API {a.api_port}, панель {a.tray_port}, адаптер: {iface or 'системный'}")
    if not iface and a.iface == "auto":
        print("  ВНИМАНИЕ: физический адаптер не найден, выбран «системный». Если на ПК есть другой VPN или виртуальные "
              "адаптеры — задайте адаптер явно: --iface \"<имя адаптера>\" (Windows: Get-NetAdapter)")
    for srv in servers:
        print(f"  {srv['id']}: {srv['label']} — каналы {srv['id']}/udp, {srv['id']}/tcp; сеть {srv['net']}.0/24; "
              f"файлы для сервера: {srv['dir'] / 'out'}")


if __name__ == "__main__":
    main()
