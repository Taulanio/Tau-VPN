"""Tau-VPN: список серверов в secrets/ — добавить, показать, сменить адрес.

  python -I scripts/server.py add <id> --ip 203.0.113.10 --domain tunnel.example.com [--label "Нидерланды · хостер 1"]
                                       [--ssh-port 22] [--mtu 1360]
  python -I scripts/server.py list
  python -I scripts/server.py set-ip <id> <новый IPv4>      # сервер переехал (затем make_client_config.py)

add создаёт secrets/servers/<id>/:
  server.env         — IPV4, DOMAIN, LABEL, SSH_PORT, NET (туннельная сеть 10.73.<18+k>), MTU
  ssh_key, .pub      — ключ SSH этого сервера (ed25519, только для него)
  root-password.txt  — пустой: вписать пароль root от хостера (нужен один раз, для шага key; потом удалить)
и дописывает id в secrets/servers.txt. Первый сервер в списке — основной; второй и дальше — запасные.
id: a-z и 0-9, до 8 знаков (nl1, de1).
"""
import argparse
import ipaddress
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat  # noqa: E402


def check_ip(ip: str) -> str:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        raise SystemExit(f"{ip!r} — не адрес IPv4")
    if any(a in ipaddress.ip_network(n) for n in T.DOC_NETS):
        return str(a)   # адреса из документации (203.0.113.x и т.п.) — для проверок на фиктивных секретах
    if a.is_private or a.is_loopback or a.is_multicast or a.is_unspecified or a.is_reserved:
        raise SystemExit(f"{ip} — не публичный адрес сервера")
    return str(a)


def ssh_keypair(d: Path, sid: str):
    key = d / "ssh_key"
    if key.exists():
        return
    k = Ed25519PrivateKey.generate()
    key.write_bytes(k.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    pub = k.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    (d / "ssh_key.pub").write_text(f"{pub} pc-tunnel-{sid}\n", encoding="utf-8", newline="\n")
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass


def cmd_add(S: Path, a):
    sid = a.id
    if not T.ID_RE.match(sid):
        raise SystemExit("id: только a-z и 0-9, до 8 знаков (например nl1)")
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", a.domain):
        raise SystemExit("--domain: поддомен вида tunnel.example.com (его A-запись должна указывать на --ip)")
    ip = check_ip(a.ip)
    ids = T.server_ids(S)
    d = T.server_dir(S, sid)
    if sid in ids or (d / "server.env").exists():
        raise SystemExit(f"сервер {sid} уже есть: {d}")
    used = {T.load_server(S, i, ids)["net"] for i in ids}
    k = len(ids) + 1
    while T.default_net(k) in used:
        k += 1
    net = T.default_net(k)
    d.mkdir(parents=True, exist_ok=True)
    T.write_env(d / "server.env", {
        "IPV4": ip, "SSH_PORT": a.ssh_port, "DOMAIN": a.domain, "LABEL": a.label or sid,
        "NET": net, "MTU": a.mtu,
    }, f"Tau-VPN: сервер {sid}. NET — туннельная сеть (сервер .1, ПК .2); не менять после установки.")
    ssh_keypair(d, sid)
    pw = d / "root-password.txt"
    if not pw.exists():
        pw.write_text("", encoding="utf-8")
    lst = S / "servers.txt"
    if not lst.exists():
        lst.write_text("# Tau-VPN: серверы по порядку (первый — основной). Один id в строке.\n", encoding="utf-8")
    with lst.open("a", encoding="utf-8", newline="\n") as f:
        f.write(sid + "\n")
    T.add_forbidden(S, [ip, a.domain])
    role = "основной" if not ids else f"запасной №{len(ids)}"
    print(f"добавлен {sid} ({role}): {a.label or sid}, сеть {net}.0/24, папка {d}")
    print(f"дальше: вписать пароль root в {pw} (одна строка), затем")
    print(f"  python -I scripts/make_client_config.py")
    print(f"  python -I scripts/deploy_server.py {sid} all")


def cmd_list(S: Path, _a):
    ids = T.server_ids(S)
    if not ids:
        print("серверов нет")
        return
    for n, sid in enumerate(ids):
        s = T.load_server(S, sid, ids)
        keys = "ключи есть" if (s["dir"] / "awg.env").exists() else "ключей ещё нет (make_client_config.py)"
        print(f"{sid}: {s['label']}; {'основной' if n == 0 else 'запасной'}; сеть {s['net']}.0/24; {keys}")


def cmd_set_ip(S: Path, a):
    sid = T.pick_server(S, a.id)
    ip = check_ip(a.ip)
    p = T.server_dir(S, sid) / "server.env"
    T.set_env_value(p, "IPV4", ip)
    T.add_forbidden(S, [ip])
    restart = "bash client/tunnel.sh restart" if sys.platform == "darwin" else "pwsh -NoProfile -File client\\tunnel.ps1 restart"
    print(f"{sid}: адрес изменён. Дальше: python -I scripts/make_client_config.py; {restart}; "
          "первый вход на новый адрес — с --accept-new-host-key (ключ хоста записан под старым адресом)")


def main():
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("add")
    p.add_argument("id")
    p.add_argument("--ip", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--label", default="")
    p.add_argument("--ssh-port", type=int, default=22)
    p.add_argument("--mtu", type=int, default=T.DEFAULT_MTU)
    sub.add_parser("list")
    p = sub.add_parser("set-ip")
    p.add_argument("id")
    p.add_argument("ip")
    a = ap.parse_args()
    S = T.secrets_root(a.secrets)
    S.mkdir(parents=True, exist_ok=True)
    {"add": cmd_add, "list": cmd_list, "set-ip": cmd_set_ip}[a.cmd](S, a)


if __name__ == "__main__":
    main()
