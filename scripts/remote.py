"""Tau-VPN: одна SSH-сессия к серверу <id> — загрузить файлы, выполнить команду, показать вывод.

Адрес сервера в выводе заменяется на <id:IP>. Ключ — secrets/servers/<id>/ssh_key, ключ хоста —
secrets/servers/<id>/known_hosts (первый вход: --accept-new-host-key, отпечаток печатается — сверить с консолью хостера).
Пароль root (только для первого шага key) — первая непустая строка secrets/servers/<id>/root-password.txt.

Путь до сервера (--via):
  tunnel  — через свой туннель: 127.0.0.1:8891 → <NET>.1:22 (сервер видит адрес туннеля, а не домашний IP)
  proxy   — через туннель любого другого сервера на публичный адрес (для нового сервера, когда старый уже работает)
  direct  — напрямую через физический адаптер (мимо маршрутов других VPN): Windows IP_UNICAST_IF, macOS IP_BOUND_IF
  default — напрямую, как решит система
  auto    — tunnel → proxy → direct (по умолчанию)

Примеры:
  python -I scripts/remote.py -- "uptime"                                 # первый (единственный) сервер
  python -I scripts/remote.py --server de1 --auth password --accept-new-host-key -- "uptime"
  python -I scripts/remote.py --put server/harden.sh=/root/pc-tunnel/harden.sh -- "bash /root/pc-tunnel/harden.sh status"
Код выхода = код удалённой команды (255 — не удалось подключиться или войти).
Модуль можно импортировать: Remote(S, sid).connect() / .put() / .run() / .get() / .close() — так deploy_server.py
делает всю установку в одной сессии.
"""
import argparse
import base64
import hashlib
import shlex
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

import paramiko  # noqa: E402

TEXT_SUFFIXES = {".sh", ".conf", ".pub", ".env", ".txt", ".service", ".yaml", ".yml", ".json", ".html", ".css"}


class ConnectError(Exception):
    pass


def fingerprint(key) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class _TofuPolicy(paramiko.MissingHostKeyPolicy):
    """Первый вход: записать ключ хоста и показать отпечаток. Без флага — отказ."""

    def __init__(self, accept: bool, path: Path, mask):
        self.accept, self.path, self.mask = accept, path, mask

    def missing_host_key(self, client, hostname, key):
        fp = fingerprint(key)
        if not self.accept:
            raise ConnectError(f"ключ хоста {self.mask(hostname)} неизвестен ({key.get_name()} {fp}). Первый вход: "
                               "--accept-new-host-key (сверить отпечаток с консолью хостера)")
        client.get_host_keys().add(hostname, key.get_name(), key)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        client.save_host_keys(str(self.path))
        print(f"[remote] ключ хоста записан: {key.get_name()} {fp}")


def _connect_via_proxy(target_host: str, target_port: int, proxy_port: int, timeout: float) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = s.recv(1024)
            if not chunk:
                raise OSError("туннель закрыл соединение")
            buf += chunk
        first = buf.split(b"\r\n", 1)[0]
        if b" 200" not in first:
            raise OSError("туннель: " + first.decode(errors="replace"))
        # Сервер SSH говорит первым: если за 8 с ни строки — путь не работает (например, туннель этого сервера не поднят)
        s.settimeout(8)
        if not s.recv(1, socket.MSG_PEEK):
            raise OSError("туннель: соединение закрыто сразу")
        s.settimeout(timeout)
        return s
    except Exception:
        s.close()
        raise


def _connect_direct(host: str, port: int, bind: bool, timeout: float) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if bind:
            _name, idx = T.physical_iface()
            if not idx:
                raise OSError("не найден физический адаптер с маршрутом по умолчанию")
            T.bind_to_iface(s, idx)
        s.settimeout(timeout)
        s.connect((host, port))
        return s
    except Exception:
        s.close()
        raise


class Remote:
    def __init__(self, S: Path, sid: str = None, auth: str = "key", via: str = "auto", accept_new: bool = False,
                 proxy_port: int = T.DEFAULT_PORT, quiet: bool = False):
        self.S = S
        self.sid = T.pick_server(S, sid)
        self.srv = T.load_server(S, self.sid)
        self.auth, self.via, self.accept_new, self.proxy_port, self.quiet = auth, via, accept_new, proxy_port, quiet
        self.mask = T.masker([self.srv])
        self.client = None
        self.path = None

    def log(self, msg: str):
        if not self.quiet:
            print("[remote] " + self.mask(msg), flush=True)

    def _socket(self):
        host, port = self.srv["ipv4"], self.srv["ssh_port"]
        order = ["tunnel", "proxy", "direct"] if self.via == "auto" else [self.via]
        errors = []
        for way in order:
            try:
                if way == "tunnel":
                    return way, _connect_via_proxy(self.srv["server_ip"], port, self.proxy_port, 15)
                if way == "proxy":
                    return way, _connect_via_proxy(host, port, self.proxy_port, 20)
                return way, _connect_direct(host, port, way == "direct", 20)
            except Exception as ex:  # noqa: BLE001
                errors.append(f"{way}: {type(ex).__name__}: {ex}")
        raise ConnectError("нет пути до сервера — " + "; ".join(errors))

    def _credentials(self) -> dict:
        d = self.srv["dir"]
        if self.auth == "key":
            key = d / "ssh_key"
            if not key.exists():
                raise ConnectError(f"нет ключа {key} (его создаёт scripts/server.py add)")
            return {"pkey": paramiko.Ed25519Key.from_private_key_file(str(key))}
        pw = d / "root-password.txt"
        lines = [l.strip() for l in pw.read_text(encoding="utf-8-sig").splitlines() if l.strip()] if pw.exists() else []
        if not lines:
            raise ConnectError(f"пароль root не вписан: {pw} (одна строка)")
        return {"password": lines[0]}

    def connect(self):
        kh = self.srv["dir"] / "known_hosts"
        c = paramiko.SSHClient()
        if kh.exists():
            c.load_host_keys(str(kh))
        c.set_missing_host_key_policy(_TofuPolicy(self.accept_new, kh, self.mask))
        try:
            creds = self._credentials()
            self.path, sock = self._socket()
            # ключ хоста всегда записан для публичного адреса, каким бы путём ни шли
            c.connect(self.srv["ipv4"], port=self.srv["ssh_port"], sock=sock, username="root", timeout=20,
                      banner_timeout=20, auth_timeout=20, allow_agent=False, look_for_keys=False, **creds)
        except ConnectError:
            c.close()
            raise
        except Exception as ex:  # noqa: BLE001
            c.close()
            raise ConnectError(f"подключение или вход не удались ({self.auth}, {self.path or self.via}): "
                               f"{type(ex).__name__}: {self.mask(str(ex))}")
        self.client = c
        self.log(f"{self.sid}: вход {self.auth}, путь {self.path}")
        return self

    def put(self, local, remote: str, mode: int = None):
        """local — путь к файлу или bytes. Текстовые файлы — с LF."""
        if not remote.startswith("/") or ":" in remote:
            # Git Bash (MSYS) превращает "/root/x" в "C:/Program Files/Git/root/x" без MSYS_NO_PATHCONV=1
            raise ConnectError(f"подозрительный удалённый путь {remote!r} (в Git Bash запускать с MSYS_NO_PATHCONV=1)")
        if isinstance(local, (bytes, bytearray)):
            data, name = bytes(local), remote
        else:
            p = Path(local)
            data, name = p.read_bytes(), p.name
            if p.suffix.lower() in TEXT_SUFFIXES:   # бинарники и архивы — байт в байт
                data = data.replace(b"\r\n", b"\n")
        d = remote.rsplit("/", 1)[0] or "/"
        self.run(f"mkdir -p {shlex.quote(d)}", echo=False)
        sftp = self.client.open_sftp()
        try:
            with sftp.open(remote, "wb") as f:
                f.write(data)
            if mode is not None:
                sftp.chmod(remote, mode)
        finally:
            sftp.close()
        self.log(f"загружено: {name} -> {remote}")

    def run(self, cmd: str, timeout: int = 900, echo: bool = True, capture: bool = False):
        """Выполнить команду; вывод (stdout+stderr) — построчно с маскировкой. capture=True → (код, текст)."""
        chan = self.client.get_transport().open_session()
        chan.set_combine_stderr(True)
        chan.settimeout(timeout)
        chan.exec_command(cmd)
        out = []
        for raw in chan.makefile("rb", -1):
            line = self.mask(raw.decode("utf-8", "replace").rstrip("\n"))
            out.append(line)
            if echo and not capture:
                print(line, flush=True)
        rc = chan.recv_exit_status()
        chan.close()
        return (rc, "\n".join(out)) if capture else rc

    def get(self, remote: str, local: Path):
        local.parent.mkdir(parents=True, exist_ok=True)
        sftp = self.client.open_sftp()
        try:
            sftp.get(remote, str(local))
        finally:
            sftp.close()
        self.log(f"скачано: {remote} -> {local.name}")

    def close(self):
        if self.client:
            self.client.close()
            self.client = None


def main():
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    ap.add_argument("--server", help="id сервера (по умолчанию — первый в secrets/servers.txt)")
    ap.add_argument("--auth", choices=["key", "password"], default="key")
    ap.add_argument("--via", choices=["auto", "tunnel", "proxy", "direct", "default"], default="auto")
    ap.add_argument("--accept-new-host-key", action="store_true", help="первый вход: записать ключ хоста")
    ap.add_argument("--proxy-port", type=int, default=T.DEFAULT_PORT)
    ap.add_argument("--put", action="append", default=[], help="локальный=удалённый (локальный — от корня репозитория)")
    ap.add_argument("--get", action="append", default=[], help="удалённый=локальный, скачивается ПОСЛЕ команды")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("command", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = " ".join(a.command[1:] if a.command[:1] == ["--"] else a.command)

    r = Remote(T.secrets_root(a.secrets), a.server, a.auth, a.via, a.accept_new_host_key, a.proxy_port)
    try:
        r.connect()
        for spec in a.put:
            local, remote = spec.split("=", 1)
            p = Path(local)
            r.put(p if p.is_absolute() or p.exists() else T.ROOT / local, remote)
        rc = 0
        if cmd:
            rc = r.run(cmd, timeout=a.timeout)
            print(f"[remote] код завершения: {rc}")
        if a.get and rc == 0:
            for spec in a.get:
                remote, local = spec.split("=", 1)
                r.get(remote, Path(local) if Path(local).is_absolute() else T.ROOT / local)
        return rc
    except ConnectError as ex:
        print(f"[remote] {ex}")
        return 255
    finally:
        r.close()


if __name__ == "__main__":
    sys.exit(main())
