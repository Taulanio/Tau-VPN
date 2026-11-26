"""Tau-VPN: страж перед коммитом — коммит останавливается, если в добавляемых файлах есть секрет.

Что ищется в каждом файле из `git diff --cached`:
  * значения из secrets/forbidden.txt (по одному в строке; их дописывают server.py, make_client_config.py,
    server-ip.ps1 — адреса серверов, домены, ключи, пароли);
  * слова из _work/forbidden-words.txt, если файл есть (целым словом, без учёта регистра; # — комментарий): имена,
    домены владельца и т. п. — для работы над самим набором, в репозиторий этот файл не входит;
  * любой «настоящий» IPv4-адрес: всё, кроме адресов для документации (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24), частных, служебных и общеизвестных публичных DNS (1.1.1.1, 8.8.8.8, 9.9.9.9 …).
    Файл, где адрес нужен, — с пометкой «check_no_secrets: allow-ip» в любом месте файла.
Печатаются только имена файлов и вид находки, никогда — само значение.

  python -I scripts/check_no_secrets.py            # проверить то, что добавлено в коммит (git add)
  python -I scripts/check_no_secrets.py --all      # проверить все файлы под git (и не игнорируемые новые)
Установить как pre-commit: bash scripts/install_hooks.sh
"""
import argparse
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tunnel_lib as T  # noqa: E402

ROOT = T.ROOT
WORDS = ROOT / "_work" / "forbidden-words.txt"
IP_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.]|\.\d)")
ALLOW_MARK = "check_no_secrets: allow-ip"
PUBLIC_OK = {  # общеизвестные адреса, которые нужны в конфигах и проверках
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
    "77.88.8.8", "77.88.8.1", "94.140.14.14", "94.140.15.15",
}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".ico", ".gif", ".webp", ".exe", ".dll", ".zip", ".gz", ".woff", ".woff2", ".pdf"}


def ip_is_real(s: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(s)
    except ValueError:
        return False   # 999.1.2.3 и т. п. — не адрес (номера версий)
    if s in PUBLIC_OK or not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    return not any(ip in ipaddress.ip_network(n) for n in T.DOC_NETS)


def load_values(S: Path):
    vals = set()
    f = S / "forbidden.txt"
    if f.exists():
        vals = {l.strip() for l in f.read_text(encoding="utf-8-sig").splitlines() if l.strip() and not l.startswith("#")}
    words = set()
    if WORDS.exists():
        words = {l.split("#", 1)[0].strip().lower() for l in WORDS.read_text(encoding="utf-8-sig").splitlines()}
        words.discard("")
    return {v for v in vals if len(v) >= 6}, {w for w in words if len(w) >= 3}


def git(*a) -> str:
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True, encoding="utf-8").stdout


def main():
    T.utf8_stdout()
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--all", action="store_true", help="все файлы под git, а не только добавленные в коммит")
    ap.add_argument("--secrets", help="папка секретов (иначе PC_TUNNEL_SECRETS или secrets/)")
    a = ap.parse_args()
    vals, words = load_values(T.secrets_root(a.secrets))
    if a.all:
        names = git("ls-files", "--cached", "--others", "--exclude-standard").split("\n")
    else:
        names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR").split("\n")
    names = [n for n in names if n and Path(n).suffix.lower() not in SKIP_EXT]
    hits = []
    for n in names:
        if a.all:
            p = ROOT / n
            blob = p.read_bytes() if p.is_file() else b""
        else:
            blob = subprocess.run(["git", "show", f":{n}"], cwd=ROOT, capture_output=True).stdout
        text = blob.decode("utf-8", "ignore")
        low = text.lower()
        kinds = []
        if any(v in text for v in vals):
            kinds.append("значение из secrets/forbidden.txt")
        if any(re.search(r"(?<![0-9a-zа-яё])" + re.escape(w) + r"(?![0-9a-zа-яё])", low) for w in words):
            kinds.append("слово из _work/forbidden-words.txt")
        if ALLOW_MARK not in text and not n.startswith("client/tray/web/flags/") and any(ip_is_real(m) for m in IP_RE.findall(text)):
            kinds.append("настоящий IPv4-адрес (примеры — только 192.0.2.x, 198.51.100.x, 203.0.113.x)")
        if kinds:
            hits.append(f"{n}: {', '.join(kinds)}")
    if hits:
        print("check_no_secrets: найдено (коммит остановлен):", *hits, sep="\n  ")
        return 1
    print(f"check_no_secrets: ok ({len(names)} файлов, {len(vals)} значений, {len(words)} слов)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
