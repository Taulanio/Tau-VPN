"use strict";
// Панель Tau-VPN. Говорит только со значком (тот же адрес). Весь внешний текст — только через textContent.
// Данные только настоящие: состояние каналов и выход — от значка (/api/state), программы — из /api/connections (mihomo).

// Различия между установками (PC Tunnel / VPN2) — только в этом блоке.
const CONF = {
  tokenKey: "tunnelt",
  header: "X-Tunnel-Token",
  alias: {},   // имя канала в mihomo -> "строка/маскировка" (например "A-ss": "aeza/udp"); "<id>/awg" не показывается
  servers: [], // запасные подписи строк: { id, label, via?, exit? }; основные приходят из /api/servers
  oneServerHint: true, // подсказка «Сервер один» (про второй сервер у другого хостера)
  pollMs: 5000,
};

// Человеческие имена маскировок.
const CH = {
  udp: { name: "UDP-маскировка", tech: "AmneziaWG, внутри Shadowsocks-2022" },
  tcp: { name: "Под обычный HTTPS", tech: "VLESS + REALITY, порт 443, свой сайт" },
};
// Человеческие имена программ по имени exe (остальные — имя без .exe).
const APPS = {
  "chrome.exe": "Chrome", "msedge.exe": "Edge", "firefox.exe": "Firefox", "opera.exe": "Opera", "brave.exe": "Brave",
  "code.exe": "VS Code", "claude.exe": "Claude Code", "telegram.exe": "Telegram", "git.exe": "git", "node.exe": "Node.js",
  "python.exe": "Python", "pwsh.exe": "PowerShell", "powershell.exe": "PowerShell", "discord.exe": "Discord",
  "whatsapp.exe": "WhatsApp", "steam.exe": "Steam", "spotify.exe": "Spotify", "slack.exe": "Slack", "curl.exe": "curl",
  "ssh.exe": "SSH", "docker.exe": "Docker", "windowsterminal.exe": "Терминал", "cursor.exe": "Cursor",
};

let token = null;
let last = null;      // последний ответ /api/state
let conns = null;     // последний ответ /api/connections
let servers = CONF.servers;
let busy = false;

(function initToken() {
  const m = location.hash.match(/t=([0-9a-f]{32})/);
  if (m) {
    sessionStorage.setItem(CONF.tokenKey, m[1]);
    history.replaceState(null, "", location.pathname); // токен не остаётся в адресной строке
  }
  token = sessionStorage.getItem(CONF.tokenKey);
})();

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

async function api(path, method = "GET", body) {
  const headers = { [CONF.header]: token || "" };
  if (body) headers["Content-Type"] = "application/json";
  const r = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined, cache: "no-store" });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) showNoToken();
  if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
  return j;
}

// --- форматирование ---
const p2 = (n) => String(n).padStart(2, "0");
const hhmm = (d) => p2(d.getHours()) + ":" + p2(d.getMinutes());
const hhmmss = (d) => hhmm(d) + ":" + p2(d.getSeconds());
const dec = (x, n = 1) => x.toFixed(n).replace(".", ",");

function fmtBytes(n) {
  if (n >= 1 << 30) return dec(n / (1 << 30), 2) + " ГБ";
  if (n >= 1 << 20) return dec(n / (1 << 20)) + " МБ";
  if (n >= 1 << 10) return Math.round(n / (1 << 10)) + " КБ";
  return n + " Б";
}

function dur(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return s + " с";
  if (s < 3600) return Math.floor(s / 60) + " мин " + (s % 60) + " с";
  if (s < 86400) return Math.floor(s / 3600) + " ч " + Math.floor((s % 3600) / 60) + " мин";
  return Math.floor(s / 86400) + " д " + Math.floor((s % 86400) / 3600) + " ч";
}

function plural(n, one, few, many) {
  const a = n % 10, b = n % 100;
  if (a === 1 && b !== 11) return one;
  if (a >= 2 && a <= 4 && (b < 12 || b > 14)) return few;
  return many;
}

let regionNames = null;
try { regionNames = new Intl.DisplayNames(["ru"], { type: "region" }); } catch (_) { /* старый браузер: покажем код */ }
function countryName(cc) {
  if (!cc) return "";
  try { return (regionNames && regionNames.of(cc.toUpperCase())) || cc; } catch (_) { return cc; }
}

// --- флаги: локальные SVG из flags/, без загрузки из интернета; нет файла — значок глобуса и буквы кода ---
function globe() {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of [["circle", { cx: 12, cy: 12, r: 9 }], ["path", { d: "M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18" }]]) {
    const n = document.createElementNS(ns, tag);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    s.append(n);
  }
  return s;
}

function setFlag(box, cc, label) {
  box.replaceChildren();
  const code = /^[A-Za-z]{2}$/.test(cc || "") ? cc.toLowerCase() : "";
  box.setAttribute("aria-label", label || cc || "страна неизвестна");
  box.setAttribute("role", "img");
  const fallback = () => {
    box.replaceChildren(globe());
    if (code && box.classList.contains("flag-big")) box.append(el("span", "flag-code", code.toUpperCase()));
  };
  if (!code) { fallback(); return; }
  const img = el("img");
  img.alt = "";
  img.addEventListener("error", fallback, { once: true });
  img.src = "flags/" + code + ".svg";
  box.append(img);
}

// --- каналы ---
// "nl1/tcp" -> {id:"nl1", mask:"tcp"}; "<id>/awg" — невидимая база AmneziaWG, не показываем.
function parseName(name) {
  const n = CONF.alias[name] || name;
  const i = n.indexOf("/");
  return i < 0 ? { id: n, mask: "" } : { id: n.slice(0, i), mask: n.slice(i + 1) };
}

function srvMeta(id) {
  return servers.find((s) => s.id === id) || { id, label: id };
}

function buildPaths(members) {
  const out = [];
  for (const m of members || []) {
    const p = parseName(m.name);
    if (p.mask === "awg") continue;
    out.push({ raw: m.name, id: p.id, mask: p.mask, m, meta: srvMeta(p.id) });
  }
  return out;
}

function chInfo(p) {
  const c = CH[p.mask];
  return { name: c ? c.name : p.mask || p.meta.label || p.raw, tech: c ? c.tech : "" };
}

// Выход пути: по самому каналу, иначе по другому каналу того же сервера (у VPN2 все пути выходят через один сервер).
function exitOf(p, paths, st) {
  const by = st.exitBy || {};
  if (by[p.raw]) return by[p.raw];
  const exId = p.meta.exit || p.id;
  for (const q of paths) if (q.id === exId && by[q.raw]) return by[q.raw];
  return null;
}

function setTint(level) {
  $("hero").className = "hero " + level;
}

// --- верхний блок ---
function renderHero(st, paths) {
  const s = st.state;
  const active = paths.find((p) => p.raw === s.active);
  const primary = paths.find((p) => p.raw === s.primary);
  let level = "ok", title, note;
  if (s.level === "off") {
    level = "bad"; title = "Клиент не отвечает";
    note = (s.title || "") + (s.err ? ": " + s.err : "") + ". Сторож перезапускает клиент сам; если не помогает — «Запустить Tau-VPN» в меню значка.";
  } else if (s.level === "down") {
    level = "bad"; title = "Нет связи";
    note = "Ни один путь до сервера не отвечает. Программы, настроенные на туннель, сейчас без интернета — это нарочно: мимо туннеля ничего не уходит. Сторож продолжает пробовать сам и пришлёт уведомление, когда связь вернётся.";
  } else if (s.fixed) {
    level = "warn"; title = "Работает · путь выбран вручную";
    note = "Вы активировали этот путь сами, автоматический выбор выключен. Если он упадёт, туннель сам на другой не перейдёт — верните «Авто».";
  } else if (s.level === "reserve") {
    level = "warn"; title = "Работает запасной путь";
    note = primary && primary.mask === "udp"
      ? "Основной UDP-путь не отвечает — похоже, эта сеть режет UDP. Всё продолжает работать через обычный HTTPS, скорость может быть чуть ниже. Когда UDP снова пройдёт, туннель вернётся на основной путь сам."
      : "Основной путь не отвечает. Всё продолжает работать через запасной, скорость может быть чуть ниже. Когда основной снова заработает, туннель вернётся на него сам.";
  } else {
    title = "Туннель работает";
    note = "Всё в порядке, ничего делать не нужно. Если основной путь начнут блокировать, туннель за секунды перейдёт на запасной и покажет это здесь жёлтым.";
  }
  setTint(level);
  $("h-title").textContent = title;
  $("h-note").textContent = note;
  $("h-steps").hidden = s.level !== "down";
  $("btn-auto").hidden = !s.fixed;
  $("btn-check").disabled = busy;
  $("btn-auto").disabled = busy;

  // выход: страна, город, IP
  const down = s.level === "down";
  const ex = active ? exitOf(active, paths, st) : null;
  const shown = ex || (down ? st.exit : null);
  const exitBox = $("h-exit");
  if (s.level === "off") {
    exitBox.hidden = true;
  } else if (shown) {
    exitBox.hidden = false;
    const cc = shown.country || "";
    const cn = countryName(cc);
    setFlag($("h-flag"), cc, cn);
    $("h-where").textContent = [cn, shown.city].filter(Boolean).join(", ") || "Выход определён";
    const ip = $("h-ip");
    ip.replaceChildren(document.createTextNode(down ? "Был выход через " : "IP в интернете "), el("b", null, shown.ip || "—"));
    const org = down && shown.time ? "последний раз в " + shown.time.slice(0, 5) : shown.org;
    if (org) ip.append(document.createTextNode(" · " + org));
  } else if (active) {
    exitBox.hidden = false;
    setFlag($("h-flag"), "", "");
    $("h-where").textContent = "Определяю выход…";
    $("h-ip").textContent = "Проверка через туннель идёт сама";
  } else {
    exitBox.hidden = true;
  }

  // три карточки: канал, задержка, как выбран
  const cards = $("h-cards");
  if (active && !down && s.level !== "off") {
    cards.hidden = false;
    const ci = chInfo(active);
    $("c-name").textContent = ci.name;
    $("c-tech").textContent = [ci.tech, active.meta.via].filter(Boolean).join(" · ") || active.raw;
    const d = active.m.delay;
    $("c-ping").textContent = d > 0 ? d + " мс" : "—";
    $("c-pnote").textContent = d <= 0 ? "нет данных" : d < 60 ? "отлично" : d < 150 ? "нормально" : "медленно";
    $("c-how").textContent = s.fixed ? "Вручную" : "Авто";
    $("c-hnote").textContent = s.fixed ? "автовыбор выключен"
      : active.raw === s.primary ? "основной путь"
      : primary && primary.mask === "udp" ? "запасной: UDP не проходит" : "запасной: основной путь не отвечает";
  } else {
    cards.hidden = true;
  }
}

// --- плитки ---
function renderTiles(st) {
  const s = st.state, up = st.uptime || {};
  const t = st.traffic || [];
  const tail = t.slice(-3);
  let dn = 0, ul = 0;
  for (const p of tail) { dn += p.down; ul += p.up; }
  if (tail.length) { dn /= tail.length; ul /= tail.length; }
  const mb = Math.max(dn, ul) * 8 >= 1e5;
  if (s.level === "down") {
    $("t-speed").textContent = "0 Мбит/с";
    $("t-speedn").textContent = "трафик стоит";
  } else if (mb) {
    $("t-speed").textContent = "↓ " + dec((dn * 8) / 1e6) + "  ↑ " + dec((ul * 8) / 1e6);
    $("t-speedn").textContent = "Мбит/с, загрузка и отдача";
  } else {
    $("t-speed").textContent = "↓ " + Math.round((dn * 8) / 1e3) + "  ↑ " + Math.round((ul * 8) / 1e3);
    $("t-speedn").textContent = "Кбит/с, загрузка и отдача";
  }
  const now = Date.now();
  if (up.downSince > 0) {
    $("t-upl").textContent = "Связи нет уже";
    $("t-up").textContent = dur(now - up.downSince);
    $("t-upn").textContent = "с " + hhmm(new Date(up.downSince));
  } else {
    $("t-upl").textContent = "Без обрывов";
    $("t-up").textContent = up.since ? dur(now - up.since) : "—";
    $("t-upn").textContent = up.afterOutage ? "последний обрыв — " + dur(up.lastOutSec * 1000) : "с запуска значка";
  }
}

function renderConnTile() {
  if (!conns) return;
  $("t-conns").textContent = String(conns.total);
  const n = conns.procs.length;
  $("t-connsn").textContent = conns.total === 0 ? "сейчас никто не подключён" : n + " " + plural(n, "программа", "программы", "программ") + " · список ниже";
}

// --- пути до серверов ---
function renderRows(st, paths) {
  const s = st.state;
  const box = $("rows");
  box.replaceChildren();
  $("auto-line").textContent = s.fixed ? "автовыбор выключен" : "автовыбор включён: туннель сам берёт лучший живой путь";
  if (!paths.length) {
    box.append(el("div", "dashed", s.level === "off" ? "Нет данных: клиент не отвечает." : "В группе нет путей."));
  }
  for (const p of paths) {
    const here = p.raw === s.active && s.level !== "down";
    const ok = p.m.alive;
    const ex = exitOf(p, paths, st);
    const cc = ex && ex.country;
    const cn = ex ? countryName(cc) : "";
    const ci = chInfo(p);
    const row = el("div", "row" + (here ? " cur" : ""));
    const flag = el("span", "flag-small");
    setFlag(flag, cc, cn);
    const what = el("div", "what");
    const title = [cn || p.meta.label || p.id, ci.name, p.meta.via].filter(Boolean).join(" · ");
    what.append(el("div", "t", title));
    const sub = [];
    if (cn && p.meta.label && p.meta.label !== cn) sub.push(p.meta.label);
    if (ex && ex.city) sub.push(ex.city);
    if (ex && ex.ip) sub.push(ex.ip);
    if (ci.tech) sub.push(ci.tech);
    what.append(el("div", "s", sub.join(" · ") || p.raw));
    const ping = el("div", "ping", ok && p.m.delay > 0 ? p.m.delay + " мс" : "—");
    const pill = el("span", "pill " + (here ? "here" : ok ? "ready" : "dead"), here ? "Сейчас здесь" : ok ? "Готов" : "Не отвечает");
    row.append(flag, what, ping, pill);
    if (ok && !here) {
      const b = el("button", "pin", "Активировать");
      b.type = "button";
      b.disabled = busy;
      b.addEventListener("click", () => act("/api/select", { name: p.raw }));
      row.append(b);
    }
    box.append(row);
  }
  const ids = new Set(paths.map((p) => p.meta.exit || p.id));
  $("one-server").hidden = !CONF.oneServerHint || ids.size > 1 || !paths.length;
}

// --- программы ---
function hashColor(s) {
  let h = 0;
  for (const ch of s.toLowerCase()) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return "k" + (h % 8);
}

function appName(exe) {
  const k = exe.toLowerCase();
  if (APPS[k]) return APPS[k];
  const base = exe.replace(/\.exe$/i, "");
  return base ? base.charAt(0).toUpperCase() + base.slice(1) : exe;
}

function renderProcs() {
  const box = $("procs");
  box.replaceChildren();
  const hint = $("proc-hint");
  if (!conns) { $("proc-line").textContent = "загрузка…"; return; }
  const list = conns.procs;
  const n = list.length;
  $("proc-line").textContent = n
    ? n + " " + plural(n, "программа", "программы", "программ") + " · " + conns.total + " " + plural(conns.total, "соединение", "соединения", "соединений") + " · обновляется само"
    : "соединений нет";
  if (!n) box.append(el("p", "hint", "Сейчас нет соединений через туннель."));
  for (const p of list) {
    const unknown = p.name === "неизвестно";
    const app = unknown ? "Неизвестная программа" : appName(p.name);
    const row = el("div", "prow");
    const c1 = el("div", "c-app");
    c1.append(el("span", "badge " + hashColor(p.name), (unknown ? "?" : app.charAt(0)).toUpperCase()));
    const nm = el("div");
    nm.append(el("div", "pn", app), el("div", "pe", unknown ? "имя не определено" : p.name));
    c1.append(nm);
    row.append(c1,
      el("div", "c-n", String(p.count)),
      el("div", "c-tr", "↓ " + fmtBytes(p.down) + "  ↑ " + fmtBytes(p.up)),
      el("div", "c-to", p.hosts.join(", ")));
    box.append(row);
  }
  if (conns.noNames) {
    hint.className = "hint warn";
    hint.textContent = "Клиент не сообщает имена программ: в его конфиге нужна строка «find-process-mode: always». Без неё видно только число соединений и куда они идут.";
  } else {
    hint.className = "hint";
    hint.textContent = "Мимо туннеля не уходит ничего: у клиента нет прямого выхода.";
  }
}

// --- журнал и подвал ---
function renderEvents(st) {
  const box = $("events");
  box.replaceChildren();
  const list = (st.events || []).slice(0, 20);
  if (!list.length) box.append(el("p", "hint", "Пока ничего."));
  for (const e of list) {
    const cls = e.level === "reserve" ? "warn" : e.level === "down" || e.level === "off" ? "bad" : "";
    const row = el("div", "ev");
    row.append(el("span", "tm", (e.time || "").slice(0, 5)), el("span", "d" + (cls ? " " + cls : "")), el("span", "tx", e.text));
    box.append(row);
  }
}

function renderFoot(st) {
  const s = st.state, tr = st.tray || {};
  const parts = [];
  parts.push("Клиент mihomo" + (s.version ? " v" + String(s.version).replace(/^v/, "") : ""));
  if (st.proxy) parts.push("вход " + st.proxy);
  parts.push("панель " + location.host);
  if (tr.version) parts.push("значок " + tr.version + (tr.memMB ? ", " + Math.round(tr.memMB) + " МБ" : ""));
  $("foot").textContent = parts.join(" · ");
}

function render(st) {
  last = st;
  const paths = buildPaths(st.state.members);
  $("upd").textContent = "обновлено " + hhmmss(new Date()) + " · само каждые " + CONF.pollMs / 1000 + " с";
  renderHero(st, paths);
  renderTiles(st);
  renderRows(st, paths);
  renderEvents(st);
  renderFoot(st);
  renderConnTile();
  renderProcs();
}

function showNoToken() {
  $("notoken").hidden = false;
  $("h-title").textContent = "Нет доступа";
  $("h-note").textContent = "Откройте панель из значка.";
  setTint("bad");
}

async function loadState() {
  if (!token) { showNoToken(); return; }
  try {
    render(await api("/api/state"));
  } catch (e) {
    if (!$("notoken").hidden) return;
    setTint("bad");
    $("h-title").textContent = "Нет связи со значком";
    $("h-note").textContent = e.message;
  }
}

async function loadConnections() {
  if (document.hidden || !token) return;
  try {
    conns = await api("/api/connections");
    renderConnTile();
    renderProcs();
  } catch (_) { /* состояние покажет верхний блок */ }
}

async function loadServers() {
  if (!token) return;
  try {
    const j = await api("/api/servers");
    const list = Array.isArray(j) ? j.filter((s) => s && typeof s.id === "string") : [];
    if (list.length) servers = list;
    if (last) render(last);
  } catch (_) { /* подписи строим по имени */ }
}

async function act(path, body) {
  busy = true;
  if (last) render(last);
  try {
    await api(path, "POST", body || {});
  } catch (e) {
    // ошибка действия попадает в журнал значка и видна в «Что происходило»
  } finally {
    busy = false;
    await loadState();
    loadConnections();
  }
}

$("btn-check").addEventListener("click", () => act("/api/check"));
$("btn-auto").addEventListener("click", () => act("/api/select", { name: "" }));
document.addEventListener("visibilitychange", () => { if (!document.hidden) { loadState(); loadConnections(); } });

loadServers();
loadState();
loadConnections();
setInterval(loadState, CONF.pollMs);
setInterval(loadConnections, CONF.pollMs);
setInterval(loadServers, 60000);
