package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Спокойные уведомления (решение Р-32): тревожить, только когда связь у программ действительно пропала.
// Одна неудачная проверка канала (5 с) — не обрыв: mihomo на 10–20 с уходит на запасной, программы работают.
const (
	dwellQuick     = 6 * time.Second  // обычные смены: вернулся основной канал, канал закреплён вручную
	dwellReserve   = 60 * time.Second // запасной канал — сообщать, только если держится минуту
	dwellOff       = 15 * time.Second // клиент не отвечает — сторож перезапускает mihomo за несколько секунд
	failsForOutage = 3                // столько соединений программ не открылось за один эпизод — настоящий сбой
	outageNotify   = 10 * time.Second // «Нет связи» — если неудачи идут дольше этого
	allDeadLong    = 30 * time.Second // все каналы мертвы по проверкам столько — обрыв, даже если программы молчат
	outageQuiet    = 20 * time.Second // эпизод кончился: столько без неудач и хоть один канал жив
)

// outage — эпизод сбоя: от первой неудачи (или «все каналы мертвы») до 20 с тишины.
type outage struct {
	start, last time.Time // первый и последний признак сбоя
	fails       int       // соединений программ не открылось
	shown       bool      // уже сообщили «Нет связи»
}

// Адрес проверки здоровья — тот же, что у группы в конфиге mihomo. Никаких Anthropic/Claude (AGENTS.md, п. 5).
const testURL = "https://www.gstatic.com/generate_204"

// Проверка адреса выхода — через сам туннель: при старте, при смене канала, раз в 15 минут и по кнопке.
const exitURL = "https://ipinfo.io/json"

const (
	exitEvery  = 15 * time.Minute // плановая перепроверка выхода
	exitSettle = 3 * time.Second  // после смены канала подождать, пока соединения переедут
	exitRetry  = 30 * time.Second // после неудачной проверки — не чаще
)

// Вся служебная сеть туннеля: соединения к серверам внутри AWG (<id>/udp поверх <id>/awg) — не программы.
var tunNet = netip.MustParsePrefix("10.73.0.0/16")

type member struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Alive bool   `json:"alive"`
	Delay int    `json:"delay"` // мс последней проверки здоровья; 0 — нет данных или ошибка
}

type snapshot struct {
	Level   string   `json:"level"` // ok | reserve | down | off
	Title   string   `json:"title"`
	Active  string   `json:"active"`
	Fixed   string   `json:"fixed"`
	Primary string   `json:"primary"`
	Members []member `json:"members"`
	Version string   `json:"version"`
	MemMB   float64  `json:"memMB"`
	Err     string   `json:"err,omitempty"`
	Updated string   `json:"updated"`
}

type event struct {
	ID    int64  `json:"id"`
	Time  string `json:"time"`
	Level string `json:"level"`
	Text  string `json:"text"`
}

type note struct{ Title, Text, Level string }

type trafficPoint struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type monitor struct {
	cfg       config
	secret    string
	api       *http.Client // короткие запросы к API mihomo
	stream    *http.Client // поток /traffic (без общего тайм-аута)
	viaTunnel *http.Client // проверка адреса выхода через сам туннель

	logPath string // logs\mihomo.log — отсюда видно, какие соединения программ не открылись
	logOff  int64  // сколько байт журнала уже прочитано; -1 — ещё не открывали

	mu         sync.Mutex
	snap       snapshot
	shownKey   string // состояние, о котором уже сообщили (после устранения дребезга)
	shownLvl   string
	shownTitle string
	pendKey    string
	pendSince  time.Time
	deadSince  time.Time // все каналы мертвы по проверкам — с этого момента
	out        *outage   // идущий эпизод сбоя
	traffic    []trafficPoint
	events     []event
	nextID     int64
	notes      []note
	exit       map[string]string
	evFile     *os.File

	exitBy     map[string]map[string]string // последний выход по каналам: имя канала → ip, country, city, org
	exitFor    string                       // канал, для которого последняя проверка удалась
	exitTryFor string                       // канал на момент последней попытки
	exitTry    time.Time
	exitOK     time.Time
	exitBusy   bool
	startedAt  time.Time
	lastOutEnd time.Time     // когда кончился последний показанный обрыв
	lastOutDur time.Duration // сколько он длился
}

func newMonitor(c config, secret, eventsPath string) *monitor {
	direct := &http.Transport{Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}
	proxyURL := &url.URL{Scheme: "http", Host: c.proxyAddr}
	m := &monitor{
		cfg:       c,
		secret:    secret,
		api:       &http.Client{Transport: direct, Timeout: 10 * time.Second},
		stream:    &http.Client{Transport: &http.Transport{Proxy: nil}},
		viaTunnel: &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 15 * time.Second},
		logPath:   filepath.Join(c.root, "logs", "mihomo.log"),
		logOff:    -1,
		exitBy:    map[string]map[string]string{},
		startedAt: time.Now(),
	}
	if st, err := os.Stat(eventsPath); err == nil && st.Size() > 1<<20 {
		_ = os.Rename(eventsPath, eventsPath+".1")
	}
	m.evFile, _ = os.OpenFile(eventsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	m.snap = snapshot{Level: "off", Title: "Запуск…"}
	return m
}

func (m *monitor) run() {
	go m.trafficLoop()
	m.refreshMeta()
	m.poll()
	tick := time.NewTicker(3 * time.Second)
	for n := 1; ; n++ {
		<-tick.C
		m.poll()
		if n%10 == 0 {
			m.refreshMeta()
		}
	}
}

// call — запрос к API mihomo с секретом.
func (m *monitor) call(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+m.cfg.apiAddr+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+m.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.api.Do(req)
	if err != nil {
		return errors.New("клиент mihomo не отвечает")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("mihomo: %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

type rawHistory []struct {
	Delay int `json:"delay"`
}

type rawProxy struct {
	Type    string     `json:"type"`
	Now     string     `json:"now"`
	Fixed   string     `json:"fixed"`
	All     []string   `json:"all"`
	Alive   *bool      `json:"alive"`
	History rawHistory `json:"history"`
	Extra   map[string]struct {
		Alive   bool       `json:"alive"`
		History rawHistory `json:"history"`
	} `json:"extra"`
}

func (p rawProxy) alive() bool {
	if p.Alive != nil {
		return *p.Alive
	}
	if e, ok := p.Extra[testURL]; ok {
		return e.Alive
	}
	return false
}

func (p rawProxy) delay() int {
	h := p.History
	if e, ok := p.Extra[testURL]; ok && len(e.History) > 0 {
		h = e.History
	}
	if len(h) == 0 {
		return 0
	}
	return h[len(h)-1].Delay
}

func (m *monitor) poll() {
	var res struct {
		Proxies map[string]rawProxy `json:"proxies"`
	}
	s := snapshot{Updated: time.Now().Format("15:04:05")}
	if err := m.call("GET", "/proxies", nil, &res); err != nil {
		s.Level, s.Title, s.Err = "off", "Клиент Tau-VPN не отвечает", err.Error()
	} else if g, ok := res.Proxies[m.cfg.group]; !ok {
		s.Level, s.Title = "off", "В клиенте нет группы "+m.cfg.group
	} else {
		s.Active, s.Fixed = g.Now, g.Fixed
		if len(g.All) > 0 {
			s.Primary = g.All[0]
		}
		anyAlive := false
		for _, n := range g.All {
			p := res.Proxies[n]
			mm := member{Name: n, Type: p.Type, Alive: p.alive(), Delay: p.delay()}
			anyAlive = anyAlive || mm.Alive
			s.Members = append(s.Members, mm)
		}
		switch {
		case !anyAlive:
			s.Level, s.Title = "down", "Нет связи: ни один сервер не отвечает"
		case s.Fixed != "":
			s.Level, s.Title = "reserve", "Закреплено вручную: "+m.chanLabel(s.Fixed)
		case s.Active != s.Primary:
			s.Level, s.Title = "reserve", "Работает запасной путь: "+m.chanLabel(s.Active)
		default:
			s.Level, s.Title = "ok", "Всё работает"
		}
	}
	fails := m.newDialFails()
	m.mu.Lock()
	s.Version, s.MemMB = m.snap.Version, m.snap.MemMB
	m.snap = s
	m.transition(s, fails, time.Now())
	m.mu.Unlock()
	m.maybeExit(s)
}

// exitDueLocked — пора ли проверять выход: первый раз, после смены канала, после неудачи (не чаще раза в 30 с)
// и раз в 15 минут. Вызывать под m.mu.
func (m *monitor) exitDueLocked(active string, now time.Time) bool {
	switch {
	case m.exitBusy || active == "":
		return false
	case m.exitTryFor != active:
		return now.Sub(m.exitTry) >= exitSettle
	case m.exitFor != active:
		return now.Sub(m.exitTry) >= exitRetry
	}
	return now.Sub(m.exitOK) >= exitEvery
}

// maybeExit — запускает плановую проверку выхода, если она нужна и связь есть.
func (m *monitor) maybeExit(s snapshot) {
	if s.Level == "off" || s.Level == "down" {
		return
	}
	m.mu.Lock()
	now := time.Now()
	if !m.exitDueLocked(s.Active, now) {
		m.mu.Unlock()
		return
	}
	m.exitBusy, m.exitTry, m.exitTryFor = true, now, s.Active
	m.mu.Unlock()
	go func() {
		_, _ = m.fetchExit(true)
		m.mu.Lock()
		m.exitBusy = false
		m.mu.Unlock()
	}()
}

// newDialFails — сколько соединений программ mihomo не смог открыть с прошлого раза (строки «dial TUNNEL … error» в журнале).
// Файл открывается на каждый опрос и сразу закрывается, с разрешением на переименование — сторож может его ротировать.
func (m *monitor) newDialFails() int {
	f, err := openShared(m.logPath)
	if err != nil {
		return 0
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0
	}
	size := st.Size()
	switch {
	case m.logOff < 0: // первый раз: старое не считаем
		m.logOff = size
		return 0
	case size < m.logOff: // файл начат заново
		m.logOff = 0
	}
	n := size - m.logOff
	if n <= 0 {
		return 0
	}
	if n > 1<<20 {
		n = 1 << 20
	}
	buf := make([]byte, n)
	k, _ := f.ReadAt(buf, m.logOff)
	buf = buf[:k]
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		return 0 // строка ещё не дописана
	}
	m.logOff += int64(end + 1)
	return countDialFails(buf[:end+1], m.cfg.group)
}

// countDialFails — строки вида «[TCP] dial TUNNEL (match Match/) 127.0.0.1:50660(Code.exe) --> host:443 error: …».
// «couldn't find ip» — у имени нет адреса, связь тут ни при чём.
func countDialFails(b []byte, group string) int {
	n := 0
	for _, l := range bytes.Split(b, []byte{'\n'}) {
		if bytes.Contains(l, []byte("dial "+group+" ")) && bytes.Contains(l, []byte(" error: ")) && !bytes.Contains(l, []byte("couldn't find ip")) {
			n++
		}
	}
	return n
}

// transition — решает, о чём сообщить (вызывать под m.mu). fails — сколько соединений программ не открылось с прошлого опроса.
//   - Настоящий сбой (3+ неоткрытых соединения, или все каналы мертвы 30 с): красный значок и «Нет связи», если длится 10 с и дольше;
//     по окончании — одно «Связь вернулась, обрыв длился …». Короткий сбой — только строка в событиях панели.
//   - Запасной канал — уведомление, только если держится 60 с; клиент не отвечает — 15 с; прочие смены — 6 с.
//   - «Все каналы мертвы» по проверкам без неудач у программ — не повод тревожить, пока не продержится 30 с.
func (m *monitor) transition(s snapshot, fails int, now time.Time) {
	allDead := s.Level == "down"
	if allDead {
		if m.deadSince.IsZero() {
			m.deadSince = now
		}
	} else {
		m.deadSince = time.Time{}
	}
	if fails > 0 || allDead {
		if m.out == nil {
			m.out = &outage{start: now}
		}
		m.out.last = now
		m.out.fails += fails
	}
	key := s.Level + "|" + s.Active + "|" + s.Fixed
	if m.shownKey == "" {
		m.shownKey, m.shownLvl, m.shownTitle = key, s.Level, s.Title
		m.addEvent(s.Level, "Значок запущен. "+s.Title)
		return
	}

	if o := m.out; o != nil {
		longDead := !m.deadSince.IsZero() && now.Sub(m.deadSince) >= allDeadLong
		if !o.shown && (longDead || (o.fails >= failsForOutage && o.last.Sub(o.start) >= outageNotify)) {
			o.shown = true
			text := fmt.Sprintf("Нет связи: соединения не открываются (%d за %s)", o.fails, human(o.last.Sub(o.start)))
			if longDead {
				text = "Нет связи: ни один сервер не отвечает " + human(now.Sub(m.deadSince))
			}
			m.show("down|||outage", "down", text, text)
			return
		}
		if s.Level == "off" || now.Sub(o.last) < outageQuiet {
			if o.shown && s.Level != "off" {
				return // обрыв идёт: значок красный, прочие смены не объявляем (кроме «клиент не отвечает»)
			}
		} else { // эпизод кончился
			m.out = nil
			dur := "несколько секунд" // все признаки — в одном опросе
			if d := o.last.Sub(o.start); d >= 3*time.Second {
				dur = "~" + human(d)
			}
			if o.shown {
				m.lastOutEnd, m.lastOutDur = now, o.last.Sub(o.start)
				text := "Связь вернулась. Обрыв длился " + dur
				if s.Level != "ok" {
					text += ". Сейчас: " + s.Title
				}
				m.show(key, s.Level, s.Title, text)
				m.notes[len(m.notes)-1].Level = "ok"
				return
			}
			if o.fails >= failsForOutage {
				m.addEvent("info", fmt.Sprintf("Короткий сбой (%s): не открылось соединений — %d; связь есть (без уведомления)", dur, o.fails))
			}
		}
	}

	if allDead || key == m.shownKey { // кратковременно «все мертвы» — ждём 30 с или неудач у программ
		m.pendKey = ""
		return
	}
	if key != m.pendKey {
		m.pendKey, m.pendSince = key, now
	}
	dwell := dwellQuick
	switch {
	case s.Level == "off":
		dwell = dwellOff
	case s.Level == "reserve" && s.Fixed == "":
		dwell = dwellReserve
	}
	if now.Sub(m.pendSince) < dwell {
		return
	}
	text := s.Title
	if s.Level == "ok" && m.shownLvl != "ok" {
		text = "Всё работает: основной путь — " + m.chanLabel(s.Primary)
	}
	m.show(key, s.Level, s.Title, text)
}

// show — запомнить показанное состояние, записать событие и поставить уведомление. Под m.mu.
func (m *monitor) show(key, level, title, text string) {
	m.shownKey, m.shownLvl, m.shownTitle, m.pendKey = key, level, title, ""
	m.addEvent(level, text)
	m.notes = append(m.notes, note{Title: "Tau-VPN", Text: text, Level: level})
}

// human — длительность по-человечески: «8 с», «2 мин 5 с».
func human(d time.Duration) string {
	sec := int((d + time.Second/2) / time.Second)
	if sec < 60 {
		return fmt.Sprintf("%d с", sec)
	}
	return fmt.Sprintf("%d мин %d с", sec/60, sec%60)
}

// addEvent — вызывать под m.mu.
func (m *monitor) addEvent(level, text string) {
	m.nextID++
	now := time.Now()
	m.events = append(m.events, event{ID: m.nextID, Time: now.Format("15:04:05"), Level: level, Text: text})
	if len(m.events) > 200 {
		m.events = m.events[len(m.events)-200:]
	}
	if m.evFile != nil {
		fmt.Fprintf(m.evFile, "%s [%s] %s\n", now.Format("2006-01-02 15:04:05"), level, text)
	}
}

func (m *monitor) addEventNote(level, text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addEvent(level, text)
	m.notes = append(m.notes, note{Title: "Tau-VPN", Text: text, Level: level})
}

func (m *monitor) logAction(text string, err error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.addEvent("down", text+": ошибка — "+err.Error())
		m.notes = append(m.notes, note{Title: "Tau-VPN", Text: text + ": ошибка", Level: "down"})
		return err
	}
	m.addEvent("info", text)
	return nil
}

func (m *monitor) refreshMeta() {
	var v struct {
		Version string `json:"version"`
	}
	ver := ""
	if m.call("GET", "/version", nil, &v) == nil {
		ver = v.Version
	}
	mem := m.readMemory()
	m.mu.Lock()
	m.snap.Version, m.snap.MemMB = ver, mem
	m.mu.Unlock()
}

// readMemory — первая ненулевая строка потока /memory (байты в работе у mihomo).
func (m *monitor) readMemory() float64 {
	req, _ := http.NewRequest("GET", "http://"+m.cfg.apiAddr+"/memory", nil)
	req.Header.Set("Authorization", "Bearer "+m.secret)
	c := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 4 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	for i := 0; i < 3 && sc.Scan(); i++ {
		var mm struct {
			Inuse int64 `json:"inuse"`
		}
		if json.Unmarshal(sc.Bytes(), &mm) == nil && mm.Inuse > 0 {
			return float64(mm.Inuse) / (1 << 20)
		}
	}
	return 0
}

func (m *monitor) trafficLoop() {
	for {
		req, _ := http.NewRequest("GET", "http://"+m.cfg.apiAddr+"/traffic", nil)
		req.Header.Set("Authorization", "Bearer "+m.secret)
		if resp, err := m.stream.Do(req); err == nil {
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				var t trafficPoint
				if json.Unmarshal(sc.Bytes(), &t) == nil {
					m.mu.Lock()
					m.traffic = append(m.traffic, t)
					if len(m.traffic) > 60 {
						m.traffic = m.traffic[len(m.traffic)-60:]
					}
					m.mu.Unlock()
				}
			}
			resp.Body.Close()
		}
		time.Sleep(3 * time.Second)
	}
}

// trayView — для значка: уровень после устранения дребезга, подсказка, накопленные уведомления.
func (m *monitor) trayView() (level, tip string, notes []note) {
	m.mu.Lock()
	defer m.mu.Unlock()
	level = m.shownLvl
	if level == "" {
		level = "off"
	}
	s := m.snap
	tip = "Tau-VPN — " + m.shownTitle // то же, что цвет значка: без секундных скачков
	if m.shownTitle == "" {
		tip = "Tau-VPN — " + s.Title
	}
	for _, mm := range s.Members {
		if mm.Name == s.Active {
			if mm.Delay > 0 {
				tip += fmt.Sprintf("\n%s · пинг %d мс", m.chanLabel(mm.Name), mm.Delay)
			} else {
				tip += "\n" + m.chanLabel(mm.Name)
			}
		}
	}
	notes, m.notes = m.notes, nil
	return level, tip, notes
}

func (m *monitor) snapshotCopy() snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.snap
	s.Members = append([]member(nil), m.snap.Members...)
	return s
}

func (m *monitor) state() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev := make([]event, 0, len(m.events))
	for i := len(m.events) - 1; i >= 0 && len(ev) < 100; i-- {
		ev = append(ev, m.events[i])
	}
	return map[string]any{
		"state":   m.snap,
		"traffic": append([]trafficPoint(nil), m.traffic...),
		"events":  ev,
		"exit":    m.exit,
		"proxy":   m.cfg.proxyAddr,
		"exitBy":  m.exitBy,
		"uptime":  m.uptimeLocked(),
		"tray":    trayMem(),
	}
}

// uptimeLocked — для плитки «Без обрывов»: с какого момента нет обрывов, длился ли прошлый обрыв и идёт ли сейчас.
func (m *monitor) uptimeLocked() map[string]any {
	u := map[string]any{"since": m.startedAt.UnixMilli(), "afterOutage": false, "lastOutSec": 0, "downSince": 0}
	if !m.lastOutEnd.IsZero() {
		u["since"], u["afterOutage"], u["lastOutSec"] = m.lastOutEnd.UnixMilli(), true, int(m.lastOutDur.Seconds()+0.5)
	}
	if !m.deadSince.IsZero() {
		u["downSince"] = m.deadSince.UnixMilli()
	} else if m.out != nil && m.out.shown {
		u["downSince"] = m.out.start.UnixMilli()
	}
	return u
}

// --- действия ---

func (m *monitor) selectChannel(name string) error {
	s := m.snapshotCopy()
	path := "/proxies/" + url.PathEscape(m.cfg.group)
	if name == "" {
		err := m.call("DELETE", path, nil, nil)
		m.poll()
		return m.logAction("Канал: авто (основной — "+s.Primary+")", err)
	}
	ok := false
	for _, mm := range s.Members {
		ok = ok || mm.Name == name
	}
	if !ok { // неверный ввод — не событие и не уведомление
		return errors.New("такого канала нет")
	}
	err := m.call("PUT", path, map[string]string{"name": name}, nil)
	m.poll()
	return m.logAction("Канал закреплён: "+name, err)
}

func (m *monitor) checkGroup() (map[string]int, error) {
	q := "/group/" + url.PathEscape(m.cfg.group) + "/delay?timeout=5000&url=" + url.QueryEscape(testURL)
	res := map[string]int{}
	err := m.call("GET", q, nil, &res)
	m.poll()
	parts := []string{}
	for n, d := range res {
		parts = append(parts, fmt.Sprintf("%s %d мс", n, d))
	}
	sort.Strings(parts)
	if err == nil && len(parts) == 0 {
		parts = append(parts, "ни один канал не ответил")
	}
	return res, m.logAction("Проверка каналов: "+strings.Join(parts, ", "), err)
}

func (m *monitor) reload() error {
	err := m.call("PUT", "/configs?force=true", map[string]string{"path": ""}, nil)
	m.poll()
	return m.logAction("Конфиг клиента перечитан", err)
}

func (m *monitor) closeAll() error {
	return m.logAction("Все соединения закрыты", m.call("DELETE", "/connections", nil, nil))
}

// checkExit — проверка выхода по кнопке: всегда пишет событие.
func (m *monitor) checkExit() (map[string]string, error) { return m.fetchExit(false) }

// fetchExit — узнаёт адрес и страну выхода через сам туннель. quiet (плановая проверка): без события при неудаче
// и при том же адресе — журнал не засоряется каждые 15 минут.
func (m *monitor) fetchExit(quiet bool) (map[string]string, error) {
	m.mu.Lock()
	ch := m.snap.Active
	m.mu.Unlock()
	fail := func(err error) (map[string]string, error) {
		if quiet {
			return nil, err
		}
		return nil, m.logAction("Проверка выхода", err)
	}
	resp, err := m.viaTunnel.Get(exitURL)
	if err != nil {
		return fail(errors.New("нет ответа через туннель"))
	}
	defer resp.Body.Close()
	var raw map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&raw); err != nil {
		return fail(err)
	}
	out := map[string]string{"time": time.Now().Format("15:04:05")}
	for _, k := range []string{"ip", "country", "region", "city", "org", "timezone"} {
		if v, ok := raw[k].(string); ok {
			out[k] = v
		}
	}
	m.mu.Lock()
	changed := m.exit["ip"] != out["ip"] || m.exit["country"] != out["country"]
	m.exit = out
	if ch != "" {
		m.exitBy[ch] = out
		m.exitFor, m.exitOK = ch, time.Now()
	}
	m.mu.Unlock()
	if quiet && !changed {
		return out, nil
	}
	return out, m.logAction("Проверка выхода: "+out["country"]+" "+out["city"]+", "+out["org"], nil)
}

type rawConn struct {
	Metadata struct {
		Host          string `json:"host"`
		DestinationIP string `json:"destinationIP"`
		Process       string `json:"process"`
		ProcessPath   string `json:"processPath"`
	} `json:"metadata"`
	Upload   int64     `json:"upload"`
	Download int64     `json:"download"`
	Start    time.Time `json:"start"`
	Chains   []string  `json:"chains"`
}

type procStat struct {
	Name  string   `json:"name"`
	Path  string   `json:"path,omitempty"`
	Count int      `json:"count"`
	Down  int64    `json:"down"`
	Up    int64    `json:"up"`
	Hosts []string `json:"hosts"`
	Chain string   `json:"chain"`
}

func (m *monitor) connections() (map[string]any, error) {
	var raw struct {
		DownloadTotal int64     `json:"downloadTotal"`
		UploadTotal   int64     `json:"uploadTotal"`
		Connections   []rawConn `json:"connections"`
	}
	if err := m.call("GET", "/connections", nil, &raw); err != nil {
		return nil, err
	}
	sort.Slice(raw.Connections, func(i, j int) bool { return raw.Connections[i].Start.After(raw.Connections[j].Start) })
	by := map[string]*procStat{}
	internal, unnamed := 0, 0
	for _, c := range raw.Connections {
		if inTunNet(c.Metadata.Host) || inTunNet(c.Metadata.DestinationIP) {
			internal++ // служебное: <id>/udp идёт внутри <id>/awg к серверу 10.73.x.1 — не программа, трафик уже учтён у программ
			continue
		}
		name, path := procName(c.Metadata.Process, c.Metadata.ProcessPath)
		if name == "" {
			name = "неизвестно"
			unnamed++
		}
		key := strings.ToLower(path)
		if key == "" {
			key = strings.ToLower(name)
		}
		p := by[key]
		if p == nil {
			p = &procStat{Name: name, Path: path}
			by[key] = p
		}
		p.Count++
		p.Down += c.Download
		p.Up += c.Upload
		host := c.Metadata.Host
		if host == "" {
			host = c.Metadata.DestinationIP
		}
		if len(p.Hosts) < 3 && host != "" && !contains(p.Hosts, host) {
			p.Hosts = append(p.Hosts, host)
		}
		if p.Chain == "" && len(c.Chains) > 0 {
			p.Chain = c.Chains[0]
		}
	}
	list := make([]*procStat, 0, len(by))
	for _, p := range by {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].Name < list[j].Name
	})
	return map[string]any{"total": len(raw.Connections) - internal, "internal": internal, "downloadTotal": raw.DownloadTotal,
		"uploadTotal": raw.UploadTotal, "procs": list, "noNames": unnamed > 0 && unnamed == len(raw.Connections)-internal}, nil
}

// procName — имя программы: поле process у mihomo, а если пусто — последний элемент пути.
func procName(process, path string) (string, string) {
	if process == "" && path != "" {
		process = path[strings.LastIndexAny(path, `\/`)+1:]
	}
	return process, path
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func init() { log.SetFlags(log.LstdFlags) }

// trayMem — память самой программы: рабочий набор, частная, и сколько из неё держит рантайм Go.
func trayMem() map[string]any {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	ws, priv := processMem()
	return map[string]any{"version": version, "memMB": ws, "privateMB": priv,
		"goSysMB": float64(ms.Sys) / (1 << 20), "goHeapMB": float64(ms.HeapAlloc) / (1 << 20)}
}

// agentAlive — сторож tunnel-agent пишет client/out/agent-status.json каждые 3 с.
func agentAlive(root string) bool {
	st, err := os.Stat(filepath.Join(root, "client", "out", "agent-status.json"))
	return err == nil && time.Since(st.ModTime()) < 15*time.Second
}

// startAgent — пункт «Запустить Tau-VPN»: снять отметку «остановлен человеком» и запустить сторожа;
// mihomo запустит уже он (второй экземпляр сторожа сам выйдет).
func (m *monitor) startAgent() {
	root := m.cfg.root
	_ = os.Remove(filepath.Join(root, "client", "out", "agent-stop"))
	cmd := exec.Command(filepath.Join(root, "client", "bin", agentExeName))
	cmd.Dir = filepath.Join(root, "client", "bin")
	err := cmd.Start()
	if err == nil {
		go func() { _ = cmd.Wait() }()
	}
	_ = m.logAction("Запуск сторожа Tau-VPN", err)
}
