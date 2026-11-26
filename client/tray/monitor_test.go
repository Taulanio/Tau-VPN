package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Тесты спокойных уведомлений (Р-32): сценарии по времени, опрос раз в 3 с, как в run().

var t0 = time.Date(2026, 11, 23, 16, 0, 0, 0, time.Local)

func snapOf(level, active string) snapshot {
	s := snapshot{Level: level, Active: active, Primary: "nl1/udp"}
	switch level {
	case "ok":
		s.Title = "Всё работает"
	case "reserve":
		s.Title = "Работает запасной путь: " + (&monitor{}).chanLabel(active)
	case "down":
		s.Title = "Нет связи: ни один сервер не отвечает"
	case "off":
		s.Title, s.Active = "Клиент Tau-VPN не отвечает", ""
	}
	return s
}

type step struct {
	sec   int    // секунд от начала, на этом опросе и далее до следующего шага
	level string // ok | reserve | down | off
	fails int    // неоткрытых соединений на каждом опросе этого шага
}

// run — прогнать шаги до endSec с опросом раз в 3 с; вернуть показанные уведомления и события.
func runSteps(steps []step, endSec int) (notes []note, events []event, m *monitor) {
	m = &monitor{cfg: config{group: "TUNNEL"}, logOff: -1}
	m.transition(snapOf("ok", "nl1/udp"), 0, t0) // запуск значка
	i := 0
	for sec := 3; sec <= endSec; sec += 3 {
		for i+1 < len(steps) && steps[i+1].sec <= sec {
			i++
		}
		st := steps[i]
		if st.sec > sec {
			st = step{level: "ok"}
		}
		active := "nl1/udp"
		if st.level == "reserve" {
			active = "nl1/tcp"
		}
		m.transition(snapOf(st.level, active), st.fails, t0.Add(time.Duration(sec)*time.Second))
	}
	return m.notes, m.events, m
}

func texts(ns []note) []string {
	var r []string
	for _, n := range ns {
		r = append(r, n.Level+": "+n.Text)
	}
	return r
}

func TestCalm(t *testing.T) {
	cases := []struct {
		name  string
		steps []step
		end   int
		want  []string // начала текстов уведомлений по порядку
		event string   // ожидаемая строка в событиях (необязательно)
	}{
		{"запасной 15 с — тихо", []step{{0, "ok", 0}, {30, "reserve", 0}, {45, "ok", 0}}, 120, nil, ""},
		{"запасной держится 70 с — одно уведомление и возврат",
			[]step{{0, "ok", 0}, {30, "reserve", 0}, {100, "ok", 0}}, 130,
			[]string{"reserve: Работает запасной путь: Сервер nl1 · TCP 443", "ok: Всё работает: основной путь — Сервер nl1 · UDP"}, ""},
		{"все каналы мертвы 9 с, программы не страдают — тихо", []step{{0, "ok", 0}, {30, "down", 0}, {39, "ok", 0}}, 120, nil, ""},
		{"одно неоткрытое соединение — тихо, без события", []step{{0, "ok", 0}, {30, "ok", 1}, {33, "ok", 0}}, 120, nil, ""},
		{"3 неудачи разом — без уведомления, строка в событиях",
			[]step{{0, "ok", 0}, {30, "ok", 3}, {33, "ok", 0}}, 120, nil, "Короткий сбой (несколько секунд): не открылось соединений — 3"},
		{"неудачи 15 с — «Нет связи», потом «Связь вернулась»",
			[]step{{0, "ok", 0}, {30, "reserve", 2}, {48, "ok", 0}}, 120,
			[]string{"down: Нет связи: соединения не открываются", "ok: Связь вернулась. Обрыв длился ~15 с"}, ""},
		{"все каналы мертвы 40 с без неудач — тревога и возврат",
			[]step{{0, "ok", 0}, {30, "down", 0}, {72, "ok", 0}}, 150,
			[]string{"down: Нет связи: ни один сервер не отвечает", "ok: Связь вернулась. Обрыв длился ~39 с"}, ""},
		{"клиент не отвечает 9 с (перезапуск) — тихо", []step{{0, "ok", 0}, {30, "off", 0}, {39, "ok", 0}}, 120, nil, ""},
		{"клиент не отвечает 30 с — уведомление",
			[]step{{0, "ok", 0}, {30, "off", 0}, {60, "ok", 0}}, 120,
			[]string{"off: Клиент Tau-VPN не отвечает", "ok: Всё работает: основной путь — Сервер nl1 · UDP"}, ""},
		{"запасной мигает каждые 10 с весь час — тихо", func() []step {
			var s []step
			for sec := 0; sec < 3600; sec += 20 {
				s = append(s, step{sec, "ok", 0}, step{sec + 10, "reserve", 0})
			}
			return s
		}(), 3600, nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			notes, events, _ := runSteps(c.steps, c.end)
			got := texts(notes)
			if len(got) != len(c.want) {
				t.Fatalf("уведомления: хотели %d %q, получили %q", len(c.want), c.want, got)
			}
			for i := range got {
				if !strings.HasPrefix(got[i], c.want[i]) {
					t.Errorf("уведомление %d: хотели начало %q, получили %q", i, c.want[i], got[i])
				}
			}
			if c.event != "" {
				found := false
				for _, e := range events {
					found = found || strings.HasPrefix(e.Text, c.event)
				}
				if !found {
					t.Errorf("нет события %q среди %v", c.event, events)
				}
			}
		})
	}
}

func TestTrayRedDuringOutage(t *testing.T) {
	_, _, m := runSteps([]step{{0, "ok", 0}, {30, "reserve", 2}, {120, "reserve", 2}}, 60)
	if m.shownLvl != "down" {
		t.Fatalf("во время обрыва значок должен быть красным, а он %q", m.shownLvl)
	}
}

func TestDialFailsFromLog(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "mihomo.log")
	write := func(s string, appendMode bool) {
		flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if appendMode {
			flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
		}
		f, err := os.OpenFile(p, flag, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	bad := `time="x" level=warning msg="[TCP] dial TUNNEL (match Match/) 127.0.0.1:50660(Code.exe) --> example.org:443 error: dial tcp 203.0.113.4:443: context deadline exceeded"` + "\n"
	noIP := `time="x" level=warning msg="[TCP] dial TUNNEL (match Match/) 127.0.0.1:50661(x.exe) --> nohost:443 error: dns resolve failed: couldn't find ip"` + "\n"
	other := `time="x" level=info msg="[TCP] 127.0.0.1:1 --> a:443 match Match using TUNNEL[nl1/udp]"` + "\n"

	write(bad+other, false)
	m := &monitor{cfg: config{group: "TUNNEL"}, logPath: p, logOff: -1}
	if n := m.newDialFails(); n != 0 {
		t.Fatalf("первый раз старое не считаем, получили %d", n)
	}
	write(bad+noIP+other+bad, true)
	if n := m.newDialFails(); n != 2 {
		t.Fatalf("хотели 2 неудачи, получили %d", n)
	}
	write(bad[:40], true) // недописанная строка
	if n := m.newDialFails(); n != 0 {
		t.Fatalf("недописанная строка не считается, получили %d", n)
	}
	write(bad[40:], true)
	if n := m.newDialFails(); n != 1 {
		t.Fatalf("дописанная строка считается один раз, получили %d", n)
	}
	// Файл занят нашим открытием — переименование (ротация сторожем) всё равно проходит.
	f, err := openShared(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatalf("ротация при открытом файле: %v", err)
	}
	f.Close()
	write(bad, false) // новый файл, короче прочитанного
	if n := m.newDialFails(); n != 1 {
		t.Fatalf("после ротации хотели 1, получили %d", n)
	}
	m.logPath = filepath.Join(dir, "нет-такого.log")
	if n := m.newDialFails(); n != 0 {
		t.Fatalf("нет файла — 0, получили %d", n)
	}
}

func TestHuman(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "0 с", 8 * time.Second: "8 с", 125 * time.Second: "2 мин 5 с"} {
		if got := human(d); got != want {
			t.Errorf("human(%v) = %q, хотели %q", d, got, want)
		}
	}
}

func TestChanLabelAndTunNet(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "client", "out"), 0o755)
	m := &monitor{cfg: config{root: root}}
	if got := strings.TrimSpace(string(m.serversRaw())); got != "[]" {
		t.Fatalf("нет файла: %q", got)
	}
	if got := m.chanLabel("nl1/tcp"); got != "Сервер nl1 · TCP 443" {
		t.Fatalf("без файла: %q", got)
	}
	js := `[{"id":"nl1","label":"Нидерланды","subnet":"10.73.19.0/24","channels":[]}]`
	_ = os.WriteFile(filepath.Join(root, "client", "out", "servers.json"), []byte(js), 0o644)
	if string(m.serversRaw()) != js {
		t.Fatalf("servers.json должен отдаваться как есть")
	}
	if got := m.chanLabel("nl1/udp"); got != "Сервер Нидерланды · UDP" {
		t.Fatalf("с файлом: %q", got)
	}
	for ip, want := range map[string]bool{"10.73.19.1": true, "10.73.20.1": true, "10.74.0.1": false, "example.com": false, "": false} {
		if inTunNet(ip) != want {
			t.Errorf("inTunNet(%q) != %v", ip, want)
		}
	}
}

func TestExitDue(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	m := &monitor{}
	if m.exitDueLocked("", t0) {
		t.Fatal("без активного канала проверять нечего")
	}
	if !m.exitDueLocked("nl1/udp", t0) {
		t.Fatal("первая проверка должна быть сразу после запуска")
	}
	m.exitBusy = true
	if m.exitDueLocked("nl1/udp", t0.Add(time.Hour)) {
		t.Fatal("пока идёт проверка — не запускать вторую")
	}
	m.exitBusy = false
	m.exitTry, m.exitTryFor = t0, "nl1/udp"
	if m.exitDueLocked("nl1/udp", t0.Add(10*time.Second)) {
		t.Fatal("после неудачи — не чаще раза в 30 с")
	}
	if !m.exitDueLocked("nl1/udp", t0.Add(31*time.Second)) {
		t.Fatal("после неудачи повторить через 30 с")
	}
	m.exitFor, m.exitOK = "nl1/udp", t0
	if m.exitDueLocked("nl1/udp", t0.Add(14*time.Minute)) {
		t.Fatal("раньше 15 минут не нужно")
	}
	if !m.exitDueLocked("nl1/udp", t0.Add(15*time.Minute)) {
		t.Fatal("раз в 15 минут — пора")
	}
	if m.exitDueLocked("nl1/tcp", t0.Add(time.Second)) {
		t.Fatal("после смены канала подождать 3 с")
	}
	if !m.exitDueLocked("nl1/tcp", t0.Add(4*time.Second)) {
		t.Fatal("смена канала — перепроверить выход")
	}
}

func TestProcNameAndUptime(t *testing.T) {
	if n, _ := procName("", `C:\Program Files\Google\Chrome\chrome.exe`); n != "chrome.exe" {
		t.Fatalf("имя из пути: %q", n)
	}
	if n, _ := procName("Code.exe", ""); n != "Code.exe" {
		t.Fatalf("имя из поля: %q", n)
	}
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	m := &monitor{startedAt: t0}
	u := m.uptimeLocked()
	if u["afterOutage"] != false || u["since"] != t0.UnixMilli() || u["downSince"] != 0 {
		t.Fatalf("до обрывов: %v", u)
	}
	m.lastOutEnd, m.lastOutDur = t0.Add(time.Minute), 12*time.Second
	m.deadSince = t0.Add(time.Hour)
	u = m.uptimeLocked()
	if u["afterOutage"] != true || u["lastOutSec"] != 12 || u["downSince"] != t0.Add(time.Hour).UnixMilli() {
		t.Fatalf("после обрыва: %v", u)
	}
}
