// tunnel-agent — сторож Tau-VPN (ТЗ С3, У2, У3, У5; решение Р-24). Общая логика — этот файл и resolve.go;
// всё, что зависит от ОС, — proc_<ос>.go (процессы, один экземпляр, запуск без окна) и dial_<ос>.go
// (соединение через выбранный адаптер мимо маршрутов других VPN).
//
// Не в пути данных: трафик идёт через mihomo, сторож только следит за ним.
//   - запускает mihomo (client/bin/mihomo[.exe]) и перезапускает, если тот упал или завис (API молчит 30 с);
//     чужие процессы не трогает — узнаёт свой mihomo по полному пути к файлу;
//   - при старте запускает значок tunnel-tray, если он не запущен;
//   - следит за адаптером выхода в интернет (interface-name из конфига, иначе — адаптер маршрута по умолчанию)
//     и сном: после переподключения или пробуждения проверяет каналы, если ни один не ожил — перечитывает
//     конфиг mihomo (У2, У3);
//   - если у сервера оба канала (<id>/udp и <id>/tcp) мертвы 3 минуты при живой сети — узнаёт адрес этого
//     сервера по имени (DOMAIN из secrets/servers/<id>/server.env) через DoH (Cloudflare, Google, Quad9 — через
//     физический адаптер) и, если адрес сменился и отвечает, переписывает конфиг и server.env (У5);
//   - раз в минуту — один запрос через туннель и состояние каналов в logs/health-ГГГГ-ММ-ДД.csv (С4).
//
// Управление: Windows — client/tunnel.ps1 (status, start, stop, restart, install, uninstall). Файл
// client/out/agent-stop — «остановлен человеком»: сторож останавливает свой mihomo и выходит; при входе
// в систему тоже не запускается.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var version = "dev"

const testURL = "https://www.gstatic.com/generate_204"

type agent struct {
	root, secrets, mihomo, cfgDir, cfgFile, trayExe, stopFile, statusFile string
	apiAddr, proxyAddr, group, secret                                     string
	api, viaVPN                                                           *http.Client

	mu           sync.Mutex
	restarts     int         // перезапусков mihomo сторожем
	reloads      int         // перечитываний конфига сторожем
	starts       []time.Time // последние запуски mihomo (для паузы при частых падениях)
	lastStart    time.Time
	apiDownSince time.Time
	allDeadSince time.Time
	lastReload   time.Time
	netBusy      bool
	lastEvent    string
	mihomoPID    uint32
	apiOK        bool
	wifiKey      string
	wifiUp       bool
	wifiIndex    int
	srvDead      map[string]time.Time // id сервера → с какого момента мертвы оба его канала
	srvResolve   map[string]time.Time // id сервера → когда последний раз узнавали его адрес по имени
	trayStopFile string               // client/out/tray-stop: значок закрыт руками, не поднимать
	trayUpSince  time.Time            // с какого момента значок виден живым (ноль — не виден)
	trayFails    int                  // подряд неудачных подъёмов значка
	trayNext     time.Time            // не раньше этого момента пробовать снова
}

func main() {
	exe, _ := os.Executable()
	a := &agent{srvDead: map[string]time.Time{}, srvResolve: map[string]time.Time{}}
	flag.StringVar(&a.root, "root", filepath.Clean(filepath.Join(filepath.Dir(exe), "..", "..")), "корень Tau-VPN")
	flag.StringVar(&a.secrets, "secrets", "", "папка секретов (по умолчанию PC_TUNNEL_SECRETS или <корень>/secrets)")
	flag.StringVar(&a.apiAddr, "api", "127.0.0.1:8902", "API клиента mihomo")
	flag.StringVar(&a.proxyAddr, "proxy", "127.0.0.1:8891", "вход клиента mihomo для программ")
	flag.StringVar(&a.group, "group", "TUNNEL", "группа каналов")
	flag.Parse()
	if a.secrets == "" {
		a.secrets = os.Getenv("PC_TUNNEL_SECRETS")
	}
	if a.secrets == "" {
		a.secrets = filepath.Join(a.root, "secrets")
	}

	a.mihomo = filepath.Join(a.root, "client", "bin", "mihomo"+exeSuffix)
	a.trayExe = filepath.Join(a.root, "client", "bin", "tunnel-tray"+exeSuffix)
	a.cfgDir = filepath.Join(a.root, "client", "out")
	a.cfgFile = filepath.Join(a.cfgDir, "config.yaml")
	a.stopFile = filepath.Join(a.cfgDir, "agent-stop")
	a.trayStopFile = filepath.Join(a.cfgDir, "tray-stop")
	a.statusFile = filepath.Join(a.cfgDir, "agent-status.json")

	logDir := filepath.Join(a.root, "logs")
	_ = os.MkdirAll(logDir, 0o755)
	rotate(filepath.Join(logDir, "agent.log"), 5<<20)
	if f, err := os.OpenFile(filepath.Join(logDir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		log.SetOutput(f)
	}
	log.SetFlags(log.LstdFlags)

	if !singleInstance() { // уже работает другой экземпляр
		return
	}
	if exists(a.stopFile) { // остановлен человеком; планировщик пробует раз в минуту — молча выходим
		return
	}
	sec, err := os.ReadFile(filepath.Join(a.secrets, "mihomo-api-secret"))
	if err != nil {
		log.Printf("tunnel-agent: нет %s — выхожу", filepath.Join(a.secrets, "mihomo-api-secret"))
		os.Exit(3)
	}
	a.secret = strings.TrimSpace(string(sec))
	a.api = &http.Client{Transport: &http.Transport{Proxy: nil, MaxIdleConns: 2}, Timeout: 4 * time.Second}
	pu := &url.URL{Scheme: "http", Host: a.proxyAddr}
	a.viaVPN = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}, Timeout: 12 * time.Second}

	_ = os.Remove(a.trayStopFile) // новый вход в систему или start — значок снова нужен
	log.Printf("tunnel-agent %s: старт, корень %s, адаптер «%s»", version, a.root, a.wifiAlias())
	if findProc(a.trayExe) == 0 {
		if err := startDetached(a.trayExe, nil, nil, false); err != nil {
			log.Printf("значок не запустился: %v", err)
		} else {
			log.Printf("значок запущен")
		}
	}
	a.loop()
}

// loop — один главный цикл раз в 3 с; долгие проверки — в отдельных горутинах.
func (a *agent) loop() {
	tick := time.NewTicker(3 * time.Second)
	prev := time.Now().Round(0)
	for n := 0; ; n++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("ошибка в цикле (продолжаю): %v", r)
				}
			}()
			now := time.Now().Round(0) // без монотонных часов: после сна виден разрыв по настенным
			if exists(a.stopFile) {
				a.stopAll()
				os.Exit(0)
			}
			a.superviseMihomo(now)
			if n%10 == 5 { // раз в ~30 с
				a.superviseTray(now)
			}
			a.watchWifi(now, now.Sub(prev) > 20*time.Second)
			if n%5 == 0 {
				a.checkChannels(now)
			}
			if n%20 == 0 {
				go a.healthLine()
			}
			a.writeStatus(now)
			prev = now
		}()
		<-tick.C
	}
}

// ---------- значок ----------

// superviseTray поднимает значок снова, если он вышел или упал. Без спама: пауза растёт 30 с, 1, 2, 4, 8 минут;
// после пяти неудач подряд — час тишины. Если значок прожил 5 минут, счётчик неудач обнуляется.
// Пока есть client/out/tray-stop (значок закрыт руками), сторож его не трогает; файл убирает tunnel start.
func (a *agent) superviseTray(now time.Time) {
	if exists(a.trayStopFile) {
		a.trayUpSince = time.Time{}
		return
	}
	if findProc(a.trayExe) != 0 {
		if a.trayUpSince.IsZero() {
			a.trayUpSince = now
		}
		if now.Sub(a.trayUpSince) >= 5*time.Minute {
			a.trayFails = 0
		}
		return
	}
	a.trayUpSince = time.Time{}
	if now.Before(a.trayNext) {
		return
	}
	if a.trayFails >= 5 {
		a.event("значок не удержался пять раз подряд — следующая попытка через час (смотрите logs/tray.log)")
		a.trayFails = 0
		a.trayNext = now.Add(time.Hour)
		return
	}
	delay := 30 * time.Second << a.trayFails
	a.trayFails++
	a.trayNext = now.Add(delay)
	if err := startDetached(a.trayExe, nil, nil, false); err != nil {
		log.Printf("значок не запустился (попытка %d): %v", a.trayFails, err)
		return
	}
	log.Printf("значок не работал — запущен снова (попытка %d)", a.trayFails)
}

// ---------- mihomo ----------

func (a *agent) superviseMihomo(now time.Time) {
	pid := findProc(a.mihomo)
	ok := pid != 0 && a.call("GET", "/version", nil, nil) == nil
	a.mu.Lock()
	a.mihomoPID, a.apiOK = pid, ok
	a.mu.Unlock()
	if pid == 0 {
		a.apiDownSince = time.Time{}
		// Пауза между запусками 10 с; если за 2 минуты было 5 запусков — 60 с (конфиг сломан, не молотим).
		recent := 0
		for _, t := range a.starts {
			if now.Sub(t) < 2*time.Minute {
				recent++
			}
		}
		wait := 10 * time.Second
		if recent >= 5 {
			wait = time.Minute
		}
		if now.Sub(a.lastStart) < wait {
			return
		}
		a.startMihomo(now)
		return
	}
	if ok {
		a.apiDownSince = time.Time{}
		return
	}
	if a.apiDownSince.IsZero() {
		a.apiDownSince = now
	}
	if now.Sub(a.apiDownSince) > 30*time.Second && now.Sub(a.lastStart) > 30*time.Second {
		a.event("mihomo (pid %d) жив, но API молчит 30 с — завершаю, перезапущу", pid)
		killPID(pid)
		a.apiDownSince = time.Time{}
	}
}

func (a *agent) startMihomo(now time.Time) {
	if !exists(a.cfgFile) {
		a.event("нет %s — mihomo не запускаю (собрать: scripts/make_client_config.py)", a.cfgFile)
		a.lastStart = now
		return
	}
	logPath := filepath.Join(a.root, "logs", "mihomo.log")
	rotate(logPath, 20<<20)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		a.event("не открыть %s: %v", logPath, err)
		return
	}
	defer f.Close() // у mihomo свой дескриптор
	fmt.Fprintf(f, "\n===== %s tunnel-agent запускает mihomo =====\n", now.Format(time.RFC3339))
	err = startDetached(a.mihomo, []string{"-d", a.cfgDir, "-f", a.cfgFile}, f, true)
	a.lastStart = now
	a.starts = append(a.starts, now)
	if len(a.starts) > 10 {
		a.starts = a.starts[len(a.starts)-10:]
	}
	a.mu.Lock()
	a.restarts++
	n := a.restarts
	a.mu.Unlock()
	if err != nil {
		a.event("mihomo не запустился: %v", err)
		return
	}
	a.event("mihomo не работал — запущен (запуск сторожем №%d)", n)
}

func cleanEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		if k == "HTTP_PROXY" || k == "HTTPS_PROXY" || k == "ALL_PROXY" || k == "NO_PROXY" {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func (a *agent) stopAll() {
	a.event("найден %s — останавливаю mihomo и выхожу (запуск: tunnel.ps1 start или значок)", filepath.Base(a.stopFile))
	if pid := findProc(a.mihomo); pid != 0 {
		killPID(pid)
	}
	a.writeStatus(time.Now())
}

// ---------- API mihomo ----------

func (a *agent) call(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+a.apiAddr+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	cl := a.api
	if strings.HasPrefix(path, "/group/") || strings.HasPrefix(path, "/configs") {
		cl = &http.Client{Transport: a.api.Transport, Timeout: 20 * time.Second}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("mihomo %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

type member struct {
	Name  string
	Alive bool
	Delay int
}

type groupState struct {
	Now, Fixed string
	Members    []member
}

func (g groupState) anyAlive() bool {
	for _, m := range g.Members {
		if m.Alive {
			return true
		}
	}
	return false
}

func (a *agent) groupState() (groupState, error) {
	type hist []struct {
		Delay int `json:"delay"`
	}
	var res struct {
		Proxies map[string]struct {
			Now     string   `json:"now"`
			Fixed   string   `json:"fixed"`
			All     []string `json:"all"`
			Alive   *bool    `json:"alive"`
			History hist     `json:"history"`
			Extra   map[string]struct {
				Alive   bool `json:"alive"`
				History hist `json:"history"`
			} `json:"extra"`
		} `json:"proxies"`
	}
	var g groupState
	if err := a.call("GET", "/proxies", nil, &res); err != nil {
		return g, err
	}
	grp, ok := res.Proxies[a.group]
	if !ok {
		return g, errors.New("нет группы " + a.group)
	}
	g.Now, g.Fixed = grp.Now, grp.Fixed
	for _, n := range grp.All {
		p := res.Proxies[n]
		m := member{Name: n}
		h := p.History
		if e, ok := p.Extra[testURL]; ok {
			m.Alive = e.Alive
			if len(e.History) > 0 {
				h = e.History
			}
		} else if p.Alive != nil {
			m.Alive = *p.Alive
		}
		if len(h) > 0 {
			m.Delay = h[len(h)-1].Delay
		}
		g.Members = append(g.Members, m)
	}
	return g, nil
}

// checkGroupNow — внеочередная проверка всех каналов группы (mihomo сам выберет живой).
func (a *agent) checkGroupNow() {
	_ = a.call("GET", "/group/"+a.group+"/delay?url="+url.QueryEscape(testURL)+"&timeout=5000", nil, nil)
}

func (a *agent) reload(why string) {
	err := a.call("PUT", "/configs?force=true", map[string]string{"path": ""}, nil)
	a.mu.Lock()
	a.reloads++
	a.lastReload = time.Now()
	a.mu.Unlock()
	if err != nil {
		a.event("перечитать конфиг (%s): ошибка %v", why, err)
	} else {
		a.event("конфиг mihomo перечитан: %s", why)
	}
}

// ---------- каналы, сеть, сон ----------

func (a *agent) checkChannels(now time.Time) {
	a.mu.Lock()
	ok, up, busy := a.apiOK, a.wifiUp, a.netBusy
	a.mu.Unlock()
	if !ok || busy {
		return
	}
	g, err := a.groupState()
	if err != nil {
		return
	}
	if up {
		a.checkServers(now, g)
	}
	if g.anyAlive() || !up {
		if !a.allDeadSince.IsZero() && g.anyAlive() {
			a.event("каналы ожили через %s, активен %s", now.Sub(a.allDeadSince).Round(time.Second), g.Now)
		}
		a.allDeadSince = time.Time{}
		return
	}
	if a.allDeadSince.IsZero() {
		a.allDeadSince = now
		a.event("все каналы недоступны (сеть есть)")
		return
	}
	dead := now.Sub(a.allDeadSince)
	a.mu.Lock()
	sinceReload := now.Sub(a.lastReload)
	a.mu.Unlock()
	if dead >= 45*time.Second && sinceReload >= 2*time.Minute {
		go func() {
			a.checkGroupNow()
			if g2, err := a.groupState(); err == nil && !g2.anyAlive() {
				a.reload(fmt.Sprintf("все каналы мертвы %s", dead.Round(time.Second)))
			}
		}()
	}
}

// checkServers — У5 по каждому серверу отдельно: оба канала сервера (<id>/udp и <id>/tcp) мертвы 3 минуты
// при живой сети → узнать его адрес по имени (не чаще раза в 10 минут). Второй сервер может быть жив.
func (a *agent) checkServers(now time.Time, g groupState) {
	alive, seen := map[string]bool{}, map[string]bool{}
	for _, m := range g.Members {
		id, _, ok := strings.Cut(m.Name, "/")
		if !ok {
			continue
		}
		seen[id] = true
		alive[id] = alive[id] || m.Alive
	}
	for id := range seen {
		if alive[id] {
			if !a.srvDead[id].IsZero() {
				delete(a.srvDead, id)
			}
			continue
		}
		if a.srvDead[id].IsZero() {
			a.srvDead[id] = now
			if len(seen) > 1 {
				a.event("сервер %s: оба канала недоступны", id)
			}
			continue
		}
		if now.Sub(a.srvDead[id]) >= 3*time.Minute && now.Sub(a.srvResolve[id]) >= 10*time.Minute {
			a.srvResolve[id] = now
			go a.resolveServer(id)
		}
	}
}

// watchWifi — адаптер выхода (interface-name или маршрут по умолчанию). Событие: адаптер поднялся, сменился адрес, или был сон.
func (a *agent) watchWifi(now time.Time, resumed bool) {
	alias := a.wifiAlias()
	key, up, idx := "нет адаптера", false, 0
	if ifc, err := net.InterfaceByName(alias); err == nil {
		idx = ifc.Index
		var v4 []string
		if addrs, err := ifc.Addrs(); err == nil {
			for _, ad := range addrs {
				if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLinkLocalUnicast() {
					v4 = append(v4, ipn.IP.String())
				}
			}
		}
		up = ifc.Flags&net.FlagUp != 0 && len(v4) > 0
		key = fmt.Sprintf("up=%v %s", up, strings.Join(v4, ","))
	}
	a.mu.Lock()
	old := a.wifiKey
	a.wifiKey, a.wifiUp, a.wifiIndex = key, up, idx
	a.mu.Unlock()
	switch {
	case resumed:
		a.event("пробуждение после сна (разрыв часов) — проверяю каналы")
		go a.afterNetChange()
	case old == "":
	case key != old && up:
		a.event("сеть: %s → %s — проверяю каналы", old, key)
		go a.afterNetChange()
	case key != old:
		a.event("сеть пропала (%s)", key)
	}
}

// afterNetChange — после переподключения сети или сна: 4 с на DHCP, проверка каналов; если никто не ожил —
// ещё 8 с и проверка; всё ещё никто — перечитать конфиг (пересоздать туннели). Цель — не дольше 30 с.
func (a *agent) afterNetChange() {
	a.mu.Lock()
	if a.netBusy {
		a.mu.Unlock()
		return
	}
	a.netBusy = true
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.netBusy = false; a.mu.Unlock() }()
	t0 := time.Now()
	for _, pause := range []time.Duration{4 * time.Second, 8 * time.Second} {
		time.Sleep(pause)
		a.checkGroupNow()
		if g, err := a.groupState(); err == nil && g.anyAlive() {
			a.event("после смены сети каналы живы (%s), активен %s", time.Since(t0).Round(time.Second), g.Now)
			return
		}
	}
	a.reload("после смены сети каналы не ожили")
	time.Sleep(3 * time.Second)
	a.checkGroupNow()
	if g, err := a.groupState(); err == nil && g.anyAlive() {
		a.event("после перечитывания каналы живы (%s), активен %s", time.Since(t0).Round(time.Second), g.Now)
	} else {
		a.event("после перечитывания каналы всё ещё мертвы (%s) — дальше общая проверка", time.Since(t0).Round(time.Second))
	}
}

// ---------- журнал, состояние, суточный замер ----------

func (a *agent) event(format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	log.Print(s)
	a.mu.Lock()
	a.lastEvent = time.Now().Format("15:04:05") + " " + s
	a.mu.Unlock()
}

func (a *agent) writeStatus(now time.Time) {
	a.mu.Lock()
	st := map[string]any{
		"time": now.Format(time.RFC3339), "version": version, "pid": os.Getpid(),
		"mihomoPid": a.mihomoPID, "apiOK": a.apiOK, "wifi": a.wifiKey, "wifiUp": a.wifiUp,
		"restarts": a.restarts, "reloads": a.reloads, "lastEvent": a.lastEvent,
		"allDeadSince": "",
	}
	if !a.allDeadSince.IsZero() {
		st["allDeadSince"] = a.allDeadSince.Format(time.RFC3339)
	}
	a.mu.Unlock()
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := a.statusFile + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, a.statusFile)
	}
}

// healthLine — раз в минуту: один запрос через туннель (новое соединение, как у браузера) и состояние каналов
// (задержки — из собственных проверок mihomo, лишнего трафика нет).
func (a *agent) healthLine() {
	t0 := time.Now()
	probe := -1
	if resp, err := a.viaVPN.Get(testURL); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 204 {
			probe = int(time.Since(t0).Milliseconds())
		}
	}
	var members []string
	active, fixed := "", ""
	if g, err := a.groupState(); err == nil {
		active, fixed = g.Now, g.Fixed
		for _, m := range g.Members {
			d := "dead"
			if m.Alive {
				d = fmt.Sprint(m.Delay)
			}
			members = append(members, m.Name+"="+d)
		}
	}
	a.mu.Lock()
	wifi, restarts, reloads := a.wifiUp, a.restarts, a.reloads
	a.mu.Unlock()
	p := filepath.Join(a.root, "logs", "health-"+t0.Format("2006-01-02")+".csv")
	newFile := !exists(p)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	if newFile {
		fmt.Fprintln(f, "time;wifi;active;fixed;members;probe_ms;mihomo_starts;reloads")
	}
	w := 0
	if wifi {
		w = 1
	}
	fmt.Fprintf(f, "%s;%d;%s;%s;%s;%d;%d;%d\n", t0.Format("2006-01-02T15:04:05"), w, active, fixed,
		strings.Join(members, " "), probe, restarts, reloads)
}

// ---------- мелочи ----------

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func rotate(p string, max int64) {
	if st, err := os.Stat(p); err == nil && st.Size() > max {
		_ = os.Rename(p, p+".1")
	}
}

// configValue — значение верхнего уровня или первое вложенное `key:` из config.yaml (без разбора YAML).
func configValue(cfg, key string, topLevel bool) string {
	b, err := os.ReadFile(cfg)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimLeft(line, " ")
		if topLevel && t != line {
			continue
		}
		if strings.HasPrefix(t, key+":") {
			v := strings.TrimSpace(strings.TrimPrefix(t, key+":"))
			if i := strings.Index(v, " #"); i >= 0 {
				v = strings.TrimSpace(v[:i])
			}
			return strings.Trim(v, `"'`)
		}
	}
	return ""
}

// wifiAlias — адаптер выхода в интернет: interface-name из конфига, иначе — адаптер маршрута по умолчанию.
func (a *agent) wifiAlias() string {
	if s := configValue(a.cfgFile, "interface-name", true); s != "" {
		return s
	}
	return defaultIface()
}

// defaultIface — адаптер, через который система отправила бы пакет в интернет (UDP «connect» ничего не шлёт).
// Если маршрут по умолчанию занят другим VPN, это будет его адаптер — тогда interface-name задают в конфиге
// (make_client_config.py --iface).
func defaultIface() string {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return ""
	}
	local := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && ipn.IP.Equal(local) {
				return ifc.Name
			}
		}
	}
	return ""
}
