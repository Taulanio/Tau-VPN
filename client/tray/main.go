// tunnel-tray — значок Tau-VPN в трее и панель управления (веха M6a, ТЗ Э5, решение Р-20).
//
// Не в пути данных: только читает и меняет состояние клиента mihomo через его локальный API.
// Если программа упадёт, туннель продолжит работать. Сервер по SSH не опрашивает.
// Браузер говорит только с этой программой; секрет API mihomo в браузер не попадает.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

type config struct {
	root      string // корень проекта
	apiAddr   string // external-controller mihomo
	proxyAddr string // mixed-port mihomo (только для проверки адреса выхода по кнопке)
	listen    string // адрес панели
	group     string // группа fallback в конфиге mihomo
}

// defaultListen — адрес панели: порт из PC_TUNNEL_TRAY_PORT (как у сторожа и скриптов), иначе 8903.
func defaultListen() string {
	port := "8903"
	if v := strings.TrimSpace(os.Getenv("PC_TUNNEL_TRAY_PORT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
			port = strconv.Itoa(n)
		}
	}
	return "127.0.0.1:" + port
}

// markTrayStopped — значок закрыт по воле человека: кладём client/out/tray-stop (тот же путь, что у сторожа),
// чтобы сторож не поднимал значок снова; файл убирает tunnel start.
func markTrayStopped(root string) {
	dir := filepath.Join(root, "client", "out")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "tray-stop"), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o644)
}

func init() { runtime.LockOSThread() } // окно и меню Win32 живут в главном потоке

func main() {
	exe, _ := os.Executable()
	var c config
	flag.StringVar(&c.root, "root", filepath.Clean(filepath.Join(filepath.Dir(exe), "..", "..")), "корень Tau-VPN")
	flag.StringVar(&c.apiAddr, "api", "127.0.0.1:8902", "API клиента mihomo")
	flag.StringVar(&c.proxyAddr, "proxy", "127.0.0.1:8891", "вход клиента mihomo для программ")
	flag.StringVar(&c.listen, "listen", defaultListen(), "адрес панели (только 127.0.0.1); по умолчанию порт из PC_TUNNEL_TRAY_PORT или 8903")
	flag.StringVar(&c.group, "group", "TUNNEL", "группа каналов в mihomo")
	flag.Parse()

	if !strings.HasPrefix(c.listen, "127.0.0.1:") {
		fatal("Панель может слушать только 127.0.0.1")
	}
	if alreadyRunning() { // второй запуск — просим первый открыть панель
		signalExisting()
		return
	}
	logDir := filepath.Join(c.root, "logs")
	_ = os.MkdirAll(logDir, 0o755)
	if f, err := os.OpenFile(filepath.Join(logDir, "tray.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		log.SetOutput(f)
	}
	log.Printf("tunnel-tray %s: старт, api=%s listen=%s", version, c.apiAddr, c.listen)

	secretsDir := os.Getenv("PC_TUNNEL_SECRETS")
	if secretsDir == "" {
		secretsDir = filepath.Join(c.root, "secrets")
	}
	secret, err := os.ReadFile(filepath.Join(secretsDir, "mihomo-api-secret"))
	if err != nil {
		fatal("Не найден файл mihomo-api-secret в " + secretsDir)
	}
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		fatal("Нет случайных чисел: " + err.Error())
	}
	token := hex.EncodeToString(tok)
	panelURL := "http://" + c.listen + "/#t=" + token

	// Адрес панели с токеном — для ручного открытия; файл вне git (client/out), удаляется при выходе.
	urlFile := filepath.Join(c.root, "client", "out", "tray-panel-url.txt")
	_ = os.WriteFile(urlFile, []byte(panelURL+"\n"), 0o600)
	defer os.Remove(urlFile)

	m := newMonitor(c, strings.TrimSpace(string(secret)), filepath.Join(logDir, "tray-events.log"))
	go m.run()
	go func() {
		if err := newWeb(c, m, token).run(); err != nil {
			log.Printf("панель: %v", err)
			m.addEventNote("down", "Панель не запустилась: "+err.Error())
		}
	}()
	runTray(m, panelURL)
	log.Printf("tunnel-tray: выход")
}
