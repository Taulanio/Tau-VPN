//go:build darwin

package main

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// Минимальный слой macOS: без значка. При запуске открывает панель командой `open`, уведомления — через osascript.
// Расширенный слой (меню в строке, launchd) делает отдельный этап.

var lockFile *os.File

func fatal(text string) {
	log.Print(text)
	notifyMac("Tau-VPN", text)
	os.Exit(1)
}

// alreadyRunning — один экземпляр: блокировка файла (снимается сама, когда процесс умрёт).
func alreadyRunning() bool {
	f, err := os.OpenFile(filepath.Join(os.TempDir(), "pc-tunnel-tray.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return true
	}
	lockFile = f
	return false
}

func signalExisting() {}

func processMem() (ws, private float64) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	v := float64(ms.Sys) / (1 << 20)
	return v, v
}

// asEscape — экранирование для строки AppleScript в двойных кавычках.
func asEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
	return s
}

func notifyMac(title, text string) {
	script := `display notification "` + asEscape(text) + `" with title "` + asEscape(title) + `"`
	_ = exec.Command("osascript", "-e", script).Run()
}

func openPanel(url string) { _ = exec.Command("open", url).Start() }

func runTray(m *monitor, url string) {
	openPanel(url)
	for {
		time.Sleep(2 * time.Second)
		_, _, notes := m.trayView()
		for _, n := range notes {
			notifyMac(n.Title, n.Text)
		}
	}
}
