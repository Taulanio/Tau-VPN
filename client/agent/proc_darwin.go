//go:build darwin

package main

// macOS: процессы, единственный экземпляр, запуск в своей сессии. Автозапуск сторожа — LaunchAgent
// (client/tunnel.sh install), планировщика Windows здесь нет. Без cgo.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const exeSuffix = ""

var lockFile *os.File // держим открытым до выхода — блокировка снимается сама при завершении процесса

// singleInstance — блокировка файла client/out/agent.lock (flock), один сторож на пользователя.
func singleInstance() bool {
	exe, _ := os.Executable()
	p := filepath.Join(filepath.Dir(exe), "..", "out", "agent.lock")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return false
	}
	lockFile = f
	return true
}

// findProc — PID процесса, запущенного именно из этого файла (полный путь из `ps -axo pid=,comm=`).
// -ww — без обрезки длинных путей. Чужие процессы с тем же именем не считаются.
func findProc(exe string) uint32 {
	want := filepath.Clean(exe)
	out, err := exec.Command("/bin/ps", "-axwwo", "pid=,comm=").Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		pid, path, ok := strings.Cut(line, " ")
		if !ok || filepath.Clean(strings.TrimSpace(path)) != want {
			continue
		}
		if n, err := strconv.Atoi(pid); err == nil && n != os.Getpid() {
			return uint32(n)
		}
	}
	return 0
}

// killPID — SIGTERM; если процесс жив через 3 с (завис) — SIGKILL.
func killPID(pid uint32) {
	if syscall.Kill(int(pid), syscall.SIGTERM) != nil {
		return
	}
	for i := 0; i < 30; i++ {
		time.Sleep(100 * time.Millisecond)
		if syscall.Kill(int(pid), 0) != nil {
			return
		}
	}
	_ = syscall.Kill(int(pid), syscall.SIGKILL)
}

// startDetached — запуск в своей сессии (Setsid): падение сторожа не останавливает mihomo.
func startDetached(exe string, args []string, out *os.File, hidden bool) error {
	cmd := exec.Command(exe, args...)
	cmd.Dir = filepath.Dir(exe)
	cmd.Env = cleanEnv()
	if out != nil {
		cmd.Stdout, cmd.Stderr = out, out
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
