//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// Windows: процессы, единственный экземпляр, запуск без окна.

const exeSuffix = ".exe"

const (
	createNewProcessGroup  = 0x00000200
	createNoWindow         = 0x08000000
	createBreakawayFromJob = 0x01000000
	processQueryLimited    = 0x1000
	processTerminate       = 0x0001
	errorAlreadyExists     = 183
)

var (
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	pCreateMutexW               = kernel32.NewProc("CreateMutexW")
	pQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
)

// singleInstance — именованный мьютекс на сессию пользователя; держим до выхода.
func singleInstance() bool {
	name, _ := syscall.UTF16PtrFromString(`Local\PC-Tunnel-agent`)
	h, _, err := pCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return false
	}
	return err != syscall.Errno(errorAlreadyExists)
}

func imagePath(pid uint32) string {
	h, err := syscall.OpenProcess(processQueryLimited, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	r, _, _ := pQueryFullProcessImageNameW.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

// findProc — PID процесса, запущенного именно из этого файла (сравнение полного пути, без учёта регистра).
// Чужие процессы с тем же именем (например, mihomo внутри другой программы) не считаются.
func findProc(exe string) uint32 {
	want := strings.ToLower(filepath.Clean(exe))
	base := strings.ToLower(filepath.Base(exe))
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		if strings.ToLower(syscall.UTF16ToString(e.ExeFile[:])) != base {
			continue
		}
		if strings.ToLower(filepath.Clean(imagePath(e.ProcessID))) == want {
			return e.ProcessID
		}
	}
	return 0
}

func killPID(pid uint32) {
	h, err := syscall.OpenProcess(processTerminate, false, pid)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)
	_ = syscall.TerminateProcess(h, 1)
}

// startDetached — запуск без окна. mihomo выводится из задания планировщика (CREATE_BREAKAWAY_FROM_JOB):
// если сторож упадёт и планировщик его перезапустит, туннель не прервётся. Окружение — без HTTP(S)_PROXY.
func startDetached(exe string, args []string, out *os.File, hidden bool) error {
	try := func(flags uint32) error {
		cmd := exec.Command(exe, args...)
		cmd.Dir = filepath.Dir(exe)
		cmd.Env = cleanEnv()
		if out != nil {
			cmd.Stdout, cmd.Stderr = out, out
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: hidden, CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() { _ = cmd.Wait() }()
		return nil
	}
	base := uint32(createNewProcessGroup)
	if hidden {
		base |= createNoWindow
	}
	if err := try(base | createBreakawayFromJob); err == nil {
		return nil
	}
	return try(base) // задание не разрешает выход — запускаем внутри него
}
