//go:build windows

package main

// Значок в трее на чистом Win32 (user32/shell32/gdi32/kernel32) без сторонних библиотек.

import (
	"fmt"
	"log"
	"math"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")

	pRegisterClassExW              = user32.NewProc("RegisterClassExW")
	pCreateWindowExW               = user32.NewProc("CreateWindowExW")
	pDefWindowProcW                = user32.NewProc("DefWindowProcW")
	pGetMessageW                   = user32.NewProc("GetMessageW")
	pTranslateMessage              = user32.NewProc("TranslateMessage")
	pDispatchMessageW              = user32.NewProc("DispatchMessageW")
	pPostQuitMessage               = user32.NewProc("PostQuitMessage")
	pPostMessageW                  = user32.NewProc("PostMessageW")
	pSetTimer                      = user32.NewProc("SetTimer")
	pRegisterWindowMessageW        = user32.NewProc("RegisterWindowMessageW")
	pCreatePopupMenu               = user32.NewProc("CreatePopupMenu")
	pAppendMenuW                   = user32.NewProc("AppendMenuW")
	pDestroyMenu                   = user32.NewProc("DestroyMenu")
	pTrackPopupMenu                = user32.NewProc("TrackPopupMenu")
	pSetMenuDefaultItem            = user32.NewProc("SetMenuDefaultItem")
	pSetForegroundWindow           = user32.NewProc("SetForegroundWindow")
	pGetCursorPos                  = user32.NewProc("GetCursorPos")
	pFindWindowW                   = user32.NewProc("FindWindowW")
	pGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	pCreateIconIndirect            = user32.NewProc("CreateIconIndirect")
	pGetDC                         = user32.NewProc("GetDC")
	pReleaseDC                     = user32.NewProc("ReleaseDC")
	pSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	pSetProcessDPIAware            = user32.NewProc("SetProcessDPIAware")
	pMessageBoxW                   = user32.NewProc("MessageBoxW")
	pShellNotifyIconW              = shell32.NewProc("Shell_NotifyIconW")
	pShellExecuteW                 = shell32.NewProc("ShellExecuteW")
	pGetModuleHandleW              = kernel32.NewProc("GetModuleHandleW")
	pCreateMutexW                  = kernel32.NewProc("CreateMutexW")
	pGetCurrentProcess             = kernel32.NewProc("GetCurrentProcess")
	pK32GetProcessMemoryInfo       = kernel32.NewProc("K32GetProcessMemoryInfo")
	pCreateDIBSection              = gdi32.NewProc("CreateDIBSection")
	pCreateBitmap                  = gdi32.NewProc("CreateBitmap")
	pDeleteObject                  = gdi32.NewProc("DeleteObject")
)

const (
	trayClass = "TunnelTrayWnd"

	wmNull        = 0x0000
	wmDestroy     = 0x0002
	wmTimer       = 0x0113
	wmContextMenu = 0x007B
	wmLButtonUp   = 0x0202
	wmRButtonUp   = 0x0205
	wmUser        = 0x0400
	wmApp         = 0x8000
	wmAppOpen     = wmApp + 1 // второй запуск просит открыть панель
	wmTray        = wmApp + 2 // события значка

	ninBalloonUserClick = wmUser + 5

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2

	nifMessage = 0x01
	nifIcon    = 0x02
	nifTip     = 0x04
	nifInfo    = 0x10

	niifInfo    = 0x1
	niifWarning = 0x2
	niifError   = 0x3
	niifNoSound = 0x10

	mfString    = 0x0000
	mfGrayed    = 0x0001
	mfChecked   = 0x0008
	mfPopup     = 0x0010
	mfSeparator = 0x0800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmNoNotify    = 0x0080
	tpmReturnCmd   = 0x0100

	smCxSmIcon = 49
	swShow     = 1
	mbIconErr  = 0x10

	idOpen     = 100
	idCheck    = 101
	idReload   = 102
	idCloseAll = 103
	idAgent    = 104
	idExit     = 199
	idAuto     = 200
	idMember   = 300
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type point struct{ X, Y int32 }

type msgT struct {
	HWnd     uintptr
	Message  uint32
	WParam   uintptr
	LParam   uintptr
	Time     uint32
	Pt       point
	LPrivate uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type processMemoryCounters struct { // PROCESS_MEMORY_COUNTERS_EX
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
	PrivateUsage               uintptr
}

var levelColors = map[string][3]uint8{
	"ok":      {0x22, 0xc5, 0x5e}, // зелёный — основной канал
	"reserve": {0xea, 0xb3, 0x08}, // жёлтый — запасной или закреплён вручную
	"down":    {0xef, 0x44, 0x44}, // красный — нет живых каналов
	"off":     {0x9c, 0xa3, 0xaf}, // серый — клиент не отвечает
}

type tray struct {
	m              *monitor
	url            string
	hwnd           uintptr
	icons          map[string]uintptr
	level, tip     string
	taskbarCreated uint32
}

var theTray *tray
var instanceMutex uintptr

func utf16p(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func setUTF16(dst []uint16, s string) {
	u := utf16.Encode([]rune(s))
	if len(u) > len(dst)-1 {
		u = u[:len(dst)-1]
	}
	n := copy(dst, u)
	dst[n] = 0
}

func fatal(text string) {
	log.Print(text)
	pMessageBoxW.Call(0, uintptr(unsafe.Pointer(utf16p(text))), uintptr(unsafe.Pointer(utf16p("Tau-VPN"))), mbIconErr)
	panic(text)
}

func alreadyRunning() bool {
	h, _, err := pCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(utf16p("Local\\PCTunnelTray"))))
	instanceMutex = h
	return h != 0 && err == syscall.ERROR_ALREADY_EXISTS
}

func signalExisting() {
	if hwnd, _, _ := pFindWindowW.Call(uintptr(unsafe.Pointer(utf16p(trayClass))), 0); hwnd != 0 {
		pPostMessageW.Call(hwnd, wmAppOpen, 0, 0)
	}
}

// processMem — рабочий набор и частная память процесса, МБ.
func processMem() (ws, private float64) {
	var pmc processMemoryCounters
	pmc.Cb = uint32(unsafe.Sizeof(pmc))
	h, _, _ := pGetCurrentProcess.Call()
	if r, _, _ := pK32GetProcessMemoryInfo.Call(h, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.Cb)); r == 0 {
		return 0, 0
	}
	return float64(pmc.WorkingSetSize) / (1 << 20), float64(pmc.PrivateUsage) / (1 << 20)
}

func dpiAware() {
	if pSetProcessDpiAwarenessContext.Find() == nil {
		const perMonitorV2 = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
		if r, _, _ := pSetProcessDpiAwarenessContext.Call(perMonitorV2); r != 0 {
			return
		}
	}
	pSetProcessDPIAware.Call()
}

// makeIcon — круглый значок цвета c со сглаженным краем и тёмным ободком.
func makeIcon(size int, c [3]uint8) uintptr {
	bi := bitmapInfoHeader{Size: uint32(unsafe.Sizeof(bitmapInfoHeader{})), Width: int32(size), Height: -int32(size), Planes: 1, BitCount: 32}
	var bits unsafe.Pointer
	hdc, _, _ := pGetDC.Call(0)
	hbm, _, _ := pCreateDIBSection.Call(hdc, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	pReleaseDC.Call(0, hdc)
	if hbm == 0 || bits == nil {
		return 0
	}
	px := unsafe.Slice((*uint32)(bits), size*size)
	center := float64(size) / 2
	radius := float64(size) * 0.42
	ring := math.Max(1, float64(size)/12)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			d := math.Hypot(float64(x)+0.5-center, float64(y)+0.5-center)
			a := math.Min(1, math.Max(0, radius+0.5-d))
			shade := 1.0
			if d > radius-ring { // ободок темнее
				shade = 0.62
			}
			r, g, b := float64(c[0])*shade, float64(c[1])*shade, float64(c[2])*shade
			px[y*size+x] = uint32(a*255)<<24 | uint32(r)<<16 | uint32(g)<<8 | uint32(b)
		}
	}
	maskBits := make([]byte, ((size+15)/16)*2*size)
	mask, _, _ := pCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&maskBits[0])))
	ii := iconInfo{FIcon: 1, HbmMask: mask, HbmColor: hbm}
	h, _, _ := pCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	pDeleteObject.Call(hbm)
	pDeleteObject.Call(mask)
	return h
}

func runTray(m *monitor, url string) {
	dpiAware()
	t := &tray{m: m, url: url, icons: map[string]uintptr{}}
	theTray = t
	size, _, _ := pGetSystemMetrics.Call(smCxSmIcon)
	if size == 0 {
		size = 16
	}
	for lvl, c := range levelColors {
		t.icons[lvl] = makeIcon(int(size), c)
	}
	hinst, _, _ := pGetModuleHandleW.Call(0)
	cls := utf16p(trayClass)
	wc := wndClassEx{LpfnWndProc: syscall.NewCallback(wndProc), HInstance: hinst, LpszClassName: cls}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	if r, _, err := pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		fatal(fmt.Sprintf("RegisterClassEx: %v", err))
	}
	hwnd, _, err := pCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(utf16p("Tau-VPN"))),
		0, 0, 0, 0, 0, 0, 0, hinst, 0)
	if hwnd == 0 {
		fatal(fmt.Sprintf("CreateWindowEx: %v", err))
	}
	t.hwnd = hwnd
	r, _, _ := pRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16p("TaskbarCreated"))))
	t.taskbarCreated = uint32(r)
	t.level, t.tip = "off", "Tau-VPN — запуск…"
	t.notify(nimAdd, nifMessage|nifIcon|nifTip, nil)
	pSetTimer.Call(hwnd, 1, 1000, 0)

	var msg msgT
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	t.notify(nimDelete, 0, nil)
}

func (t *tray) notify(op uint32, flags uint32, n *note) {
	var nid notifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd, nid.UID, nid.UFlags = t.hwnd, 1, flags
	nid.UCallbackMessage = wmTray
	nid.HIcon = t.icons[t.level]
	setUTF16(nid.SzTip[:], t.tip)
	if n != nil {
		nid.UFlags |= nifInfo
		setUTF16(nid.SzInfoTitle[:], n.Title)
		setUTF16(nid.SzInfo[:], n.Text)
		switch n.Level {
		case "ok", "info":
			nid.DwInfoFlags = niifInfo | niifNoSound
		case "reserve":
			nid.DwInfoFlags = niifWarning | niifNoSound
		default:
			nid.DwInfoFlags = niifError
		}
	}
	pShellNotifyIconW.Call(uintptr(op), uintptr(unsafe.Pointer(&nid)))
}

func wndProc(hwnd, umsg, wparam, lparam uintptr) uintptr {
	t := theTray
	switch uint32(umsg) {
	case wmTimer:
		t.tick()
		return 0
	case wmTray:
		switch uint32(lparam) & 0xFFFF {
		case wmLButtonUp, ninBalloonUserClick:
			t.open()
		case wmRButtonUp, wmContextMenu:
			t.menu()
		}
		return 0
	case wmAppOpen:
		t.open()
		return 0
	case wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	if t != nil && t.taskbarCreated != 0 && uint32(umsg) == t.taskbarCreated { // Проводник перезапущен — вернуть значок
		t.notify(nimAdd, nifMessage|nifIcon|nifTip, nil)
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, umsg, wparam, lparam)
	return r
}

func (t *tray) tick() {
	lvl, tip, notes := t.m.trayView()
	if lvl != t.level || tip != t.tip {
		t.level, t.tip = lvl, tip
		t.notify(nimModify, nifIcon|nifTip, nil)
	}
	if len(notes) > 0 { // показываем только последнее — без лавины уведомлений
		n := notes[len(notes)-1]
		t.notify(nimModify, nifIcon|nifTip, &n)
	}
}

func (t *tray) open() {
	pShellExecuteW.Call(0, uintptr(unsafe.Pointer(utf16p("open"))), uintptr(unsafe.Pointer(utf16p(t.url))), 0, 0, swShow)
}

func appendMenu(h uintptr, flags uint32, id uintptr, text string) {
	var p uintptr
	if flags&mfSeparator == 0 {
		p = uintptr(unsafe.Pointer(utf16p(text)))
	}
	pAppendMenuW.Call(h, uintptr(flags), id, p)
}

func (t *tray) menu() {
	s := t.m.snapshotCopy()
	off := uint32(0)
	if s.Level == "off" {
		off = mfGrayed
	}
	check := func(b bool) uint32 {
		if b {
			return mfChecked
		}
		return 0
	}
	sub, _, _ := pCreatePopupMenu.Call()
	appendMenu(sub, mfString|check(s.Fixed == ""), idAuto, "Авто (основной — "+t.m.chanLabel(s.Primary)+")")
	appendMenu(sub, mfSeparator, 0, "")
	for i, mm := range s.Members {
		if strings.HasSuffix(mm.Name, "/awg") {
			continue // невидимая база AmneziaWG
		}
		label := t.m.chanLabel(mm.Name)
		switch {
		case !mm.Alive:
			label += " — нет ответа"
		case mm.Delay > 0:
			label += fmt.Sprintf(" — %d мс", mm.Delay)
		}
		if mm.Name == s.Active {
			label += " · активен"
		}
		appendMenu(sub, mfString|check(s.Fixed == mm.Name), uintptr(idMember+i), label)
	}
	h, _, _ := pCreatePopupMenu.Call()
	appendMenu(h, mfString, idOpen, "Открыть панель")
	pSetMenuDefaultItem.Call(h, idOpen, 0)
	appendMenu(h, mfSeparator, 0, "")
	appendMenu(h, mfString|off, idCheck, "Проверить каналы")
	appendMenu(h, mfPopup|off, sub, "Канал")
	appendMenu(h, mfString|off, idReload, "Перечитать конфиг")
	appendMenu(h, mfString|off, idCloseAll, "Закрыть все соединения")
	appendMenu(h, mfSeparator, 0, "")
	if agentAlive(t.m.cfg.root) { // сторож tunnel-agent сам запускает и перезапускает клиент
		appendMenu(h, mfString|mfGrayed, idAgent, "Сторож Tau-VPN работает")
	} else {
		appendMenu(h, mfString, idAgent, "Запустить Tau-VPN (сторож и клиент)")
	}
	appendMenu(h, mfString, idExit, "Закрыть значок (туннель продолжит работать; вернётся после tunnel start)")

	var pt point
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(t.hwnd)
	cmd, _, _ := pTrackPopupMenu.Call(h, tpmReturnCmd|tpmRightButton|tpmNoNotify|tpmBottomAlign,
		uintptr(pt.X), uintptr(pt.Y), 0, t.hwnd, 0)
	pPostMessageW.Call(t.hwnd, wmNull, 0, 0)
	pDestroyMenu.Call(h) // вместе с подменю
	t.command(int(cmd), s)
}

func (t *tray) command(cmd int, s snapshot) {
	switch {
	case cmd == idOpen:
		t.open()
	case cmd == idCheck:
		go func() { _, _ = t.m.checkGroup() }()
	case cmd == idReload:
		go func() { _ = t.m.reload() }()
	case cmd == idCloseAll:
		go func() { _ = t.m.closeAll() }()
	case cmd == idAuto:
		go func() { _ = t.m.selectChannel("") }()
	case cmd >= idMember && cmd < idMember+len(s.Members):
		name := s.Members[cmd-idMember].Name
		go func() { _ = t.m.selectChannel(name) }()
	case cmd == idAgent:
		go t.m.startAgent()
	case cmd == idExit:
		markTrayStopped(t.m.cfg.root)
		t.notify(nimDelete, 0, nil)
		pPostQuitMessage.Call(0)
	}
}
