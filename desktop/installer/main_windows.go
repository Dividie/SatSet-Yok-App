//go:build windows

// Installer SatSet Yok untuk Windows.
//
// Menginstall aplikasi ke folder pengguna (%LOCALAPPDATA%\Programs\SatSet Yok)
// tanpa hak Administrator, membuat shortcut Desktop + Start Menu, dan mendaftarkan
// uninstaller di Settings > Apps. File yang sama berfungsi sebagai uninstaller
// bila dijalankan dengan argumen -uninstall atau bernama Uninstall.exe.
//
// Tanpa library pihak ketiga: hanya Go standard library + Win32 API.
package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// payloadZip adalah folder aplikasi Electron v4 (SatSetYok.exe + resources)
// yang di-zip saat build (lihat build.sh).
//
//go:embed payload.zip
var payloadZip []byte

const (
	appName    = "SatSet Yok"
	appVersion = "4.0.2"
	exeName    = "SatSetYok.exe"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procRegisterClassExW   = user32.NewProc("RegisterClassExW")
	procCreateWindowExW    = user32.NewProc("CreateWindowExW")
	procDefWindowProcW     = user32.NewProc("DefWindowProcW")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procTranslateMessage   = user32.NewProc("TranslateMessage")
	procDispatchMessageW   = user32.NewProc("DispatchMessageW")
	procPostQuitMessage    = user32.NewProc("PostQuitMessage")
	procShowWindow         = user32.NewProc("ShowWindow")
	procUpdateWindow       = user32.NewProc("UpdateWindow")
	procDestroyWindow      = user32.NewProc("DestroyWindow")
	procSetWindowTextW     = user32.NewProc("SetWindowTextW")
	procSendMessageW       = user32.NewProc("SendMessageW")
	procMessageBoxW        = user32.NewProc("MessageBoxW")
	procLoadCursorW        = user32.NewProc("LoadCursorW")
	procLoadIconW          = user32.NewProc("LoadIconW")
	procSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	procSetBkMode          = gdi32.NewProc("SetBkMode")
	procSetTextColor       = gdi32.NewProc("SetTextColor")
	procCreateSolidBrush   = gdi32.NewProc("CreateSolidBrush")
	procCreateFontW        = gdi32.NewProc("CreateFontW")
	procGetModuleHandleW   = kernel32.NewProc("GetModuleHandleW")
	procShellExecuteW      = shell32.NewProc("ShellExecuteW")
	procCoInitializeEx     = ole32.NewProc("CoInitializeEx")
	procCoUninitialize     = ole32.NewProc("CoUninitialize")
	procCoCreateInstance   = ole32.NewProc("CoCreateInstance")
	procRegCreateKeyExW    = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValueExW     = advapi32.NewProc("RegSetValueExW")
	procRegCloseKey        = advapi32.NewProc("RegCloseKey")
	procRegDeleteKeyW      = advapi32.NewProc("RegDeleteKeyW")
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsTabStop          = 0x00010000
	bsDefPushButton    = 0x00000001
	ssLeft             = 0x00000000
	wmDestroy          = 0x0002
	wmCommand          = 0x0111
	wmCtlColorStatic   = 0x0138
	wmSetFont          = 0x0030
	swShow             = 5
	swShowNormal       = 1
	mbOK               = 0x00000000
	mbYesNo            = 0x00000004
	mbIconQuestion     = 0x00000020
	mbIconError        = 0x00000010
	mbIconInfo         = 0x00000040
	idYes              = 6
	idBtnMain          = 101
	idBtnClose         = 102
	colorWindow        = 5
	idcArrow           = 32512
	idiApplication     = 32512
	transparent        = 1
	hkeyCurrentUser    = uintptr(0x80000001)
	regSZ              = 1
	regDWORD           = 4
	keyWrite           = 0x00020006
)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
}

type guid struct {
	data1 uint32
	data2 uint16
	data3 uint16
	data4 [8]byte
}

var (
	hInstance  uintptr
	hwndMain   uintptr
	hwndStatus uintptr
	hwndBtn    uintptr
	fontTitle  uintptr
	fontNormal uintptr
	fontSmall  uintptr
	bgBrush    uintptr
	uninstall  bool
	installed  bool
	destDir    string
)

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func ptr(p unsafe.Pointer) uintptr { return uintptr(p) }

func messageBox(hwnd uintptr, text, title string, flags uintptr) uintptr {
	r, _, _ := procMessageBoxW.Call(hwnd, ptr(unsafe.Pointer(utf16(text))),
		ptr(unsafe.Pointer(utf16(title))), flags)
	return r
}

func setText(hwnd uintptr, s string) {
	procSetWindowTextW.Call(hwnd, ptr(unsafe.Pointer(utf16(s))))
}

func createControl(class, text string, style uintptr, x, y, w, h, id int, font uintptr) uintptr {
	hwnd, _, _ := procCreateWindowExW.Call(0,
		ptr(unsafe.Pointer(utf16(class))), ptr(unsafe.Pointer(utf16(text))),
		wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		hwndMain, uintptr(id), hInstance, 0)
	if hwnd != 0 && font != 0 {
		procSendMessageW.Call(hwnd, wmSetFont, font, 1)
	}
	return hwnd
}

func makeFont(px int, weight int) uintptr {
	// CreateFontW(-px, 0, 0, 0, weight, 0,0,0, DEFAULT_CHARSET=1, 0,0,
	//             CLEARTYPE_QUALITY=5, DEFAULT_PITCH|FF_DONTCARE=0, "Segoe UI")
	f, _, _ := procCreateFontW.Call(uintptr(-px), 0, 0, 0, uintptr(weight),
		0, 0, 0, 1, 0, 0, 5, 0, ptr(unsafe.Pointer(utf16("Segoe UI"))))
	return f
}

func installDir() string {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(base, "Programs", appName)
}

func shortcutPaths() []string {
	var paths []string
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, "Desktop", appName+".lnk"))
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		paths = append(paths, filepath.Join(appData, "Microsoft", "Windows",
			"Start Menu", "Programs", appName+".lnk"))
	}
	return paths
}

// createShortcut membuat file .lnk lewat COM IShellLinkW + IPersistFile.
func createShortcut(linkPath, targetPath, workDir string) error {
	procCoInitializeEx.Call(0, 2) // COINIT_APARTMENTTHREADED
	defer procCoUninitialize.Call()

	clsidShellLink := guid{0x00021401, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidShellLinkW := guid{0x000214F9, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidPersistFile := guid{0x0000010B, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}

	var link uintptr
	hr, _, _ := procCoCreateInstance.Call(
		ptr(unsafe.Pointer(&clsidShellLink)), 0, 1, // CLSCTX_INPROC_SERVER
		ptr(unsafe.Pointer(&iidShellLinkW)), ptr(unsafe.Pointer(&link)))
	if hr != 0 || link == 0 {
		return fmt.Errorf("CoCreateInstance gagal (0x%x)", hr)
	}
	defer comCall(link, 2) // Release

	// IShellLinkW: SetPath=20, SetWorkingDirectory=9, SetDescription=7, SetIconLocation=17
	comCall(link, 20, ptr(unsafe.Pointer(utf16(targetPath))))
	comCall(link, 9, ptr(unsafe.Pointer(utf16(workDir))))
	comCall(link, 7, ptr(unsafe.Pointer(utf16("Kirim file HP <-> desktop lewat WiFi"))))
	comCall(link, 17, ptr(unsafe.Pointer(utf16(targetPath))), 0)

	var persist uintptr
	hr = comCall(link, 0, ptr(unsafe.Pointer(&iidPersistFile)), ptr(unsafe.Pointer(&persist))) // QueryInterface
	if hr != 0 || persist == 0 {
		return fmt.Errorf("QueryInterface IPersistFile gagal (0x%x)", hr)
	}
	defer comCall(persist, 2) // Release
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		return err
	}
	// IPersistFile::Save = indeks 6
	hr = comCall(persist, 6, ptr(unsafe.Pointer(utf16(linkPath))), 1)
	if hr != 0 {
		return fmt.Errorf("menyimpan shortcut gagal (0x%x)", hr)
	}
	return nil
}

func comCall(obj uintptr, index int, args ...uintptr) uintptr {
	vtbl := *(*uintptr)(unsafe.Pointer(obj))
	fn := *(*uintptr)(unsafe.Pointer(vtbl + uintptr(index)*unsafe.Sizeof(uintptr(0))))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{obj}, args...)...)
	return r
}

func regSetString(key uintptr, name, value string) {
	v, _ := syscall.UTF16FromString(value)
	procRegSetValueExW.Call(key, ptr(unsafe.Pointer(utf16(name))), 0, regSZ,
		ptr(unsafe.Pointer(&v[0])), uintptr(len(v)*2))
}

func regSetDWORD(key uintptr, name string, value uint32) {
	procRegSetValueExW.Call(key, ptr(unsafe.Pointer(utf16(name))), 0, regDWORD,
		ptr(unsafe.Pointer(&value)), 4)
}

const uninstallKeyPath = `Software\Microsoft\Windows\CurrentVersion\Uninstall\SatSetYok`

func registerUninstaller(dir string) {
	var key uintptr
	r, _, _ := procRegCreateKeyExW.Call(hkeyCurrentUser,
		ptr(unsafe.Pointer(utf16(uninstallKeyPath))), 0, 0, 0, keyWrite, 0,
		ptr(unsafe.Pointer(&key)), 0)
	if r != 0 {
		return
	}
	defer procRegCloseKey.Call(key)
	regSetString(key, "DisplayName", appName)
	regSetString(key, "DisplayVersion", appVersion)
	regSetString(key, "Publisher", "Anang")
	regSetString(key, "InstallLocation", dir)
	regSetString(key, "DisplayIcon", filepath.Join(dir, exeName))
	regSetString(key, "UninstallString", `"`+filepath.Join(dir, "Uninstall.exe")+`" -uninstall`)
	regSetDWORD(key, "NoModify", 1)
	regSetDWORD(key, "NoRepair", 1)
}

func doInstall() error {
	destDir = installDir()
	// Tutup aplikasi lama yang mungkin masih berjalan agar file tidak terkunci.
	kill := exec.Command("taskkill.exe", "/IM", exeName, "/F")
	kill.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = kill.Run()
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	// Ekstrak folder aplikasi Electron dari payload zip.
	zr, err := zip.NewReader(bytes.NewReader(payloadZip), int64(len(payloadZip)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		rel := filepath.Clean(f.Name)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			continue
		}
		out := filepath.Join(destDir, rel)
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(out, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		tmp := out + ".baru"
		w, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			rc.Close()
			return fmt.Errorf("tidak bisa menulis %s. Tutup dulu SatSet Yok bila sedang terbuka, lalu coba lagi", out)
		}
		_, copyErr := io.Copy(w, rc)
		closeErr := w.Close()
		rc.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("gagal mengekstrak %s", rel)
		}
		_ = os.Remove(out)
		if err := os.Rename(tmp, out); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("tidak bisa menulis %s. Tutup dulu SatSet Yok bila sedang terbuka, lalu coba lagi", out)
		}
	}
	target := filepath.Join(destDir, exeName)
	// Salin diri sebagai uninstaller.
	if self, err := os.Executable(); err == nil {
		if data, err := os.ReadFile(self); err == nil {
			_ = os.WriteFile(filepath.Join(destDir, "Uninstall.exe"), data, 0o755)
		}
	}
	// Shortcut (kegagalan shortcut tidak menggagalkan install).
	for _, lnk := range shortcutPaths() {
		_ = createShortcut(lnk, target, destDir)
	}
	registerUninstaller(destDir)
	return nil
}

func doUninstall() {
	destDir = installDir()
	kill := exec.Command("taskkill.exe", "/IM", exeName, "/F")
	kill.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = kill.Run()
	for _, lnk := range shortcutPaths() {
		_ = os.Remove(lnk)
	}
	procRegDeleteKeyW.Call(hkeyCurrentUser, ptr(unsafe.Pointer(utf16(uninstallKeyPath))))
	_ = os.Remove(filepath.Join(destDir, exeName))
	// Folder berisi Uninstall.exe yang sedang berjalan; jadwalkan penghapusan
	// sesaat setelah jendela ini ditutup.
	cmd := exec.Command("cmd.exe", "/c",
		`timeout /t 2 /nobreak >nul & rmdir /s /q "`+destDir+`"`)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func wndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCommand:
		switch wParam & 0xffff {
		case idBtnMain:
			if uninstall {
				procDestroyWindow.Call(hwnd)
				return 0
			}
			if installed {
				procShellExecuteW.Call(0, ptr(unsafe.Pointer(utf16("open"))),
					ptr(unsafe.Pointer(utf16(filepath.Join(destDir, exeName)))),
					0, ptr(unsafe.Pointer(utf16(destDir))), swShowNormal)
				procDestroyWindow.Call(hwnd)
				return 0
			}
			setText(hwndStatus, "Menginstall...")
			if err := doInstall(); err != nil {
				setText(hwndStatus, "Gagal: "+err.Error())
				messageBox(hwnd, "Install gagal.\n\n"+err.Error(), appName, mbOK|mbIconError)
				return 0
			}
			installed = true
			setText(hwndStatus, "Selesai! SatSet Yok terinstall di:\n"+destDir+
				"\nShortcut dibuat di Desktop dan Start Menu.")
			setText(hwndBtn, "Buka SatSet Yok")
			return 0
		case idBtnClose:
			procDestroyWindow.Call(hwnd)
			return 0
		}
	case wmCtlColorStatic:
		procSetBkMode.Call(wParam, transparent)
		procSetTextColor.Call(wParam, 0x00261F1A) // RGB(26,31,38) format BGR
		return bgBrush
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return r
}

func main() {
	self, _ := os.Executable()
	if strings.Contains(strings.ToLower(filepath.Base(self)), "uninstall") {
		uninstall = true
	}
	for _, a := range os.Args[1:] {
		if a == "-uninstall" || a == "--uninstall" || a == "/uninstall" {
			uninstall = true
		}
	}

	procSetProcessDPIAware.Call()
	hInstance, _, _ = procGetModuleHandleW.Call(0)
	bgBrush, _, _ = procCreateSolidBrush.Call(0x00F9FAF7) // RGB(247,250,249)
	fontTitle = makeFont(30, 700)
	fontNormal = makeFont(16, 400)
	fontSmall = makeFont(14, 400)

	className := utf16("SatSetYokInstaller")
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	icon, _, _ := procLoadIconW.Call(hInstance, 1) // ikon dari resource .exe bila ada
	if icon == 0 {
		icon, _, _ = procLoadIconW.Call(0, idiApplication)
	}
	wc := wndClassEx{
		style:         0x0003, // CS_HREDRAW | CS_VREDRAW
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInstance,
		hIcon:         icon,
		hCursor:       cursor,
		hbrBackground: bgBrush,
		lpszClassName: className,
		hIconSm:       icon,
	}
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	if r, _, _ := procRegisterClassExW.Call(ptr(unsafe.Pointer(&wc))); r == 0 {
		messageBox(0, "Gagal memulai installer.", appName, mbOK|mbIconError)
		return
	}

	title := "Install " + appName
	if uninstall {
		title = "Uninstall " + appName
	}
	var cwDefault32 int32 = -2147483647 - 1
	hwnd, _, _ := procCreateWindowExW.Call(0,
		ptr(unsafe.Pointer(className)), ptr(unsafe.Pointer(utf16(title))),
		wsOverlappedWindow&^0x00010000&^0x00040000, // tanpa maximize, ukuran tetap
		uintptr(cwDefault32), uintptr(cwDefault32), 500, 360, 0, 0, hInstance, 0)
	if hwnd == 0 {
		messageBox(0, "Gagal membuat jendela installer.", appName, mbOK|mbIconError)
		return
	}
	hwndMain = hwnd

	createControl("STATIC", appName, ssLeft, 28, 22, 430, 40, 0, fontTitle)
	desc := "Kirim file HP <-> desktop lewat WiFi yang sama.\nCepat, ringan, terenkripsi, tanpa internet dan tanpa akun.\n\nInstall ke folder pengguna kamu (tanpa hak Administrator):\n" + installDir()
	btnLabel := "Install Sekarang"
	if uninstall {
		desc = "SatSet Yok akan dihapus dari komputer ini,\ntermasuk shortcut Desktop dan Start Menu.\n\nFile yang sudah kamu terima di folder Downloads\\SatSet Yok\nTIDAK ikut dihapus."
		btnLabel = "Tutup"
	}
	createControl("STATIC", desc, ssLeft, 28, 70, 440, 110, 0, fontNormal)
	hwndStatus = createControl("STATIC", "", ssLeft, 28, 190, 440, 60, 0, fontSmall)
	hwndBtn = createControl("BUTTON", btnLabel, bsDefPushButton|wsTabStop, 28, 262, 200, 40, idBtnMain, fontNormal)
	createControl("BUTTON", "Batal", wsTabStop, 242, 262, 120, 40, idBtnClose, fontNormal)

	procShowWindow.Call(hwndMain, swShow)
	procUpdateWindow.Call(hwndMain)

	if uninstall {
		if messageBox(hwndMain, "Yakin ingin menghapus SatSet Yok dari komputer ini?",
			appName, mbYesNo|mbIconQuestion) == idYes {
			doUninstall()
			setText(hwndStatus, "SatSet Yok sudah dihapus. Folder install akan dibersihkan\notomatis sesaat setelah jendela ini ditutup.")
		} else {
			setText(hwndStatus, "Uninstall dibatalkan. SatSet Yok tetap terinstall.")
		}
	}

	var m msg
	for {
		r, _, _ := procGetMessageW.Call(ptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(ptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(ptr(unsafe.Pointer(&m)))
	}
}
