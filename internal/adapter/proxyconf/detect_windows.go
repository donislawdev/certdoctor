//go:build windows

package proxyconf

import (
	"fmt"
	"syscall"

	"github.com/donislawdev/certdoctor/internal/core/proxy"
)

// Discovers says this platform can ask where its network's automatic
// configuration script is. Only Windows has one place every program's
// discovery starts from - D29 point 5.
const Discovers = true

// THE ONE FILE ALLOWED TO ASK WinHttpDetectAutoProxyConfigUrl - the owner's
// answer 1 to D29, held by proceduresAllowed in notelemetry_test.go. The call
// has Windows read the DHCP lease and ask DNS for wpad on this program's behalf,
// which is why it lives apart from the two readings in proxyconf_windows.go that
// touch no network at all.

// Detect asks Windows where this network's automatic configuration script is,
// and reads whether DisableWpad is set. It runs in the discovery process.
func Detect() proxy.Discovery {
	ask, err := asker()
	if err != nil {
		return proxy.Discovery{Outcome: proxy.DiscoveryFailed, DisableWpad: disableWpad(),
			Detail: fmt.Sprintf("winhttp.dll could not be loaded from the system directory: %v", err)}
	}
	return detectWith(ask, disableWpad())
}

// asker finds the procedure in winhttp.dll loaded from the system directory.
//
// SOURCE: Microsoft, WinHttpDetectAutoProxyConfigUrl, read 2026-12-08 - it
// "finds the URL for the Proxy Auto-Configuration (PAC) file" and does not
// download it, and the string it returns is freed with GlobalFree.
// https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpdetectautoproxyconfigurl
func asker() (func(flags uint32) answer, error) {
	library, err := systemLibrary("winhttp.dll")
	if err != nil {
		return nil, err
	}
	procedure := library.NewProc("WinHttpDetectAutoProxyConfigUrl")
	return func(flags uint32) answer { return askForString(procedure, uintptr(flags)) }, nil
}

// The place DisableWpad lives. SOURCE: Microsoft, "How to disable HTTP proxy
// features", read 2026-12-09 - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\
// Internet Settings\WinHttp, value DisableWpad, a DWORD, from Windows 10 1809
// and Windows Server 2019.
const (
	wpadKey   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp`
	wpadValue = "DisableWpad"
)

// disableWpad reads the switch. It is read and not obeyed - see
// proxy.Discovery.DisableWpad.
func disableWpad() proxy.Tristate {
	// Neither name holds a NUL, the one thing UTF16PtrFromString refuses.
	path, _ := syscall.UTF16PtrFromString(wpadKey)
	name, _ := syscall.UTF16PtrFromString(wpadValue)
	var key syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, path, 0, syscall.KEY_READ, &key); err != nil {
		return switchOf(uintptr(errnoOf(err)), 0, 0, [4]byte{})
	}
	defer func() { _ = syscall.RegCloseKey(key) }()
	var kind uint32
	var data [4]byte
	size := uint32(len(data))
	err := syscall.RegQueryValueEx(key, name, nil, &kind, &data[0], &size)
	return switchOf(uintptr(errnoOf(err)), kind, size, data)
}
