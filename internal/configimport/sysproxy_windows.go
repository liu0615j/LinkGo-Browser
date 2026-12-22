//go:build windows

package configimport

import (
	"syscall"
	"unsafe"
)

// Windows 现行系统代理读取：HKCU Internet Settings 的
// ProxyEnable / ProxyServer / AutoConfigURL，只读、不写。
// 只用标准库 syscall 调 advapi32，不引入第三方依赖
// （与 appcore 写系统代理同思路，各自最小实现）。
// 本文件只经 Windows 交叉编译+vet，未在 Windows 真机验证。

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const (
	regDWORD = 4

	keyRead         = 0x20019
	hkeyCurrentUser = 0x80000001
	errorSuccess    = 0
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyEx  = advapi32.NewProc("RegOpenKeyExW")
	procRegQueryValue = advapi32.NewProc("RegQueryValueExW")
	procRegCloseKey   = advapi32.NewProc("RegCloseKey")
)

// readSystemProxy 读现行系统代理。读不到/没开固定代理时 enabled=false，
// 调用方直连；只设了 PAC 时 pacOnly=true，同样直连（如实不解析 PAC）。
func readSystemProxy() systemProxyState {
	subKey, err := syscall.UTF16PtrFromString(internetSettingsKey)
	if err != nil {
		return systemProxyState{}
	}
	var key uintptr
	r, _, _ := procRegOpenKeyEx.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(subKey)),
		0,
		uintptr(keyRead),
		uintptr(unsafe.Pointer(&key)),
	)
	if r != errorSuccess {
		return systemProxyState{}
	}
	defer func() { _, _, _ = procRegCloseKey.Call(key) }()

	enable, enableExists := queryDWORD(key, "ProxyEnable")
	server, _ := queryString(key, "ProxyServer")
	autoConfig, _ := queryString(key, "AutoConfigURL")
	st := systemProxyState{server: server}
	if enableExists && enable != 0 && server != "" {
		st.enabled = true
	} else if autoConfig != "" {
		st.pacOnly = true
	}
	return st
}

func queryDWORD(key uintptr, name string) (uint32, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	var valueType uint32
	var value uint32
	size := uint32(4)
	r, _, _ := procRegQueryValue.Call(
		key,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&value)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != errorSuccess || valueType != regDWORD {
		return 0, false
	}
	return value, true
}

func queryString(key uintptr, name string) (string, bool) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false
	}
	var valueType uint32
	var size uint32
	r, _, _ := procRegQueryValue.Call(
		key,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r != errorSuccess || size == 0 {
		return "", false
	}
	buf := make([]uint16, size/2+1)
	r, _, _ = procRegQueryValue.Call(
		key,
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != errorSuccess {
		return "", false
	}
	return syscall.UTF16ToString(buf), true
}
