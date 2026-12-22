//go:build windows

package main

import (
	"os/exec"
	"syscall"
	"unsafe"
)

// hideConsole 让 sing-box 子进程不弹黑色控制台窗口。
func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
}

// showMessageBox 双击启动失败时弹中文提示（无控制台窗口也不能静默失败）。
func showMessageBox(title, msg string) {
	user32 := syscall.NewLazyDLL("user32.dll")
	messageBox := user32.NewProc("MessageBoxW")
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(msg)
	messageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x00000010) // MB_ICONERROR
}

// confirmBox 弹「是/否」确认框（换新版时问用户），点「是」返回 true。
func confirmBox(title, msg string) bool {
	user32 := syscall.NewLazyDLL("user32.dll")
	messageBox := user32.NewProc("MessageBoxW")
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(msg)
	// MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND
	ret, _, _ := messageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x00000004|0x00000020|0x00010000)
	return ret == 6 // IDYES
}
