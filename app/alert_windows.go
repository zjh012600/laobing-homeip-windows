//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	user32         = syscall.NewLazyDLL("user32.dll")
	procMessageBox = user32.NewProc("MessageBoxW")
)

// showStartupError GUI 子系统下 stdout 无处可去，启动失败用系统弹窗明说。
func showStartupError(msg string) {
	text, _ := syscall.UTF16PtrFromString(msg)
	title, _ := syscall.UTF16PtrFromString("云上老兵·家宽")
	// MB_OK | MB_ICONERROR | MB_SETFOREGROUND
	procMessageBox.Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), 0x00010010)
}
