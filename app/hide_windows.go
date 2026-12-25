//go:build windows

package main

import (
	"os/exec"
	"strconv"
	"syscall"
)

// CREATE_NO_WINDOW：内核子进程不弹黑窗口
func hideWindow(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

// killProcessTree 连子进程一起杀 (taskkill /T)，退出不留残留占端口
func killProcessTree(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	tk := exec.Command("taskkill", "/PID", strconv.Itoa(c.Process.Pid), "/T", "/F")
	hideWindow(tk)
	if tk.Run() != nil {
		c.Process.Kill()
	}
}
