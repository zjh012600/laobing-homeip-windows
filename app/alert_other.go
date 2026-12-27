//go:build !windows

package main

import (
	"fmt"
	"os"
)

// showStartupError 非 Windows 桌面调试直接打 stderr。
func showStartupError(msg string) {
	fmt.Fprintln(os.Stderr, msg)
}
