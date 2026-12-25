//go:build !windows

package main

import "fmt"

// 非 Windows 仅供桌面开发/单测：无 wintun 网卡可查，配置回读即算过。
func checkTunAdapter(name string) error { return nil }

func relaunchElevated() error { return fmt.Errorf("非 Windows 无提权") }
