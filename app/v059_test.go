package main

import (
	"os"
	"strings"
	"testing"
)

// v0.5.9 真机 curl 出口仍本机（全局未生效）：回读只查路由存在、
// 连接只验代理口、已连接改开关旧会话不重连，三处一起漏。
func TestV059GlobalReallyTakesOver(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	// TUN 配置：gvisor（非 system）、strict-route 不绑断线保护、IPv6 接管
	for _, ks := range []bool{true, false} {
		y := mihomoYAML([]Proxy{{Name: "n", Type: "vless", Server: "e.com", Port: 443, UUID: "u"}},
			Options{TUN: true, KillSwitch: ks})
		for _, want := range []string{"stack: gvisor", "strict-route: true", "ipv6: true", "auto-route: true"} {
			if !strings.Contains(y, want) {
				t.Errorf("ks=%v tun yaml missing %q", ks, want)
			}
		}
		if strings.Contains(y, "stack: system") {
			t.Error("system stack must not return (bypass suspect)")
		}
	}
	// 网卡回读查实际选路，不只查路由存在
	tw, _ := os.ReadFile("tun_windows.go")
	for _, want := range []string{"Find-NetRoute", "BYPASS:", "绕过了虚拟网卡"} {
		if !strings.Contains(string(tw), want) {
			t.Errorf("tun_windows missing %q", want)
		}
	}
	// 连接数据面闸门 + 管理员预检 + 改开关断开旧会话
	main, _ := os.ReadFile("main.go")
	for _, want := range []string{"全局验活通过", "probeDirect(ctx)", "全局没真生效，已停下不报假通",
		"optsChanged", "已自动断开旧连接", "虚拟网卡（全局模式）要管理员权限"} {
		if !strings.Contains(string(main), want) {
			t.Errorf("main missing %q", want)
		}
	}
	ui, _ := os.ReadFile("ui.html")
	if !strings.Contains(string(ui), "d.disconnected") {
		t.Error("ui must refresh after prefs auto-disconnect")
	}
}
