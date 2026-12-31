package main

import "testing"

// v0.6.19 (2026-12-30 刘反馈，与 12-28 AUTOAGI 同型)：干净机器没
// wintun 驱动，tapctl create 报 DiInstallDevice 0xe0000203，专用
// 网卡建不起来、退回系统现成网卡又被占用，免费连接全灭。修法：
// 认出驱动缺失错误，改走 wintun.dll 的 WintunCreateAdapter 建卡
// (dll 内嵌签名驱动)。本测试只验错误识别，真建卡待真机验。
func TestTapctlDriverMissingError(t *testing.T) {
	yes := []string{
		"tap_create_adapter: DiInstallDevice failed\nError 0xe0000203\nCreating TUN/TAP adapter failed (error 0xe0000203).",
		"Error 0xE0000203",
		"DiInstallDevice failed",
	}
	for _, s := range yes {
		if !isTapctlDriverMissingError(s) {
			t.Errorf("应认出驱动缺失: %q", s)
		}
	}
	no := []string{
		"",
		"adapter already exists",
		"All wintun adapters on this system are currently in use or disabled",
		"Access is denied",
	}
	for _, s := range no {
		if isTapctlDriverMissingError(s) {
			t.Errorf("不应误认驱动缺失: %q", s)
		}
	}
	if version != "0.6.20" {
		t.Errorf("version=%s want 0.6.20", version)
	}
}
