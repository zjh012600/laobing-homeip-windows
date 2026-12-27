package main

import (
	"os"
	"strings"
	"testing"
)

// v0.5.6 虚拟网卡假生效修复：真机两项同勾，normalize 静默关 TUN，
// 用户勾了没弹管理员、也不知没生效。前端互斥+提权，后端回读。
func TestV056TunNotFakeEffective(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	// 互斥归一化行为不变，但结果必须回前端同步（apiPrefs warning/opts）
	o := normalizeOptions(Options{TUN: true, SysProxy: true})
	if o.TUN || !o.SysProxy {
		t.Errorf("both-on must normalize to sysproxy only, got %+v", o)
	}
	o = normalizeOptions(Options{TUN: true})
	if !o.TUN {
		t.Error("tun-only must stay tun")
	}
	// TUN 配置真写进 yaml
	y := mihomoYAML([]Proxy{{Name: "n", Type: "vless", Server: "e.com", Port: 443, UUID: "u"}},
		Options{TUN: true, KillSwitch: true})
	for _, want := range []string{"tun:", "enable: true", "device: LaobingHomeIP-Mihomo", "auto-route: true"} {
		if !strings.Contains(y, want) {
			t.Errorf("tun yaml missing %q", want)
		}
	}
	// 回读解析：enable=false 必须判没生效
	if err := parseTunReadback([]byte(`{"tun":{"enable":false,"device":"LaobingHomeIP-Mihomo"}}`)); err == nil {
		t.Error("tun.enable=false must fail readback")
	}
	if err := parseTunReadback([]byte(`{"tun":{"enable":true,"device":"LaobingHomeIP-Mihomo"}}`)); err != nil {
		t.Errorf("tun on readback should pass: %v", err)
	}
	if err := parseTunReadback([]byte(`{"tun":{"enable":true,"device":"Other"}}`)); err == nil {
		t.Error("wrong device must fail readback")
	}
	// UI/后端接线：互斥处理、提权接口、状态回读字段都在
	ui, _ := os.ReadFile("ui.html")
	for _, want := range []string{"onTunSys", "/api/elevate", "tunhint", "二选一", "tun_detail"} {
		if !strings.Contains(string(ui), want) {
			t.Errorf("ui missing %q", want)
		}
	}
	main, _ := os.ReadFile("main.go")
	for _, want := range []string{"apiElevate", "verifyTunEffective", "tun_effective", "虚拟网卡没真生效"} {
		if !strings.Contains(string(main), want) {
			t.Errorf("main missing %q", want)
		}
	}
}
