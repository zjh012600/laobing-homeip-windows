package main

import (
	"strings"
	"testing"
)

// 2026-12-30 16:46 真机纠正：韩国 995 直连两次 15 秒全灭、
// WARP 前置一次就通，非 443 经 WARP 并非必死。点选/切换一律
// WARP 先行、直连殿后只试一次（原 v085 直连先行口径作废）。
func TestV085Non443PickDirectFirst(t *testing.T) {
	plan := freeSwitchPlanPort("220.92.176.236", "219.100.37.52", true, 995)
	want := []freePhase{{true, "220.92.176.236"}, {true, "220.92.176.236"}, {false, "220.92.176.236"}, {true, "219.100.37.52"}, {false, "219.100.37.52"}}
	if len(plan) != len(want) {
		t.Fatalf("切换计划长度 %d want %d: %+v", len(plan), len(want), plan)
	}
	for i := range want {
		if plan[i] != want[i] {
			t.Fatalf("切换计划[%d]=%+v want %+v", i, plan[i], want[i])
		}
	}
	// 未连接直选非 443：点选台 WARP 两次先行，直连殿后，再整轮
	plan = freeSwitchPlanPort("112.162.104.77", "", true, 995)
	if plan[0] != (freePhase{true, "112.162.104.77"}) || plan[1] != (freePhase{true, "112.162.104.77"}) || plan[2] != (freePhase{false, "112.162.104.77"}) {
		t.Fatalf("直选计划应点选 WARP 两次先行: %+v", plan)
	}
	// 443 点选保持 WARP 优先
	plan = freeSwitchPlanPort("219.100.37.52", "219.100.37.100", true, 443)
	if plan[0] != (freePhase{true, "219.100.37.52"}) {
		t.Fatalf("443 点选应 WARP 先行: %+v", plan)
	}
	if got := freePickPort([]Node{{IP: "220.92.176.236", Port: 995}}, "220.92.176.236"); got != 995 {
		t.Fatalf("freePickPort=%d want 995", got)
	}
}

// 配置对齐安卓极简口径：节点自带 cipher/auth/comp-lzo 等全剥，
// 强制 AES-128-CBC/SHA1/ping，与安卓能连的口径一致。
func TestV085ConfigAlignsAndroid(t *testing.T) {
	node := "client\ndev tun\nproto tcp\nremote 220.92.176.236 995\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM\nauth SHA256\ncomp-lzo\nping 10\nping-restart 60\nverb 3\nnobind\npersist-key\npersist-tun\nresolv-retry infinite\n<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"
	out, err := buildOpenVPNConfig(node, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"cipher AES-128-CBC", "data-ciphers AES-128-CBC", "auth SHA1", "ping 3", "ping-restart 45", "remote 220.92.176.236 995"} {
		if !strings.Contains(out, want) {
			t.Fatalf("配置缺 %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"AES-256", "SHA256", "comp-lzo", "ping 10", "ping-restart 60", "persist-tun"} {
		if strings.Contains(out, bad) {
			t.Fatalf("配置残留节点指令 %q:\n%s", bad, out)
		}
	}
	if strings.Count(out, "cipher ") != 1 || strings.Count(out, "auth ") != 1 {
		t.Fatalf("cipher/auth 应各一行:\n%s", out)
	}
}
