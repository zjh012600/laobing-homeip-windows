package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 2026-12-28 11:32 反馈回归：内核全缺时预检须一次报全缺失清单，
// 免费连接据此开连前停下，不再逐台空试 8 台。
func TestMissingKernelFilesReportsAll(t *testing.T) {
	dir := t.TempDir()
	k := &Kernel{dir: dir}
	missing := k.missingKernelFiles("openvpn", "usque", "mihomo", "tapctl")
	if len(missing) != 4 {
		t.Fatalf("全缺应报 4 个，got %v", missing)
	}
	// 补齐 openvpn 后不再报它 (免费连接硬闸门只看 openvpn)
	if err := os.WriteFile(k.path("openvpn"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing = k.missingKernelFiles("openvpn", "usque", "mihomo", "tapctl")
	if len(missing) != 3 {
		t.Fatalf("补齐 openvpn 后应剩 3 个，got %v", missing)
	}
	for _, m := range missing {
		if strings.Contains(m, "openvpn") {
			t.Fatalf("openvpn 已补齐不该再报，got %v", missing)
		}
	}
	// tapctl 显示名固定带 .exe
	found := false
	for _, m := range missing {
		if m == "tapctl.exe" {
			found = true
		}
	}
	if !found {
		t.Fatalf("tapctl 应报 tapctl.exe，got %v", missing)
	}
	// 全部补齐报空
	for _, n := range []string{"usque", "mihomo"} {
		os.WriteFile(k.path(n), []byte("x"), 0o600)
	}
	os.WriteFile(filepath.Join(dir, "tapctl.exe"), []byte("x"), 0o600)
	if missing := k.missingKernelFiles("openvpn", "usque", "mihomo", "tapctl"); len(missing) != 0 {
		t.Fatalf("全齐应报空，got %v", missing)
	}
	hint := missingKernelHint([]string{"openvpn.exe", "usque.exe"})
	for _, want := range []string{"openvpn.exe", "usque.exe", "重新下载完整包", "管理员身份运行"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint 缺 %q：%s", want, hint)
		}
	}
}

// 2026-12-28 14:32 Wendy 反馈回归：501 CONNECT 须翻译成大白话，
// 认不出的日志返回空串不瞎猜。
func TestExplainExitFailure(t *testing.T) {
	log501 := `level=warning msg="[TCP] dial 家宽出口 (match Match/) 127.0.0.1:53437 --> www.cloudflare.com:443 error: 501 Unsupported method ('CONNECT')"`
	got := explainExitFailure(log501)
	if !strings.Contains(got, "501") || !strings.Contains(got, "不接受 CONNECT") {
		t.Fatalf("501 CONNECT 应翻译，got %q", got)
	}
	if got := explainExitFailure("level=warning msg=\"dial error: i/o timeout\""); got != "" {
		t.Fatalf("超时认不出应返回空，got %q", got)
	}
	if got := explainExitFailure(""); got != "" {
		t.Fatalf("空日志应返回空，got %q", got)
	}
}
