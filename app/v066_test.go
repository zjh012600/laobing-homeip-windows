package main

import (
	"strings"
	"testing"
)

// v0.6.6 回归 (2026-12-26 反馈 16:51 v0.6.5 / 11:33 zcb v0.6.4)：
// 首次用免费连接，WARP 注册进程 usque.exe 被并行清残留误杀，
// 注册失败退直连、直连节点又多被拦，全失败。
// 修复：清残留只杀启动超15秒的旧进程 + 注册 PID 登记排除。
// Wendy 16:40：https 节点自签证书无 SNI，unknown authority 连不上，
// 无 SNI 时默认 skip-cert-verify。

func TestV066Version(t *testing.T) {
	if version != "0.6.6" {
		t.Errorf("version=%s want 0.6.6", version)
	}
}

func TestV066ResidualScriptAgeGate(t *testing.T) {
	s := residualCleanupScript(`C:\app\kernels`, nil)
	if !strings.Contains(s, "$_.CreationDate -lt (Get-Date).AddSeconds(-15)") {
		t.Errorf("脚本缺15秒启动时间闸门: %s", s)
	}
}

func TestV066ExtraPIDsExcluded(t *testing.T) {
	k := &Kernel{extraPIDs: map[int]bool{4242: true}}
	got := k.managedPIDs()
	if len(got) != 1 || got[0] != 4242 {
		t.Errorf("extraPIDs 应进排除名单，got %v", got)
	}
}

func TestV066HTTPSNoSNISkipVerify(t *testing.T) {
	y := mihomoYAML([]Proxy{{Name: "http", Type: "http", Server: "129.225.1.1", Port: 8443, TLS: true}}, Options{})
	if !strings.Contains(y, "skip-cert-verify: true") {
		t.Errorf("https 无 SNI 应 skip-cert-verify:\n%s", y)
	}
	y2 := mihomoYAML([]Proxy{{Name: "h", Type: "http", Server: "example.com", Port: 443, TLS: true, SNI: "example.com"}}, Options{})
	if strings.Contains(y2, "skip-cert-verify") {
		t.Errorf("有 SNI 不应默认跳过验证:\n%s", y2)
	}
}
