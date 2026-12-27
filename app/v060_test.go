package main

import (
	"os"
	"strings"
	"testing"
)

// v0.6.0 虚拟网卡行下加手动验法文案（用户点名写在这里）。
func TestV060ManualGlobalCheckHint(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	b, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	// 文案紧跟虚拟网卡行（tunhint 之后、系统代理行之前）
	i := strings.Index(s, `id="tunhint"`)
	j := strings.Index(s, "系统代理（默认）")
	if i < 0 || j < 0 || i > j {
		t.Fatalf("tunhint/sysproxy order wrong: %d %d", i, j)
	}
	seg := s[i:j]
	for _, want := range []string{"手动验法：开命令行 cmd 后输入", "curl ipinfo.io", "出口是节点 IP 就是全局生效", "是本机 IP 就是没生效"} {
		if !strings.Contains(seg, want) {
			t.Errorf("manual check hint missing %q under tun row", want)
		}
	}
}
