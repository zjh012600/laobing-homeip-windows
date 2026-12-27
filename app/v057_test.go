package main

import (
	"os"
	"strings"
	"testing"
)

// v0.5.7 左导航空白锁定：页面滚下去后 .nav 内容留在顶部，
// flex 拉伸的背景形成整列空白，看不见也点不到导航/设置。
// 修复：左导航 sticky 锁定视口，自身可滚。
func TestV057NavStickyLocked(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	ui, _ := os.ReadFile("ui.html")
	s := string(ui)
	for _, want := range []string{
		".nav{width:180px", "position:sticky;top:0;height:100vh",
		"overflow-y:auto", `id="nav-free"`, `id="nav-server"`, `id="nav-set"`,
		"onclick=\"tab('set',this,true)\"",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ui missing %q", want)
		}
	}
}
