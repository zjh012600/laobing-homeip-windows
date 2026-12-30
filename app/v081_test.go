package main

import (
	"strings"
	"testing"
)

// v0.6.18 紧急修复 (2026-12-29 真机)：
//  1. 第二段 script 重复 let refreshing 与第一段撞名，整段 SyntaxError，
//     openClonePreferred 未定义，克隆点击冒泡到行连接。
//  2. 组头 ' 个节点'+ +(...) 一元加把文案转成 NaN。
//  3. 自动组名是域名:端口，组头须只显短名。
func TestV081CloneButtonAndHeader(t *testing.T) {
	if version != "0.6.19" {
		t.Errorf("version=%s want 0.6.19", version)
	}
	if n := strings.Count(uiHTML, "let refreshing=false"); n != 1 {
		t.Errorf("let refreshing 出现 %d 次，跨 script 重复声明会整段失效", n)
	}
	for _, want := range []string{
		`onclick="event.stopPropagation();openClonePreferred(event,`,
		`onclick="event.stopPropagation();deleteNodeUI(event,`,
		"function openClonePreferred(ev,gid,i){ev.stopPropagation();",
		"let statusPolling=false",
		"' 个节点'+\n(g.kind=='panel'",
	} {
		if !strings.Contains(uiHTML, want) {
			t.Errorf("ui.html 缺 %q", want)
		}
	}
	if strings.Contains(uiHTML, "' 个节点'+\n+(g.kind") {
		t.Error("组头一元加未去掉，会显示 NaN")
	}
	g := SavedServer{Name: "osaka.example.com:8443", Domain: "osaka.example.com:8443"}
	if g.displayName() != "osaka" {
		t.Errorf("自动组名 displayName=%q want osaka", g.displayName())
	}
	g.Renamed = true
	g.Name = "我的大阪机"
	if g.displayName() != "我的大阪机" {
		t.Errorf("改名后 displayName=%q", g.displayName())
	}
}
