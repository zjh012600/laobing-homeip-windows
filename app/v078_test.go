package main

import (
	"os"
	"strings"
	"testing"
)

// v0.6.16 列表 UI：按钮固定操作列对齐，组头不露订阅域名。
func TestRowActsAlignedAndGroupHeaderNoDomain(t *testing.T) {
	b, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		".rowacts{display:flex;gap:8px;flex:none;width:204px;justify-content:flex-end",
		".rowacts .clonebtn{width:124px}.rowacts .danger{width:72px}",
		".sw.row>span{flex:1;min-width:0;overflow-wrap:anywhere}",
		`<span class="rowacts">`,
		"' 个节点'+\n(g.kind=='panel'?' · 我的服务器':' · 导入')",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ui.html 缺 %q", want)
		}
	}
	// 组头（details.grp summary）不得再拼 g.domain；设置区 grpmgr 保留一处。
	if n := strings.Count(s, "esc(g.domain)"); n != 1 {
		t.Errorf("esc(g.domain) 应只剩设置区 1 处，实际 %d 处", n)
	}
}
