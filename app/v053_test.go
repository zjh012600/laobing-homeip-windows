package main

import (
	"os"
	"strings"
	"testing"
)

// v0.5.3：分组默认收紧10行+组头右侧展开更多/收起(记状态)，
// 导入/配对组可编辑(改名/改链接重拉原地替换)和删除(确认框)，设置页管理
func TestV053DeleteGroup(t *testing.T) {
	st.mu.Lock()
	st.Servers = []SavedServer{
		{ID: "ga", Name: "A组", Kind: "import", Proxies: []Proxy{{Name: "a1"}}},
		{ID: "gb", Name: "B组", Kind: "panel", Domain: "b.example", Proxies: []Proxy{{Name: "b1"}}},
		{ID: "gc", Name: "C组", Kind: "import", Proxies: []Proxy{{Name: "c1"}}},
	}
	st.Active, st.GroupFilter = 1, "gb"
	st.Selected, st.SelectedGroup = "b1", "gb"
	st.ListOpen = map[string]bool{"grp:gb": true, "more:grp:gb": true}
	st.mu.Unlock()

	if !deleteGroup("gb") {
		t.Fatal("deleteGroup gb 应成功")
	}
	st.mu.Lock()
	if len(st.Servers) != 2 || st.Servers[0].ID != "ga" || st.Servers[1].ID != "gc" {
		t.Fatalf("删后应剩 ga/gc，got %+v", st.Servers)
	}
	if st.GroupFilter != "all" {
		t.Errorf("删掉筛选组后 filter 应回 all，got %s", st.GroupFilter)
	}
	if st.Selected != "" || st.SelectedGroup != "" {
		t.Errorf("删掉选中组后选中应清，got %s/%s", st.Selected, st.SelectedGroup)
	}
	if _, ok := st.ListOpen["more:grp:gb"]; ok {
		t.Error("删组应清展开状态")
	}
	if st.Active < 0 || st.Active >= len(st.Servers) {
		t.Errorf("Active 越界 %d", st.Active)
	}
	st.mu.Unlock()
	if deleteGroup("gb") {
		t.Error("重复删应失败")
	}
}

func TestV053ReplaceGroupInPlace(t *testing.T) {
	st.mu.Lock()
	st.Servers = []SavedServer{
		{ID: "ga", Name: "旧名", Kind: "import", Domain: "old.example",
			SubURL: "https://old.example/sub", Proxies: []Proxy{{Name: "old1"}}},
	}
	st.Active, st.GroupFilter = 0, "ga"
	st.Selected, st.SelectedGroup = "old1", "ga"
	st.mu.Unlock()

	res := importResult{Label: "新订阅", Kind: "import", Domain: "new.example",
		Stored: "https://new.example/sub", Proxies: []Proxy{{Name: "new1"}, {Name: "new2"}}}
	if !replaceGroupInPlace("ga", "改好的名字", res) {
		t.Fatal("replaceGroupInPlace 应成功")
	}
	st.mu.Lock()
	g := st.Servers[0]
	if g.ID != "ga" || g.Name != "改好的名字" || !g.Renamed {
		t.Errorf("ID 应不变、名字应更新，got %+v", g)
	}
	if g.Domain != "new.example" || len(g.Proxies) != 2 || g.Proxies[0].Name != "new1" {
		t.Errorf("节点应原地替换，got %+v", g)
	}
	if st.Selected != "" {
		t.Errorf("选中节点不在新清单应清，got %s", st.Selected)
	}
	st.mu.Unlock()
	if replaceGroupInPlace("nope", "", res) {
		t.Error("不存在的组替换应失败")
	}
}

func TestV053UI(t *testing.T) {
	b, _ := os.ReadFile("ui.html")
	s := string(b)
	for _, want := range []string{
		// 10行收紧 + 组头右侧展开/收起 + 记状态
		"const SHOW10=10", "展开更多（还有", "收起至10行", "toggleMoreList",
		"moreBtn('grp:'+g.id,rows.length)", "moreBtn('exit',nodes.length)",
		"id=\"freemore\"", "freeNodes.slice(0,SHOW10)", "nodes.slice(0,SHOW10)",
		"summary .morebtn{margin:0 0 0 auto",
		// 设置页管理：编辑/删除/确认
		"id=\"groupmgr\"", "已添加的组", "renderGroupMgr", "editGroup",
		"saveGroup", "deleteGroupUI", "删除整组", "删了不能恢复",
		"/api/update-group", "/api/delete-group",
		"新链接（订阅/配对/节点链接", "留空只改名",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ui.html 缺 %s", want)
		}
	}
	if strings.Contains(s, "showMore(") {
		t.Error("旧底部展开更多 showMore 应已去掉，改组头右侧按钮")
	}
	// 管理区在设置页内
	setIdx := strings.Index(s, `id="set"`)
	mgrIdx := strings.Index(s, `id="groupmgr"`)
	if !(setIdx >= 0 && mgrIdx > setIdx) {
		t.Errorf("groupmgr 应在设置页内 set=%d mgr=%d", setIdx, mgrIdx)
	}
	mb, _ := os.ReadFile("main.go")
	for _, want := range []string{"/api/delete-group", "/api/update-group", "apiDeleteGroup", "apiUpdateGroup"} {
		if !strings.Contains(string(mb), want) {
			t.Errorf("main.go 缺 %s", want)
		}
	}
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
}
