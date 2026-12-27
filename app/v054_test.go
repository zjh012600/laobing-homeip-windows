package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// v0.5.4 更新订阅：组头/标签/设置页单组更新，服务器页一键全部；
// 保留组名/筛选/折叠，失败保留旧节点明说，单节点组无订阅明说
func TestV054RefreshPreserves(t *testing.T) {
	body := "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#new1\n" +
		"vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#keep1\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("profile-title", "订阅原名")
		w.Write([]byte(body))
	}))
	defer srv.Close()
	st.mu.Lock()
	st.Servers = []SavedServer{
		{ID: "ga", Name: "我改的名", Renamed: true, Kind: "import", Domain: "x.example",
			SubURL: srv.URL + "/sub", Proxies: []Proxy{{Name: "keep1"}, {Name: "gone1"}}},
		{ID: "gb", Name: "单节点组", Kind: "import", Proxies: []Proxy{{Name: "solo"}}},
	}
	st.Active, st.GroupFilter = 1, "gb"
	st.Selected, st.SelectedGroup = "gone1", "ga"
	st.Connected, st.Mode = false, ""
	st.ListOpen = map[string]bool{"grp:ga": true, "more:grp:ga": true}
	st.mu.Unlock()

	r := refreshOneGroup("ga")
	if !r.OK || r.Count != 2 || r.OldCount != 2 {
		t.Fatalf("更新应成功 2->2，got %+v", r)
	}
	st.mu.Lock()
	g := st.Servers[0]
	if g.Name != "我改的名" || !g.Renamed {
		t.Errorf("组名应保留，got %s", g.Name)
	}
	if st.GroupFilter != "gb" || st.Active != 1 {
		t.Errorf("筛选/Active 应保留，got %s/%d", st.GroupFilter, st.Active)
	}
	if !st.ListOpen["grp:ga"] || !st.ListOpen["more:grp:ga"] {
		t.Error("折叠状态应保留")
	}
	if len(g.Proxies) != 2 || g.Proxies[0].Name != "new1" {
		t.Errorf("节点应换新，got %+v", g.Proxies)
	}
	if st.Selected != "" {
		t.Errorf("选中节点消失应清，got %s", st.Selected)
	}
	st.mu.Unlock()

	// 单节点组：无订阅明说，旧节点不动
	r = refreshOneGroup("gb")
	if r.OK || !strings.Contains(r.Error, "没有订阅可更新") {
		t.Errorf("单节点组应明说无订阅，got %+v", r)
	}
	// 失败保留旧节点：订阅地址指向已关服务器
	srv.Close()
	r = refreshOneGroup("ga")
	if r.OK || !strings.Contains(r.Error, "旧节点保留") {
		t.Errorf("失败应明说旧节点保留，got %+v", r)
	}
	st.mu.Lock()
	if len(st.Servers[0].Proxies) != 2 || st.Servers[0].Proxies[0].Name != "new1" {
		t.Errorf("失败后旧节点应原样，got %+v", st.Servers[0].Proxies)
	}
	st.mu.Unlock()
}

func TestV054APIAndUI(t *testing.T) {
	// 全部更新接口：混合成功/无订阅，结果逐组明说
	body := "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#n1\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
	defer srv.Close()
	st.mu.Lock()
	st.Servers = []SavedServer{
		{ID: "ga", Name: "订阅组", Kind: "import", SubURL: srv.URL, Proxies: []Proxy{{Name: "old"}}},
		{ID: "gb", Name: "单节点组", Kind: "import", Proxies: []Proxy{{Name: "solo"}}},
	}
	st.GroupFilter = "all"
	st.mu.Unlock()
	req := httptest.NewRequest("POST", "/api/refresh-subscription", strings.NewReader(`{"ID":""}`))
	rec := httptest.NewRecorder()
	apiRefreshSubscription(rec, req)
	var d struct {
		OK      bool            `json:"ok"`
		Results []refreshResult `json:"results"`
		Filter  string          `json:"filter"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &d) != nil || !d.OK || len(d.Results) != 2 {
		t.Fatalf("全部更新应 ok 且逐组结果，got %s", rec.Body.String())
	}
	if !d.Results[0].OK || d.Results[1].OK || d.Filter != "all" {
		t.Errorf("结果应一成一无订阅、筛选保留，got %+v filter=%s", d.Results, d.Filter)
	}
	b, _ := os.ReadFile("ui.html")
	for _, want := range []string{
		"refreshallbtn", "更新全部订阅", "refreshAllSubs", "refreshGroup(event,",
		"🔄 更新订阅", "无订阅可更新", "/api/refresh-subscription", "pruneLatCache",
		"旧节点保留", "refbtn",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("ui.html 缺 %s", want)
		}
	}
	mb, _ := os.ReadFile("main.go")
	if !strings.Contains(string(mb), `"/api/refresh-subscription"`) {
		t.Error("main.go 缺刷新路由")
	}
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
}
