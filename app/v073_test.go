package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// v0.6.13 更新订阅计数回归 (2026-12-28 真机)：组里 6 条订阅节点
// +1 条克隆节点共 7 条，更新订阅后克隆保留、总数仍 7，但 toast
// 显示「7 → 6」，因为 Count 只数了订阅节点。Count 必须报合并后
// 总数（含保留的克隆），与组头显示的节点数一致。
func TestV073RefreshCountIncludesCloned(t *testing.T) {
	if compareVersions(version, "0.6.13") < 0 {
		t.Errorf("version=%s want >=0.6.13", version)
	}
	body := "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#n1\n" +
		"vless://22222222-2222-2222-2222-222222222222@b.example:443?security=tls#n2\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()
	st.mu.Lock()
	st.Servers = []SavedServer{
		{ID: "gc", Name: "订阅组", Kind: "panel", SubURL: srv.URL + "/sub",
			Proxies: []Proxy{
				{Name: "n1"}, {Name: "n2"},
				{Name: "n2 · 优选 lb1", Cloned: true},
			}},
	}
	st.Active, st.Connected, st.Mode = 0, false, ""
	st.mu.Unlock()

	r := refreshOneGroup("gc")
	if !r.OK || r.OldCount != 3 || r.Count != 3 {
		t.Fatalf("更新应报 3 -> 3（含克隆），got %+v", r)
	}
	st.mu.Lock()
	g := st.Servers[0]
	st.mu.Unlock()
	if len(g.Proxies) != 3 {
		t.Fatalf("合并后应 3 条，got %d %+v", len(g.Proxies), g.Proxies)
	}
	found := false
	for _, px := range g.Proxies {
		if px.Cloned && px.Name == "n2 · 优选 lb1" {
			found = true
		}
	}
	if !found {
		t.Errorf("克隆节点应保留，got %+v", g.Proxies)
	}
}
