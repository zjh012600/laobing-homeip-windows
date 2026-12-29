package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// 单条删除 (v0.6.15)：克隆行真删除、订阅行本机隐藏（墓碑），
// 更新订阅都不回来，恢复入口能找回，重启持久化，连接中拦下。

func deleteTestSetup(t *testing.T) {
	t.Helper()
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	st = &State{Tab: "server", GroupFilter: "all", Servers: []SavedServer{{
		ID: "gdel", Name: "测试组", Kind: "panel",
		SubURL: "https://panel.example/s/testtoken1234567",
		Proxies: []Proxy{
			{Name: "VMess WS-家宽", Type: "vmess", Server: "1.2.3.4", Port: 2086,
				UUID: "u-1", Network: "ws", Path: "/vmess"},
			{Name: "VMess WS-家宽 · 优选 lb1", Type: "vmess", Server: "lb1.nishuonishuo.ccwu.cc",
				Port: 2086, UUID: "u-1", Network: "ws", Path: "/vmess", Host: "cf.example.com"},
			{Name: "VMess WS-家宽 · 优选 lb3", Type: "vmess", Server: "lb3.nishuonishuo.ccwu.cc",
				Port: 2086, UUID: "u-1", Network: "ws", Path: "/vmess", Host: "cf.example.com", Cloned: true},
		}}}}
	st.Proxies = st.Servers[0].Proxies
}

func callDeleteAPI(t *testing.T, p Proxy) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"GroupID": "gdel", "Name": p.Name,
		"Type": p.Type, "Server": p.Server, "Port": p.Port})
	req := httptest.NewRequest("POST", "/api/delete-node", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	apiDeleteNode(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是 JSON: %s", rec.Body.String())
	}
	return out
}

func callRestoreAPI(t *testing.T, key string) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"GroupID": "gdel", "Key": key})
	req := httptest.NewRequest("POST", "/api/restore-nodes", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	apiRestoreNodes(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是 JSON: %s", rec.Body.String())
	}
	return out
}

func visibleNames() []string {
	names := []string{}
	for _, px := range st.Servers[0].visibleProxies() {
		names = append(names, px.Name)
	}
	return names
}

func refreshWithSub(t *testing.T) (int, int) {
	t.Helper()
	// 订阅原样带回直连 + 面板优选 lb1（不含本地克隆 lb3）
	old, newCount, ok := refreshGroupInPlace("gdel", importResult{Kind: "panel",
		Domain: "panel.example", Stored: "https://panel.example/s/testtoken1234567",
		Proxies: []Proxy{
			{Name: "VMess WS-家宽", Type: "vmess", Server: "1.2.3.4", Port: 2086,
				UUID: "u-1", Network: "ws", Path: "/vmess"},
			{Name: "VMess WS-家宽 · 优选 lb1", Type: "vmess", Server: "lb1.nishuonishuo.ccwu.cc",
				Port: 2086, UUID: "u-1", Network: "ws", Path: "/vmess", Host: "cf.example.com"},
		}})
	if !ok {
		t.Fatal("refreshGroupInPlace 失败")
	}
	return old, newCount
}

func TestDeleteClonedRowGoneAfterRefresh(t *testing.T) {
	deleteTestSetup(t)
	clone := st.Servers[0].Proxies[2]
	out := callDeleteAPI(t, clone)
	if out["ok"] != true || out["cloned"] != true {
		t.Fatalf("删克隆行应成功且标 cloned: %v", out)
	}
	if len(st.Servers[0].Proxies) != 2 || len(st.Servers[0].Deleted) != 0 {
		t.Fatalf("克隆行应真删除不留墓碑: proxies=%d deleted=%v",
			len(st.Servers[0].Proxies), st.Servers[0].Deleted)
	}
	old, newCount := refreshWithSub(t)
	if old != 2 || newCount != 2 {
		t.Fatalf("更新计数应跟显示数 2→2，got %d→%d", old, newCount)
	}
	for _, n := range visibleNames() {
		if strings.Contains(n, "lb3") {
			t.Fatalf("删掉的克隆行更新订阅回来了: %v", visibleNames())
		}
	}
}

func TestDeleteSubscriptionRowHiddenAfterRefreshAndRestore(t *testing.T) {
	deleteTestSetup(t)
	sub := st.Servers[0].Proxies[1] // 面板优选 lb1
	out := callDeleteAPI(t, sub)
	if out["ok"] != true || out["cloned"] != false {
		t.Fatalf("删订阅行应成功且非 cloned: %v", out)
	}
	if got := visibleNames(); len(got) != 2 {
		t.Fatalf("删后应剩 2 条可见: %v", got)
	}
	st.mu.Lock()
	payload := groupsPayload()
	st.mu.Unlock()
	if payload[0]["count"] != 2 || payload[0]["deleted_count"] != 1 {
		t.Fatalf("组头条数/已删条数不对: count=%v deleted=%v",
			payload[0]["count"], payload[0]["deleted_count"])
	}
	// 一键测速/连最快范围不含已删
	st.mu.Lock()
	scope := scopedNodesLocked("all")
	st.mu.Unlock()
	if len(scope) != 2 {
		t.Fatalf("测速/一键范围应跳过已删，got %d 条", len(scope))
	}
	// 更新订阅：同标识不复活，计数跟显示数
	old, newCount := refreshWithSub(t)
	if old != 2 || newCount != 2 {
		t.Fatalf("更新计数应 2→2（已删不算回来），got %d→%d", old, newCount)
	}
	for _, n := range visibleNames() {
		if strings.Contains(n, "lb1") {
			t.Fatalf("删掉的订阅行更新后复活了: %v", visibleNames())
		}
	}
	// 逐条恢复：立刻回来
	key := nodeTombstoneKey(sub)
	out = callRestoreAPI(t, key)
	if out["ok"] != true || out["restored"].(float64) != 1 || len(visibleNames()) != 3 {
		t.Fatalf("逐条恢复应回来 1 条: %v visible=%v", out, visibleNames())
	}
	// 再删、恢复全部
	callDeleteAPI(t, sub)
	out = callRestoreAPI(t, "")
	if out["ok"] != true || out["restored"].(float64) != 1 || len(visibleNames()) != 3 ||
		len(st.Servers[0].Deleted) != 0 {
		t.Fatalf("恢复全部不对: %v visible=%v", out, visibleNames())
	}
}

func TestDeletePersistsAcrossRestartAndReimport(t *testing.T) {
	deleteTestSetup(t)
	callDeleteAPI(t, st.Servers[0].Proxies[1]) // 订阅 lb1 隐藏
	callDeleteAPI(t, st.Servers[0].Proxies[2]) // 克隆 lb3 真删
	// 重启恢复
	st = &State{Tab: "free"}
	loadState()
	if len(st.Servers) != 1 || len(visibleNames()) != 1 ||
		len(st.Servers[0].Deleted) != 1 {
		t.Fatalf("重启后删除状态丢了: visible=%v deleted=%v",
			visibleNames(), st.Servers[0].Deleted)
	}
	// 重新粘同一订阅链接（upsert 同组）也不复活、克隆不回来
	upsertGroup("测试组", "panel", "panel.example",
		"https://panel.example/s/testtoken1234567", []Proxy{
			{Name: "VMess WS-家宽", Type: "vmess", Server: "1.2.3.4", Port: 2086,
				UUID: "u-1", Network: "ws", Path: "/vmess"},
			{Name: "VMess WS-家宽 · 优选 lb1", Type: "vmess", Server: "lb1.nishuonishuo.ccwu.cc",
				Port: 2086, UUID: "u-1", Network: "ws", Path: "/vmess", Host: "cf.example.com"},
		})
	if got := visibleNames(); len(got) != 1 || got[0] != "VMess WS-家宽" {
		t.Fatalf("重新导入后已删节点复活了: %v", got)
	}
}

func TestDeleteConnectedNodeBlocked(t *testing.T) {
	deleteTestSetup(t)
	st.Connected, st.Mode = true, "server"
	st.Selected, st.SelectedGroup = "VMess WS-家宽 · 优选 lb1", "gdel"
	out := callDeleteAPI(t, st.Servers[0].Proxies[1])
	if out["ok"] != false || !strings.Contains(out["error"].(string), "先断开连接再删除") {
		t.Fatalf("连接中删除应拦下明说: %v", out)
	}
	if len(visibleNames()) != 3 {
		t.Fatalf("拦下后节点应还在: %v", visibleNames())
	}
	// 断开后可删
	st.Connected, st.Mode = false, ""
	out = callDeleteAPI(t, st.Servers[0].Proxies[1])
	if out["ok"] != true || len(visibleNames()) != 2 {
		t.Fatalf("断开后应可删: %v", out)
	}
}

func TestDeleteNodeUIWording(t *testing.T) {
	for _, want := range []string{
		`onclick="event.stopPropagation();deleteNodeUI(event,`,
		"function deleteNodeUI(ev,gid,i){ev.preventDefault();ev.stopPropagation()",
		"只在本机删除，面板/订阅里还在",
		"恢复已删除节点",
		"恢复全部",
		"/api/delete-node",
		"/api/restore-nodes",
		"先断开连接再删除",
	} {
		if !strings.Contains(uiHTML, want) {
			t.Errorf("ui 缺 %q", want)
		}
	}
	for _, bad := range []string{"Host", "SNI", "令牌", "墓碑"} {
		if strings.Contains(uiHTML, bad) {
			t.Errorf("界面不许出现 %q", bad)
		}
	}
}
