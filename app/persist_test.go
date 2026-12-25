package main

import (
	"os"
	"strings"
	"testing"
)

func TestPersistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LAOBING_STATE_DIR", dir)
	// 模拟配对后落盘
	st = &State{Opts: Options{SysProxy: true, ChinaDirect: true, KillSwitch: false}, Tab: "server"}
	proxies := parseSubscription("vless://11111111-2222-3333-4444-555555555555@example.com:21001?type=tcp&security=reality&pbk=abc&sid=ab&sni=www.microsoft.com#VLESS")
	upsertServer("example.com:8443", "https://example.com:8443/s/secret-token", proxies)
	upsertServer("other.example.com", "https://other.example.com/s/tok2", proxies)
	// 切回第一台
	st.mu.Lock()
	st.Active = 0
	st.Proxies, st.SubURL = st.Servers[0].Proxies, st.Servers[0].SubURL
	st.Selected = "VLESS"
	st.mu.Unlock()
	saveState()

	raw, err := os.ReadFile(statePath())
	if err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	if !strings.HasPrefix(string(raw), "DPAPI1:") && !strings.HasPrefix(string(raw), "PLAIN1:") {
		t.Fatalf("state file not protected format")
	}

	// 模拟关网页/重启：清空内存后恢复
	st = &State{Tab: "free"}
	loadState()
	if len(st.Servers) != 2 || st.Active != 0 {
		t.Fatalf("servers not restored: %+v active=%d", len(st.Servers), st.Active)
	}
	if len(st.Proxies) != 1 || st.Proxies[0].Name != "VLESS" {
		t.Fatalf("nodes not restored: %+v", st.Proxies)
	}
	if st.SubURL != "https://example.com:8443/s/secret-token" {
		t.Fatalf("sub url not restored")
	}
	if st.Tab != "server" || st.Selected != "VLESS" || !st.Opts.SysProxy || st.Opts.KillSwitch {
		t.Fatalf("prefs not restored: tab=%s sel=%s opts=%+v", st.Tab, st.Selected, st.Opts)
	}
}

// v0.3.4 分组：导入自成一组、同名不挤掉、配对与导入分开、改名刷新不覆盖
func TestGroups(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LAOBING_STATE_DIR", dir)
	st = &State{Tab: "server", GroupFilter: "all"}
	ps := []Proxy{{Name: "节点A", Type: "ss", Server: "a.example.com", Port: 8388}}
	upsertGroup("bigkr.example.com", "panel", "bigkr.example.com", "https://bigkr.example.com/s/tok-panel-123456", ps)
	upsertGroup("我的机场", "import", "sub1.example.com", "https://sub1.example.com/sub?token=1", ps)
	upsertGroup("我的机场", "import", "sub2.example.com", "https://sub2.example.com/sub?token=2", ps)
	upsertGroup("导入的节点", "import", "", "", ps)
	upsertGroup("导入的节点", "import", "", "", ps)
	if len(st.Servers) != 5 {
		t.Fatalf("groups=%d want 5 (同名导入不许互相覆盖)", len(st.Servers))
	}
	if st.Servers[0].kind() != "panel" || st.Servers[1].kind() != "import" {
		t.Fatalf("kind split wrong: %+v", st.Servers)
	}
	if st.Servers[2].displayName() != "我的机场 (2)" || st.Servers[4].displayName() != "导入的节点 (2)" {
		t.Fatalf("unique names wrong: %s / %s", st.Servers[2].displayName(), st.Servers[4].displayName())
	}
	// 同一条订阅再导入 = 刷新该组，不新建
	upsertGroup("我的机场", "import", "sub1.example.com", "https://sub1.example.com/sub?token=1",
		[]Proxy{{Name: "新节点", Type: "ss", Server: "b.example.com", Port: 8388}})
	if len(st.Servers) != 5 || st.Servers[1].Proxies[0].Name != "新节点" {
		t.Fatalf("same subscription should refresh in place")
	}
	// 改名后刷新不覆盖
	id := st.Servers[1].ID
	if !renameGroup(id, "香港机场") {
		t.Fatal("rename failed")
	}
	upsertGroup("我的机场", "import", "sub1.example.com", "https://sub1.example.com/sub?token=1", ps)
	if st.Servers[1].displayName() != "香港机场" {
		t.Fatalf("renamed group overwritten: %s", st.Servers[1].displayName())
	}
	// 筛选范围：所有=全部组节点，单组=只该组
	st.mu.Lock()
	all := scopedNodesLocked("all")
	one := scopedNodesLocked(id)
	st.mu.Unlock()
	if len(all) != 5 || len(one) != 1 {
		t.Fatalf("scope all=%d one=%d", len(all), len(one))
	}
	// 落盘恢复：分组/筛选/改名都在
	st.mu.Lock()
	st.GroupFilter = id
	st.mu.Unlock()
	saveState()
	st = &State{Tab: "free"}
	loadState()
	if len(st.Servers) != 5 || st.GroupFilter != id || st.Servers[1].displayName() != "香港机场" {
		t.Fatalf("restore groups=%d filter=%s name=%s", len(st.Servers), st.GroupFilter, st.Servers[1].displayName())
	}
}

// 旧状态 (无 ID/Name/Kind) 迁移：面板短链归配对，其余归导入
func TestGroupMigration(t *testing.T) {
	st = &State{Servers: []SavedServer{
		{Domain: "bigkr.example.com", SubURL: "https://bigkr.example.com/s/tok-panel-123456"},
		{Domain: "sub.example.com", SubURL: "https://sub.example.com/sub?token=1"},
		{Domain: "导入的节点"},
	}}
	st.mu.Lock()
	normalizeGroupsLocked()
	st.mu.Unlock()
	if st.Servers[0].kind() != "panel" || st.Servers[1].kind() != "import" || st.Servers[2].kind() != "import" {
		t.Fatalf("migration kind wrong")
	}
	for _, g := range st.Servers {
		if g.ID == "" || g.displayName() == "" {
			t.Fatalf("migration missing id/name: %+v", g)
		}
	}
}
