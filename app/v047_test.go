package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v0.4.7：免费节点点行切换 + 连接提速 (并行准备/缓存迁 AppData/DNS 预置)

func TestOrderFreeNodesPickFirst(t *testing.T) {
	nodes := []Node{
		{IP: "219.100.37.167"}, {IP: "219.100.37.86"},
		{IP: "135.180.93.53"}, {IP: "220.109.55.183"},
	}
	// 点选排第一，其余打散不丢
	out, found := orderFreeNodes(nodes, "220.109.55.183", "")
	if !found || out[0].IP != "220.109.55.183" || len(out) != 4 {
		t.Fatalf("pick must be first: %+v found=%v", out, found)
	}
	// 没点选：上次连通排第一
	out, found = orderFreeNodes(nodes, "", "135.180.93.53")
	if !found || out[0].IP != "135.180.93.53" {
		t.Fatalf("last-good must be first: %+v", out)
	}
	// 点选优先于上次连通
	out, _ = orderFreeNodes(nodes, "219.100.37.86", "135.180.93.53")
	if out[0].IP != "219.100.37.86" {
		t.Fatalf("explicit pick must beat last-good: %+v", out)
	}
	// 点选已不在清单：found=false，顺序仍打散可用
	out, found = orderFreeNodes(nodes, "1.2.3.4", "")
	if found || len(out) != 4 {
		t.Fatalf("missing pick must report not found: found=%v len=%d", found, len(out))
	}
}

func TestConfigDNSPresetIgnoresPush(t *testing.T) {
	cfg, err := buildOpenVPNConfigDNS(sampleOvpn, true, 18081, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "pull-filter ignore \"dhcp-option DNS\"") ||
		!strings.Contains(cfg, "pull-filter ignore \"dhcp-option WINS\"") {
		t.Fatalf("preset DNS must ignore pushed dhcp-option:\n%s", cfg)
	}
	if !strings.Contains(cfg, "route-delay 0") {
		t.Fatalf("route-delay 0 missing:\n%s", cfg)
	}
	// 未预置：不忽略，宁慢勿无 DNS/泄漏
	cfg2, _ := buildOpenVPNConfigDNS(sampleOvpn, true, 18081, false)
	if strings.Contains(cfg2, "dhcp-option") {
		t.Fatalf("without preset, pushed DNS must be kept:\n%s", cfg2)
	}
}

func TestAdapterCacheInStateDirAndLegacy(t *testing.T) {
	state := t.TempDir()
	t.Setenv("LAOBING_STATE_DIR", state)
	dir := t.TempDir()
	k := &Kernel{dir: dir}
	// 新缓存写 stateDir (跨版本解压目录不丢)
	k.adapterCacheStore("LaobingHomeIP")
	if _, err := os.Stat(filepath.Join(state, "adapter-cache.txt")); err != nil {
		t.Fatalf("cache must live in stateDir: %v", err)
	}
	if !(&Kernel{dir: t.TempDir()}).adapterCacheHit("LaobingHomeIP") {
		t.Fatal("new version dir must still hit stateDir cache")
	}
	// 旧 kernels 缓存仍认 (迁移)
	k.adapterCacheInvalidate("LaobingHomeIP")
	os.WriteFile(filepath.Join(dir, "adapter-cache.txt"), []byte("LaobingHomeIP\n"), 0o600)
	if !k.adapterCacheHit("LaobingHomeIP") {
		t.Fatal("legacy kernels cache must be honored")
	}
	// DNS 预置标记
	if k.adapterDNSPresetDone("LaobingHomeIP") {
		t.Fatal("marker must start absent")
	}
	k.adapterDNSMarkDone("LaobingHomeIP")
	if !k.adapterDNSPresetDone("LaobingHomeIP") {
		t.Fatal("marker must persist")
	}
	// 网卡失效连带清 DNS 标记
	k.adapterCacheInvalidate("LaobingHomeIP")
	if k.adapterDNSPresetDone("LaobingHomeIP") {
		t.Fatal("invalidate must clear DNS marker")
	}
}

func TestFreeNodeUIPresent(t *testing.T) {
	for _, want := range []string{"connectFree", "renderFree", "probeFree",
		"/api/free-latency", "FreeIP", ".row.cur", "刷新节点"} {
		if !strings.Contains(uiHTML, want) {
			t.Fatalf("ui missing %q", want)
		}
	}
}
