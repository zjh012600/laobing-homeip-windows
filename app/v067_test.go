package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v0.6.7 回归 (2026-12-27 20:47 反馈，Windows v0.6.6 免费连接)：
// WARP 前置已连上 (Connected to MASQUE server)，但清单四源在用户
// 网络全被拦，「免费节点清单拉取失败：Get ...」硬退出。
// 根因：Windows 清单路比安卓少三件——六源少 ghfast/http 两源、
// 无内置种子清单、无落盘缓存，且串行逐源超时、WARP 通了也不用它拉。
// 修复：六源并行竞速 + 落盘缓存 + 内置种子兜底 + 经 WARP 拉新鲜清单。

func TestV067Version(t *testing.T) {
	if version != "0.6.7" {
		t.Errorf("version=%s want 0.6.7", version)
	}
}

func TestV067SourcesAlignAndroid(t *testing.T) {
	joined := strings.Join(vpngateSources, "\n")
	for _, want := range []string{"ghfast.top", "http://www.vpngate.net"} {
		if !strings.Contains(joined, want) {
			t.Errorf("清单源缺 %s（安卓六源对齐）", want)
		}
	}
	if len(vpngateSources) != 6 {
		t.Errorf("清单源应为六源，got %d", len(vpngateSources))
	}
}

func TestV067SeedParses(t *testing.T) {
	nodes, err := parseVPNGateCSV(seedCSV)
	if err != nil || len(nodes) < 10 {
		t.Fatalf("内置种子清单解析失败 nodes=%d err=%v", len(nodes), err)
	}
	for _, n := range nodes[:5] {
		if n.IP == "" || n.OpenVPNConfigB64 == "" {
			t.Errorf("种子节点缺 IP/配置: %+v", n)
		}
	}
}

// VPNGate Message 字段裸引号不能让整表解析失败（2026-12-27 种子实测）
func TestV067ParseBareQuoteRow(t *testing.T) {
	csvText := "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		"h1,1.2.3.4,100,10,1000,Japan,JP,1,1,1,1,2weeks,DNC,We recommend using \"vpngate.dnc.ne.jp\",QUJD\n"
	nodes, err := parseVPNGateCSV(csvText)
	if err != nil || len(nodes) != 1 || nodes[0].IP != "1.2.3.4" {
		t.Fatalf("裸引号行应正常解析 nodes=%v err=%v", nodes, err)
	}
}

// 在线全失败（源全指向死地址）+ 无落盘缓存（删配置模拟首次用）
// → 必须回退内置种子，不硬报错
func TestV067FallbackToSeedFirstRun(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	old := vpngateSources
	vpngateSources = []string{"http://127.0.0.1:1/dead.csv"}
	defer func() { vpngateSources = old }()
	nodeCache, nodeCacheAt = nil, time.Time{}
	nodes, src, err := fetchNodesCtx(context.Background())
	if err != nil {
		t.Fatalf("首次用在线全失败应回退种子，不应报错: %v", err)
	}
	if len(nodes) < 10 || !strings.Contains(src, "内置清单快照") {
		t.Errorf("应回退内置种子，got %d 台 src=%s", len(nodes), src)
	}
}

// 有落盘缓存时优先用缓存（比种子新），并标年龄
func TestV067FallbackPrefersDiskCache(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LAOBING_STATE_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "nodes.csv"), []byte(seedCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	old := vpngateSources
	vpngateSources = []string{"http://127.0.0.1:1/dead.csv"}
	defer func() { vpngateSources = old }()
	nodeCache, nodeCacheAt = nil, time.Time{}
	nodes, src, err := fetchNodesCtx(context.Background())
	if err != nil || len(nodes) < 10 {
		t.Fatalf("应回退落盘缓存 nodes=%d err=%v", len(nodes), err)
	}
	if !strings.Contains(src, "本地缓存清单") {
		t.Errorf("应优先本地缓存，src=%s", src)
	}
}

// 竞速：慢源不堵快源，先成功者胜；成功后落盘缓存
func TestV067RaceFastSourceWinsAndSavesCache(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LAOBING_STATE_DIR", dir)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		w.Write([]byte(seedCSV))
	}))
	defer slow.Close()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(seedCSV))
	}))
	defer fast.Close()
	old := vpngateSources
	vpngateSources = []string{slow.URL, fast.URL}
	defer func() { vpngateSources = old }()
	nodeCache, nodeCacheAt = nil, time.Time{}
	start := time.Now()
	nodes, src, err := fetchNodesCtx(context.Background())
	if err != nil || len(nodes) < 10 {
		t.Fatalf("竞速拉取失败 nodes=%d err=%v", len(nodes), err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("慢源堵住了快源，耗时 %v", time.Since(start))
	}
	if src != fast.URL {
		t.Errorf("应快源胜出，src=%s", src)
	}
	if _, err := os.Stat(filepath.Join(dir, "nodes.csv")); err != nil {
		t.Errorf("拉到清单应落盘缓存: %v", err)
	}
}
