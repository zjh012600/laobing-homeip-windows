package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// 2026-12-30 16:55 真机：断开直选韩国 995，WARP 8 秒超时后
// 自动换日本，总 39 秒。非 443 经 WARP 时通时不通：点选台
// WARP 给两次机会；列表预探活对齐安卓（✓可达标注）；直选
// 复用新鲜清单不重拉。
func TestV088PickWarpRetryAndFreshCache(t *testing.T) {
	// 直选：WARP 两次→直连一次→整轮
	plan := freeSwitchPlanPort("112.162.104.77", "", true, 995)
	warpPick := 0
	for _, ph := range plan {
		if ph.warp && ph.onlyIP == "112.162.104.77" {
			warpPick++
		}
	}
	if warpPick != 2 {
		t.Fatalf("点选台 WARP 应两次机会，实际 %d: %+v", warpPick, plan)
	}
	// 切换：点选 WARP 两次，恢复原节点兜底不变
	plan = freeSwitchPlanPort("112.162.104.77", "219.100.37.167", true, 995)
	if plan[len(plan)-2] != (freePhase{true, "219.100.37.167"}) {
		t.Fatalf("切换恢复兜底应保留: %+v", plan)
	}
	// 新鲜清单复用：10 分钟内且点选台在内
	oldCache, oldAt, oldSrc := nodeCache, nodeCacheAt, nodeCacheSrc
	defer func() { nodeCache, nodeCacheAt, nodeCacheSrc = oldCache, oldAt, oldSrc }()
	nodeCache = []Node{{IP: "112.162.104.77", Port: 995}}
	nodeCacheAt = time.Now().Add(-2 * time.Minute)
	nodeCacheSrc = "test"
	nodes, src, ok := cachedFreeNodesFresh("112.162.104.77")
	if !ok || len(nodes) != 1 || !strings.Contains(src, "复用新鲜清单") {
		t.Fatalf("新鲜清单应复用: ok=%v src=%q", ok, src)
	}
	nodeCacheAt = time.Now().Add(-11 * time.Minute)
	if _, _, ok := cachedFreeNodesFresh("112.162.104.77"); ok {
		t.Fatal("过期清单不应直选复用")
	}
	nodeCacheAt = time.Now()
	if _, _, ok := cachedFreeNodesFresh("1.2.3.4"); ok {
		t.Fatal("点选台不在清单不应复用")
	}
}

func TestV088PreProbeWiring(t *testing.T) {
	main, _ := os.ReadFile("main.go")
	for _, want := range []string{"probeFreeNodeViaWarp", "kernel.warpReusable()", "cachedFreeNodesFresh(freePick)", "给第二次机会重试", "整轮不试第三次"} {
		if !strings.Contains(string(main), want) {
			t.Fatalf("main.go 缺接线 %q", want)
		}
	}
	ui, _ := os.ReadFile("ui.html")
	for _, want := range []string{"✓可达", "不可达", "未测", "预探活"} {
		if !strings.Contains(string(ui), want) {
			t.Fatalf("ui.html 缺预探活标注 %q", want)
		}
	}
	if got := freeNodePort(Node{IP: "1.2.3.4", Port: 995}); got != 995 {
		t.Fatalf("freeNodePort=%d want 995", got)
	}
}
