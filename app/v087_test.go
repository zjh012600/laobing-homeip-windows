package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// 2026-12-30 16:46 切换提速真机：总耗时 72 秒，9 秒空档在
// StopAll 串行清残留，6 秒重拉清单重启 WARP，32 秒直连两次
// 15 秒全灭。优化：WARP 先行、直连一次 8 秒、切换复用清单
// 与已通 WARP、快速停旧连接。
func TestV087SwitchWarpFirstDirectOnce(t *testing.T) {
	plan := freeSwitchPlanPort("121.157.121.121", "219.100.37.167", true, 995)
	want := []freePhase{{true, "121.157.121.121"}, {true, "121.157.121.121"}, {false, "121.157.121.121"}, {true, "219.100.37.167"}, {false, "219.100.37.167"}}
	if len(plan) != len(want) {
		t.Fatalf("切换计划长度 %d want %d: %+v", len(plan), len(want), plan)
	}
	directPick := 0
	for i := range want {
		if plan[i] != want[i] {
			t.Fatalf("切换计划[%d]=%+v want %+v", i, plan[i], want[i])
		}
		if !plan[i].warp && plan[i].onlyIP == "121.157.121.121" {
			directPick++
		}
	}
	if directPick != 1 {
		t.Fatalf("点选台直连应只试一次，实际 %d 次", directPick)
	}
	attempting := "Attempting to establish TCP connection with [AF_INET]121.157.121.121:995"
	if w := ovpnNoProgressWindowFor(attempting, true); w != 8*time.Second {
		t.Fatalf("直连判死窗=%v want 8s", w)
	}
}

func TestV087SwitchReuseCacheAndWarp(t *testing.T) {
	oldCache, oldAt, oldSrc := nodeCache, nodeCacheAt, nodeCacheSrc
	defer func() { nodeCache, nodeCacheAt, nodeCacheSrc = oldCache, oldAt, oldSrc }()
	nodeCache = []Node{{IP: "121.157.121.121", Port: 995}, {IP: "219.100.37.167", Port: 443}}
	nodeCacheAt = time.Now().Add(-time.Hour) // 过 10 分钟缓存期，切换仍复用
	nodeCacheSrc = "test"
	nodes, src, ok := cachedFreeNodesForSwitch("121.157.121.121", "219.100.37.167")
	if !ok || len(nodes) != 2 || !strings.Contains(src, "切换复用") {
		t.Fatalf("切换应复用现有清单: ok=%v nodes=%d src=%q", ok, len(nodes), src)
	}
	nodes[0].IP = "mutated"
	if nodeCache[0].IP == "mutated" {
		t.Fatal("复用清单应返回副本，排序不污染缓存")
	}
	if _, _, ok := cachedFreeNodesForSwitch("1.2.3.4", "219.100.37.167"); ok {
		t.Fatal("点选台不在清单时不应复用")
	}
	// 接线：快速停旧连接、WARP 复用、清单复用必须在代码里
	main, _ := os.ReadFile("main.go")
	for _, want := range []string{"kernel.StopForFreeSwitch()", "cachedFreeNodesForSwitch(freePick, prevFreeIP)", "freeSwitching"} {
		if !strings.Contains(string(main), want) {
			t.Fatalf("main.go 缺提速接线 %q", want)
		}
	}
	kern, _ := os.ReadFile("kernel.go")
	for _, want := range []string{"func (k *Kernel) warpReusable()", "func (k *Kernel) StopForFreeSwitch()", "WARP 前置复用已通的"} {
		if !strings.Contains(string(kern), want) {
			t.Fatalf("kernel.go 缺提速接线 %q", want)
		}
	}
	// StopForFreeSwitch 不许停 usque、不许清残留枚举（9 秒空档主因）
	i := strings.Index(string(kern), "func (k *Kernel) StopForFreeSwitch()")
	j := strings.Index(string(kern)[i:], "\n}\n")
	body := string(kern)[i : i+j]
	if strings.Contains(body, `stop("usque")`) || strings.Contains(body, "cleanupResidualKernels") {
		t.Fatalf("快速停旧连接不应停 WARP/清残留:\n%s", body)
	}
}
