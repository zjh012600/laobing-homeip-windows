package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// 2026-12-30 切换真机：点选韩国台失败后恢复原日本台，WARP 本地口
// 已 refused——阶段间停了 usque，且 stopProcess 删 done 记录使
// exited() 恒 false，恢复阶段的重新拉起判断永远不触发。
func TestV086SwitchKeepsWarpAlive(t *testing.T) {
	plan := freeSwitchPlanPort("112.162.104.77", "219.100.37.167", true, 995)
	// 点选 WARP 阶段（下标0）之后还有恢复 WARP 阶段，必须保活不停
	if !laterPhaseNeedsWarp(plan, 0) {
		t.Fatalf("点选 WARP 阶段后应判定后面还要 WARP: %+v", plan)
	}
	if laterPhaseNeedsWarp(plan, 3) || laterPhaseNeedsWarp(plan, 4) {
		t.Fatalf("恢复 WARP 之后不应再要 WARP: %+v", plan)
	}
	// 恢复原节点优先走原成功路径 WARP+443，再直连
	if plan[3] != (freePhase{true, "219.100.37.167"}) || plan[4] != (freePhase{false, "219.100.37.167"}) {
		t.Fatalf("恢复应 WARP 先行: %+v", plan)
	}
	// 普通两阶段：WARP 阶段后无 WARP 阶段，可以停
	if laterPhaseNeedsWarp([]freePhase{{true, ""}, {false, ""}}, 0) {
		t.Fatal("普通计划 WARP 阶段后不应保活")
	}
	// 接线：保活判断与 running 判活必须在 main.go
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"laterPhaseNeedsWarp(phases, phaseIdx)", `!kernel.running("usque")`, "WARP 保持不关"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("main.go 缺接线 %q", want)
		}
	}
	if strings.Contains(string(b), `kernel.exited("usque")`) {
		t.Fatal("main.go 不应再用 exited 判 WARP 存活（停过恒 false）")
	}
}

// 直连 8 秒快速判死（15 秒耐心窗已作废，16:46 真机白耗 32 秒）
// + 死因分层（TCP 无回复 vs TLS 握手）。
func TestV086PatientDirectWait(t *testing.T) {
	attempting := "Attempting to establish TCP connection with [AF_INET]112.162.104.77:995"
	if w := ovpnNoProgressWindowFor(attempting, true); w != 8*time.Second {
		t.Fatalf("点选直连判死窗=%v want 8s", w)
	}
	if w := ovpnNoProgressWindowFor(attempting, false); w != 8*time.Second {
		t.Fatalf("自动选台窗=%v want 8s", w)
	}
	if r := ovpnStuckReason(attempting, 8*time.Second); !strings.Contains(r, "TCP 连不上") {
		t.Fatalf("死因应区分 TCP 无回复: %s", r)
	}
	est := attempting + "\nTCP connection established with [AF_INET]112.162.104.77:995"
	if r := ovpnStuckReason(est, 8*time.Second); !strings.Contains(r, "TLS 握手") {
		t.Fatalf("死因应区分握手层: %s", r)
	}
}
