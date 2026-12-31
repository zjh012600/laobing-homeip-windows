package main

// v0.6.20-beta (2026-12-30 真机截图)：免费连接点切换无反应、
// 断开后选韩国却连上日本。根因：列表混排 UDP 节点，试连只试
// TCP，点选 UDP 台静默跳过从自动候选跑起；已连时顶部状态盖住
// 正在切换；切换失败不恢复原节点也不提示。修复：列表只给 TCP
// 台、点选立即反馈、切换只试点选→原节点、失败/换台明说。

import (
	"os"
	"strings"
	"testing"
)

func TestFreePickIsFirstAndTCPOnlyList(t *testing.T) {
	nodes := []Node{
		{IP: "219.100.37.52", CountryShort: "JP", Port: 443, ProtoTCP: true, Score: 2590007},
		{IP: "121.139.53.139", CountryShort: "KR", Port: 1194, ProtoTCP: false, Score: 1495745},
		{IP: "126.235.87.202", CountryShort: "JP", Port: 443, ProtoTCP: true, Score: 1497324},
	}
	// 列表只给能连的 TCP 台，UDP 韩国台不再混排误导点选
	tcp := tcpFreeNodes(nodes)
	if len(tcp) != 2 {
		t.Fatalf("TCP 过滤后应剩 2 台，实际 %d", len(tcp))
	}
	for _, n := range tcp {
		if !n.ProtoTCP {
			t.Fatalf("列表里混入 UDP 台 %s", n.IP)
		}
	}
	// 点选 TCP 台排第一试，不被评分/443 排序挤掉
	out, found := orderFreeNodes(nodes, "126.235.87.202", "219.100.37.52")
	if !found || out[0].IP != "126.235.87.202" {
		t.Fatalf("点选台应排第一: found=%v first=%v", found, out[0].IP)
	}
	// 点选 UDP 台 / 已下线台：问题明说，不静默
	if prob := freePickProblem(nodes, "121.139.53.139"); !strings.Contains(prob, "UDP") {
		t.Fatalf("UDP 点选应明说原因: %q", prob)
	}
	if prob := freePickProblem(nodes, "1.2.3.4"); !strings.Contains(prob, "不在最新清单") {
		t.Fatalf("下线点选应明说原因: %q", prob)
	}
	if prob := freePickProblem(nodes, "219.100.37.52"); prob != "" {
		t.Fatalf("TCP 点选不应报问题: %q", prob)
	}
}

func TestFreeSwitchPlanRestoresPrev(t *testing.T) {
	// 切换：点选(WARP→直连) → 原节点(WARP→直连)，不随机换台
	plan := freeSwitchPlan("121.139.53.139", "219.100.37.52", true)
	want := []freePhase{{true, "121.139.53.139"}, {true, "121.139.53.139"}, {false, "121.139.53.139"},
		{true, "219.100.37.52"}, {false, "219.100.37.52"}}
	if len(plan) != len(want) {
		t.Fatalf("切换计划应 5 阶段（点选 WARP 两次机会）: %v", plan)
	}
	for i := range want {
		if plan[i] != want[i] {
			t.Fatalf("阶段 %d 应 %v 实际 %v", i, want[i], plan[i])
		}
	}
	// WARP 没通：点选直连 → 原节点直连
	plan = freeSwitchPlan("121.139.53.139", "219.100.37.52", false)
	if len(plan) != 2 || plan[0].onlyIP != "121.139.53.139" || plan[1].onlyIP != "219.100.37.52" {
		t.Fatalf("无 WARP 切换计划不对: %v", plan)
	}
	// 未连接点选：点选台 WARP 两次→直连一次→整轮自动换台
	plan = freeSwitchPlan("121.139.53.139", "", true)
	wantPick := []freePhase{{true, "121.139.53.139"}, {true, "121.139.53.139"}, {false, "121.139.53.139"}, {true, ""}, {false, ""}}
	if len(plan) != len(wantPick) {
		t.Fatalf("未连接点选计划不对: %v", plan)
	}
	for i := range wantPick {
		if plan[i] != wantPick[i] {
			t.Fatalf("直选阶段 %d 应 %v 实际 %v", i, wantPick[i], plan[i])
		}
	}
	// 点的正是当前台：不算切换
	plan = freeSwitchPlan("219.100.37.52", "219.100.37.52", true)
	if len(plan) != 2 || plan[0].onlyIP != "" {
		t.Fatalf("点当前台不应进切换计划: %v", plan)
	}
}

func TestFreeSwitchFailureMessages(t *testing.T) {
	stage := freeRestoreStage("🇰🇷KR 121.139.53.139", "🇯🇵JP 219.100.37.52", "219.100.37.238", "WARP前置")
	for _, want := range []string{"你点选的", "没连上", "已恢复原来节点", "219.100.37.238"} {
		if !strings.Contains(stage, want) {
			t.Fatalf("恢复文案缺 %q: %s", want, stage)
		}
	}
	stage = freeAutoSwapStage("🇰🇷KR 121.139.53.139", "🇯🇵JP 219.100.37.52", "219.100.37.238", "直连")
	for _, want := range []string{"已连上", "你点选的", "没连上", "自动换的这台"} {
		if !strings.Contains(stage, want) {
			t.Fatalf("换台文案缺 %q: %s", want, stage)
		}
	}
}

func TestFreeSwitchImmediateFeedbackWiring(t *testing.T) {
	ui, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"switchLabel", "正在切换到", "正在连接中，等它连完或点取消再切换",
		"连不上恢复原来节点"} {
		if !strings.Contains(string(ui), want) {
			t.Fatalf("ui.html 缺立即反馈接线 %q", want)
		}
	}
	main, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"正在切换到你点选的节点", "freeSwitchPlanPort(freePick, prevFreeIP",
		"freePickProblem(nodes, freePick)", "tcpFreeNodes(nodes)", "已恢复原来节点"} {
		if !strings.Contains(string(main), want) {
			t.Fatalf("main.go 缺切换修复接线 %q", want)
		}
	}
}
