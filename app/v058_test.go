package main

import (
	"os"
	"strings"
	"testing"
)

// v0.5.9 一键检验全局：不读系统代理的请求出口 + 网卡路由回读，
// 大白话判定。假全局（出口对不上/网卡没接管）不许报所有软件都走。
func TestV058CheckGlobalVerdicts(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	base := globalCheckInput{Connected: true, Mode: "server", Tun: true, ChinaDirect: true,
		StoredExit: "59.1.1.1", DirectIP: "59.1.1.1", DirectLoc: "KR",
		ProxyIP: "59.1.1.1", ProxyLoc: "KR", AdapterName: mihomoTunDevice}

	v, ok, head, detail := judgeGlobalCheck(base)
	if v != "global" || !ok || !strings.Contains(head, "所有软件都走当前节点") {
		t.Errorf("tun match must pass global: %s %v %s", v, ok, head)
	}
	if !strings.Contains(detail, "国内直连") {
		t.Error("china-direct caveat must be stated plainly")
	}

	// 出口对不上 = 有流量没走当前节点，不报假通
	bad := base
	bad.DirectIP = "114.2.2.2"
	if v, ok, _, _ := judgeGlobalCheck(bad); v != "failed" || ok {
		t.Errorf("exit mismatch must fail: %s %v", v, ok)
	}
	// 网卡没接管 = 没真生效
	bad = base
	bad.AdapterErr = "虚拟网卡不存在"
	if v, ok, _, _ := judgeGlobalCheck(bad); v != "failed" || ok {
		t.Errorf("adapter fail must fail: %s %v", v, ok)
	}
	// 系统代理模式：明说不是所有软件，给出两边出口对照
	sp := base
	sp.Tun, sp.SysProxy, sp.DirectIP, sp.AdapterName = false, true, "114.2.2.2", ""
	v, ok, head, detail = judgeGlobalCheck(sp)
	if v != "sysproxy_only" || ok || !strings.Contains(head, "只是系统代理") ||
		!strings.Contains(detail, "114.2.2.2") || !strings.Contains(detail, "59.1.1.1") {
		t.Errorf("sysproxy verdict wrong: %s %v %s / %s", v, ok, head, detail)
	}
	// 没连上 / 检验请求没通
	nc := base
	nc.Connected = false
	if v, ok, _, _ := judgeGlobalCheck(nc); v != "not_connected" || ok {
		t.Errorf("not connected verdict: %s %v", v, ok)
	}
	de := base
	de.DirectIP, de.DirectErr = "", "timeout"
	if v, ok, _, _ := judgeGlobalCheck(de); v != "failed" || ok {
		t.Errorf("direct probe fail verdict: %s %v", v, ok)
	}
	// 免费连接无 7890 代理口：与连接时出口一致 + 网卡接管即全局
	free := globalCheckInput{Connected: true, Mode: "free", Tun: true, ChinaDirect: true,
		StoredExit: "219.1.1.1", DirectIP: "219.1.1.1", DirectLoc: "JP",
		AdapterName: "LaobingHomeIP"}
	if v, ok, _, _ := judgeGlobalCheck(free); v != "global" || !ok {
		t.Errorf("free global must pass: %s %v", v, ok)
	}

	// 接线：接口注册、不读系统代理探活复用、UI 按钮+结果框+大白话提示
	main, _ := os.ReadFile("main.go")
	if !strings.Contains(string(main), `"/api/check-global", apiCheckGlobal`) {
		t.Error("main missing check-global route")
	}
	gc, _ := os.ReadFile("global_check.go")
	for _, want := range []string{"probeDirect", "probeViaProxy", "verifyTunOnce", "checkTunAdapter"} {
		if !strings.Contains(string(gc), want) {
			t.Errorf("global_check missing %q", want)
		}
	}
	ui, _ := os.ReadFile("ui.html")
	for _, want := range []string{"checkglobalbtn", "检验全局", "globalcheckres",
		"/api/check-global", "已切到全局模式，所有软件都走当前节点"} {
		if !strings.Contains(string(ui), want) {
			t.Errorf("ui missing %q", want)
		}
	}
}
