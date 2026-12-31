package main

// v0.6.16 连接保活：连败判定/换节点候选/代次取消/内核退出区分。
// 背景：状态只在连接成功那刻写一次，存续期掉线界面永远已连接（假连接）。

import (
	"context"
	"strings"
	"testing"
)

func TestHealthTrackerFailLimit(t *testing.T) {
	tr := healthTracker{}
	if tr.record(false, false) {
		t.Fatal("第一次探活失败不该判定掉线")
	}
	if tr.record(true, false) {
		t.Fatal("探活成功不该判定掉线")
	}
	if tr.record(false, false) {
		t.Fatal("成功清零后第一次失败不该判定掉线")
	}
	if !tr.record(false, false) {
		t.Fatal("连败 2 次必须判定掉线")
	}
}

func TestHealthTrackerKernelExitedImmediate(t *testing.T) {
	tr := healthTracker{}
	if !tr.record(false, true) {
		t.Fatal("内核进程已退出是确证，应立即判定掉线不等第二次")
	}
}

func TestReconnectCandidatesSameExitTypeFirst(t *testing.T) {
	g := SavedServer{ID: "g1", Kind: "panel", Proxies: []Proxy{
		{Name: "云上老兵-Hysteria2-直连极速", Type: "hysteria2"},
		{Name: "云上老兵-VMess WS-家宽", Type: "vmess"},
		{Name: "云上老兵-VLESS HTTPUpgrade-直连极速", Type: "vless", HttpUpgrade: true},
		{Name: "云上老兵-TUIC5-家宽", Type: "tuic"},
	}}
	got := reconnectCandidates(g, "云上老兵-Hysteria2-直连极速")
	if len(got) != 2 {
		t.Fatalf("换节点最多 2 条，得到 %d", len(got))
	}
	if got[0].Name != "云上老兵-VLESS HTTPUpgrade-直连极速" {
		t.Fatalf("同为直连出口的应排第一，得到 %s", got[0].Name)
	}
	// 家宽原节点：家宽候选排前
	got = reconnectCandidates(g, "云上老兵-VMess WS-家宽")
	if got[0].Name != "云上老兵-TUIC5-家宽" {
		t.Fatalf("同为家宽出口的应排第一，得到 %s", got[0].Name)
	}
	for _, px := range got {
		if px.Name == "云上老兵-VMess WS-家宽" {
			t.Fatal("候选不能含原节点本身")
		}
	}
}

func TestKeepaliveGenerationCancel(t *testing.T) {
	stopKeepalive()
	keepalive.mu.Lock()
	gen := keepalive.gen
	keepalive.mu.Unlock()
	if !keepaliveCurrent(gen) {
		t.Fatal("当前代次应有效")
	}
	stopKeepalive() // 手动断开/切换
	if keepaliveCurrent(gen) {
		t.Fatal("stopKeepalive 后旧代次必须作废，在途探活/重连不能再改状态")
	}
}

func TestProbeKeepaliveKernelExitedDistinguished(t *testing.T) {
	kernel.mu.Lock()
	old, had := kernel.done["mihomo"]
	ch := make(chan struct{})
	close(ch)
	kernel.done["mihomo"] = ch
	kernel.mu.Unlock()
	defer func() {
		kernel.mu.Lock()
		if had {
			kernel.done["mihomo"] = old
		} else {
			delete(kernel.done, "mihomo")
		}
		kernel.mu.Unlock()
	}()
	_, exited, err := probeKeepaliveOnce(context.Background())
	if err == nil || !exited {
		t.Fatalf("内核已退出应单独判定，exited=%v err=%v", exited, err)
	}
	if !strings.Contains(err.Error(), "内核进程已退出") {
		t.Fatalf("错误文案要区分内核退出：%v", err)
	}
}

func TestKeepaliveVersionAndUI(t *testing.T) {
	if version != "0.6.20" {
		t.Fatalf("version=%s", version)
	}
	for _, want := range []string{"已掉线，正在自动重连", "已掉线，自动重连没成", "setInterval"} {
		if !strings.Contains(uiHTML, want) {
			t.Fatalf("ui.html 缺保活文案/周期刷新：%s", want)
		}
	}
}
