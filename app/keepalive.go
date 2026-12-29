package main

// 连接保活探活 (v0.6.16)：修假连接。旧版状态只在连接成功那一刻
// 写一次，存续期 Hy2 跨境 UDP 掉线/内核退出都没人发现，状态条永远
// 显示已连接+旧出口 (2026-12-29 00:16 真机)。服务器/导入模式连接
// 成功后每 30 秒经自家代理口探一次出口，连败 2 次判定掉线并自动
// 重连：先同节点一次，再同组换最多 2 条（同出口类型优先）；全失败
// 明说已掉线并恢复系统代理原值，不留假代理指向死口。
// 免费连接不加：隧道/转发器有自己的存续判活与换台逻辑，不重复。

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	keepaliveInterval    = 30 * time.Second
	keepaliveProbeTO     = 8 * time.Second
	keepaliveFailLimit   = 2
	keepaliveReconnectTO = 90 * time.Second
)

// healthTracker 连败计数判定 (纯逻辑，桌面可测)：成功清零，
// 连败到上限判定掉线；内核进程已退出是确证，不等第二次。
type healthTracker struct{ fails int }

func (t *healthTracker) record(ok, kernelExited bool) (dropped bool) {
	if ok {
		t.fails = 0
		return false
	}
	t.fails++
	return kernelExited || t.fails >= keepaliveFailLimit
}

// reconnectCandidates 掉线换节点候选：同组、排除原节点，出口类型
// (家宽/直连) 与原节点一致的排前，最多 2 条。
func reconnectCandidates(g SavedServer, current string) []Proxy {
	var cur *Proxy
	proxies := g.visibleProxies()
	for i := range proxies {
		if proxies[i].Name == current {
			cur = &proxies[i]
		}
	}
	curDirect := false
	if cur != nil {
		curDirect = serverDirectExit(g.kind(), *cur)
	}
	var same, other []Proxy
	for _, px := range proxies {
		if px.Name == current {
			continue
		}
		if serverDirectExit(g.kind(), px) == curDirect {
			same = append(same, px)
		} else {
			other = append(other, px)
		}
	}
	out := append(same, other...)
	if len(out) > 2 {
		out = out[:2]
	}
	return out
}

type keepaliveMgr struct {
	mu     sync.Mutex
	gen    int64
	cancel context.CancelFunc
	done   chan struct{} // 当前保活 goroutine 退出信号
}

var keepalive keepaliveMgr

// stopKeepalive 手动断开/切换节点/退出/改设置断开时立即停保活，
// 代次递增让在途探活与重连收尾全部作废，不串台改新状态。
func stopKeepalive() {
	keepalive.mu.Lock()
	keepalive.gen++
	cancel, done := keepalive.cancel, keepalive.done
	keepalive.cancel, keepalive.done = nil, nil
	keepalive.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		// 等在途探活/自动重连真正退场再让手动连接/断开接管内核，
		// 防两个 runConnect 并发抢内核；上限 5 秒不无限等。
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

func keepaliveCurrent(gen int64) bool {
	keepalive.mu.Lock()
	defer keepalive.mu.Unlock()
	return keepalive.gen == gen
}

// startServerKeepalive 服务器/导入连接成功后启动保活；新连接取代旧
// 保活 (含自动重连成功后由 runConnect 再次调用，旧 goroutine 见
// 代次变化自行退出)。
func startServerKeepalive() {
	st.mu.Lock()
	if !st.Connected || st.Mode != "server" {
		st.mu.Unlock()
		return
	}
	name, groupID, opts := st.Selected, st.SelectedGroup, st.Opts
	st.Health, st.HealthDetail, st.LastProbe = "ok", "", time.Now()
	st.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	keepalive.mu.Lock()
	keepalive.gen++
	gen := keepalive.gen
	if keepalive.cancel != nil {
		keepalive.cancel() // 自动重连成功换代：旧 goroutine 是调用祖先，不等它
	}
	keepalive.cancel, keepalive.done = cancel, done
	keepalive.mu.Unlock()
	go func() {
		defer close(done)
		keepaliveLoop(ctx, gen, name, groupID, opts)
	}()
}

// probeKeepaliveOnce 经自家代理口 (实际端口，含避让口) 单次探出口。
// 内核进程已退出单独报错，日志能区分内核死了还是出口不通。
func probeKeepaliveOnce(ctx context.Context) (map[string]string, bool, error) {
	if kernel.exited("mihomo") {
		return nil, true, fmt.Errorf("mihomo 内核进程已退出")
	}
	pctx, cancel := context.WithTimeout(ctx, keepaliveProbeTO)
	defer cancel()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", kernel.currentPorts().Proxy))
	client := &http.Client{Timeout: keepaliveProbeTO,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	req, _ := http.NewRequestWithContext(pctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
	resp, err := client.Do(req)
	if err != nil {
		if kernel.exited("mihomo") {
			return nil, true, fmt.Errorf("mihomo 内核进程已退出")
		}
		return nil, false, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out, perr := parseTrace(b)
	if perr != nil {
		return nil, false, perr
	}
	return out, false, nil
}

func setHealth(health, detail string) {
	st.mu.Lock()
	st.Health, st.HealthDetail = health, detail
	st.mu.Unlock()
}

func keepaliveStage(text string) {
	job.mu.Lock()
	job.stage = text
	job.mu.Unlock()
}

func keepaliveLoop(ctx context.Context, gen int64, name, groupID string, opts Options) {
	tracker := healthTracker{}
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !keepaliveCurrent(gen) {
			return
		}
		st.mu.Lock()
		still := st.Connected && st.Mode == "server" && st.Selected == name && st.SelectedGroup == groupID
		st.mu.Unlock()
		if !still {
			return // 状态已被手动断开/切换改掉，保活自行退场
		}
		exit, kernelExited, err := probeKeepaliveOnce(ctx)
		if ctx.Err() != nil || !keepaliveCurrent(gen) {
			return
		}
		if err == nil {
			tracker.record(true, false)
			st.mu.Lock()
			changed := st.ExitIP != "" && st.ExitIP != exit["ip"]
			st.ExitIP, st.Country, st.LastProbe = exit["ip"], exit["loc"], time.Now()
			st.Health, st.HealthDetail = "ok", ""
			st.mu.Unlock()
			if changed {
				job.note("🔄 保活探活：出口已更新为 %s %s", exit["loc"], exit["ip"])
			}
			continue
		}
		if !tracker.record(false, kernelExited) {
			job.note("⚠️ 保活探活失败一次（%v），30 秒后再探；连败 2 次判定掉线自动重连", err)
			continue
		}
		// 判定掉线：状态先改掉线重连中，绝不继续挂已连接
		reason := "出口探活连败 2 次"
		if kernelExited {
			reason = "mihomo 内核进程已退出"
		}
		setHealth("reconnecting", "已掉线，正在自动重连…")
		keepaliveStage("⚠️ 已掉线，正在自动重连…")
		job.note("❌ 已掉线（%s：%v），正在自动重连同一节点 %s…", reason, err, name)
		if keepaliveReconnect(ctx, gen, name, groupID, opts) {
			return // 重连成功已由 runConnect 起新保活，本 goroutine 退场
		}
		if ctx.Err() != nil || !keepaliveCurrent(gen) {
			return // 手动断开/切换取代，不报掉线
		}
		// 全失败：清内核+恢复系统代理原值，状态明说已掉线
		kernel.StopAll()
		setSystemProxy(false, job.note)
		st.mu.Lock()
		st.Connected, st.ExitIP, st.Country, st.Mode = false, "", "", ""
		st.TunEffective, st.TunDetail = false, ""
		st.Health, st.HealthDetail = "dropped", "已掉线，自动重连没成"
		st.mu.Unlock()
		saveState()
		keepaliveStage("❌ 已掉线，自动重连没成")
		job.note("❌ 已掉线，自动重连和换节点都没成，系统代理已恢复原值（现在是直连）。检查网络后点大圆按钮或节点行手动重连")
		return
	}
}

// keepaliveReconnect 同节点一次 + 同组换最多 2 条。复用 runConnect
// 全流程 (起内核/系统代理/出口验活/状态回写)，不另写半套连接。
func keepaliveReconnect(ctx context.Context, gen int64, name, groupID string, opts Options) bool {
	logf := func(format string, args ...any) { job.note(format, args...) }
	stagef := func(format string, args ...any) {
		keepaliveStage(fmt.Sprintf(format, args...))
		job.note(format, args...)
	}
	try := func(sel string) bool {
		rctx, cancel := context.WithTimeout(ctx, keepaliveReconnectTO)
		defer cancel()
		res := runConnect(rctx, logf, stagef, connectReq{
			Mode: "server", Selected: sel, SelectedGroup: groupID,
			GroupFilter: groupID, Opts: opts, FromKeepalive: true})
		return res != nil && res["ok"] == true
	}
	if try(name) {
		if keepaliveCurrent(gen) {
			// 理论上 runConnect 成功已起新保活换代；没换代也别重复报
			job.note("✅ 自动重连成功：%s 已恢复连接", name)
		} else {
			job.note("✅ 自动重连成功：%s 已恢复连接，保活继续盯着", name)
		}
		return true
	}
	if ctx.Err() != nil || !keepaliveCurrent(gen) {
		return false
	}
	st.mu.Lock()
	var group SavedServer
	found := false
	if idx := groupIndexLocked(groupID); idx >= 0 {
		group, found = st.Servers[idx], true
	}
	st.mu.Unlock()
	if !found {
		return false
	}
	curDirect := false
	for _, px := range group.visibleProxies() {
		if px.Name == name {
			curDirect = serverDirectExit(group.kind(), px)
		}
	}
	for _, cand := range reconnectCandidates(group, name) {
		if ctx.Err() != nil || !keepaliveCurrent(gen) {
			return false
		}
		direct := serverDirectExit(group.kind(), cand)
		if direct != curDirect {
			kind := "家宽出口"
			if direct {
				kind = "服务器直连出口（不是家宽）"
			}
			job.note("⚠️ 自动换节点 %s：出口类型变了，这条是%s", cand.Name, kind)
		} else {
			job.note("🔄 同节点重连没成，自动换同组节点 %s 试…", cand.Name)
		}
		// 换节点期间状态保持掉线重连中 (runConnect 会清 Connected)
		setHealth("reconnecting", "已掉线，正在自动重连…")
		if try(cand.Name) {
			job.note("✅ 自动换节点成功：已连 %s，保活继续盯着", cand.Name)
			return true
		}
	}
	return false
}
