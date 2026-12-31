// 云上老兵·家宽 Windows
// 双模式骨架：免费连接(VPNGate+WARP前置) / 服务器配对(六协议+切出口)
// UI 内嵌网页 + 本地API + 系统托盘；内核 mihomo/usque 子进程
package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"fyne.io/systray"
)

//go:embed ui.html
var uiHTML string

//go:embed icon.ico
var iconICO []byte

//go:embed icon.png
var iconPNG []byte

const version = "0.6.21"
const listen = "127.0.0.1:18089"

type State struct {
	mu             sync.Mutex
	Connected      bool
	Mode           string // free / server
	ExitIP         string
	Country        string
	Since          time.Time
	Opts           Options
	Proxies        []Proxy
	SubURL         string
	Servers        []SavedServer
	Active         int
	Tab            string
	Selected       string
	SelectedGroup  string
	FreeSelectedIP string           // 用户点选的免费节点 IP (v0.4.7 点行切换)
	FreeCurrentIP  string           // 当前已连上的免费节点 IP (列表高亮)
	FreeLastIP     string           // 上次连通的免费节点 IP (一键连接优先试，提速)
	FreeBlacklist  map[string]int64 // AUTH 台黑名单 ip|阶段 -> 过期 unix (v0.4.8)
	GroupFilter    string           // all / 分组 ID (v0.3.4 分组筛选)
	ListOpen       map[string]bool  // 列表折叠状态 free/exit/grp:<id> (v0.5.1 记住上次)
	TunEffective   bool             // 虚拟网卡已回读生效 (v0.5.6，不靠勾选自证)
	TunDetail      string           // 生效/未生效明说 (v0.5.6)
	Health         string           // 保活状态 ok/reconnecting/dropped (v0.6.16)
	HealthDetail   string           // 保活状态一句话 (v0.6.16)
	LastProbe      time.Time        // 上次保活探活成功 (v0.6.16)
}

var st = &State{Opts: Options{TUN: false, SysProxy: true, ChinaDirect: true, KillSwitch: true, WarpFront: true}, Tab: "free", GroupFilter: "all"}
var kernel = NewKernel()

// 测速取消管理 (v0.3.5)：新测速取消旧测速，连接取消测速 (连接优先)
var latMu sync.Mutex
var latCancel context.CancelFunc

func newLatencyCtx() context.Context {
	latMu.Lock()
	defer latMu.Unlock()
	if latCancel != nil {
		latCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	latCancel = cancel
	return ctx
}

func cancelLatency() {
	latMu.Lock()
	defer latMu.Unlock()
	if latCancel != nil {
		latCancel()
		latCancel = nil
	}
	kernel.stop("probe")
}

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

type nodeRow struct {
	Name, Type, Server string
	Port               int
	GroupID, GroupName string
	Kind               string
	DirectWarn         bool   // 服务器直连：出口是服务器IP，不是家宽 (v0.3.10 列表标红)
	CanClone           bool   // 能套 CF，可克隆改优选 (v0.6.13 内测)
	CFDomain           string // 源节点自带的橙云域名（面板预填），克隆弹窗优先预填 (v0.6.14)
	CloneAddr          string // 克隆弹窗入口下拉预选值，空=手填 (v0.6.15)
	CloneCustom        string // 预选为手填时填入的原入口地址 (v0.6.15)
	Cloned             bool   // 本地克隆行，删除确认文案与订阅行不同 (v0.6.15)
}

func nodeRowOf(kind string, p Proxy) nodeRow {
	addr, custom := clonePreselect(p)
	return nodeRow{Name: p.Name, Type: p.Type, Server: p.Server, Port: p.Port,
		Kind: kind, DirectWarn: serverDirectExit(kind, p), CanClone: canClonePreferred(p),
		CFDomain: p.Host, CloneAddr: addr, CloneCustom: custom, Cloned: p.Cloned}
}

func rowsOf(kind string, proxies []Proxy) []nodeRow {
	rows := []nodeRow{}
	for _, p := range proxies {
		rows = append(rows, nodeRowOf(kind, p))
	}
	return rows
}

// groupsPayload 分组清单下发前端 (组名/类型/节点行)，订阅链接本身不下发；
// 调用方须持有 st.mu。配对组与导入组分开标 kind，前端分两排标签。
func groupsPayload() []map[string]any {
	normalizeGroupsLocked()
	out := []map[string]any{}
	for i, g := range st.Servers {
		rows := []nodeRow{}
		for _, px := range g.visibleProxies() {
			row := nodeRowOf(g.kind(), px)
			row.GroupID, row.GroupName = g.ID, g.displayName()
			rows = append(rows, row)
		}
		// 本机删除隐藏的订阅节点：组头「恢复已删除节点」逐条找回
		deleted := []map[string]any{}
		for _, px := range g.deletedProxies() {
			deleted = append(deleted, map[string]any{
				"Name": px.Name, "Type": px.Type, "Server": px.Server,
				"Port": px.Port, "Key": nodeTombstoneKey(px)})
		}
		out = append(out, map[string]any{
			"id": g.ID, "name": g.displayName(), "kind": g.kind(), "domain": g.Domain,
			"count": len(rows), "active": i == st.Active, "rows": rows, "updatable": g.updatable(),
			"cf_domain":     g.CFDomain, // 本组记住的橙云域名，克隆弹窗预填 (v0.6.14)
			"deleted_count": len(deleted), "deleted_rows": deleted,
		})
	}
	return out
}

// scopedNode 带分组归属的节点 (跨组同名节点靠 GroupID 区分)
type scopedNode struct {
	GroupIndex int
	Group      SavedServer
	Proxy      Proxy
}

// scopedNodesLocked 按筛选取节点：filter=all 取全部组，否则只取该组；调用方须持有 st.mu
func scopedNodesLocked(filter string) []scopedNode {
	normalizeGroupsLocked()
	out := []scopedNode{}
	for i, g := range st.Servers {
		if filter != "" && filter != "all" && g.ID != filter {
			continue
		}
		// 本机删除隐藏的节点不测速、不参与一键连最快 (v0.6.15)
		for _, px := range g.visibleProxies() {
			out = append(out, scopedNode{GroupIndex: i, Group: g, Proxy: px})
		}
	}
	return out
}

func latencyKey(groupID, name string) string { return groupID + "|" + name }

// uniqueScopedProxies 跨组拼 mihomo 配置时节点重名加组名后缀，返回与 nodes 一一对应的副本
func uniqueScopedProxies(nodes []scopedNode) []Proxy {
	count := map[string]int{}
	for _, n := range nodes {
		count[n.Proxy.Name]++
	}
	used := map[string]int{}
	out := make([]Proxy, len(nodes))
	for i, n := range nodes {
		px := n.Proxy
		if count[px.Name] > 1 {
			px.Name = px.Name + " · " + n.Group.displayName()
		}
		used[px.Name]++
		if used[px.Name] > 1 {
			px.Name = fmt.Sprintf("%s (%d)", px.Name, used[px.Name])
		}
		out[i] = px
	}
	return out
}

// apiStatus 同时下发持久化恢复数据 (开关/上次Tab/全部分组+节点行/筛选)，
// 关网页再打开不用二次填链接；订阅链接本身不下发前端。
func apiStatus(w http.ResponseWriter, r *http.Request) {
	st.mu.Lock()
	defer st.mu.Unlock()
	groups := groupsPayload()
	total := 0
	for _, g := range st.Servers {
		total += len(g.visibleProxies())
	}
	domain, activeKind := "", ""
	activeRows := []nodeRow{}
	if len(st.Servers) > 0 && st.Active < len(st.Servers) {
		active := st.Servers[st.Active]
		domain = active.displayName()
		activeKind = active.kind()
		activeRows = rowsOf(activeKind, active.visibleProxies())
	}
	jobRun, jobMode, jobGen := jobSnapshot()
	jsonOut(w, map[string]any{
		"version": version, "connected": st.Connected, "mode": st.Mode,
		"job_running": jobRun, "job_mode": jobMode, "job_gen": jobGen,
		"exit_ip": st.ExitIP, "country": st.Country, "opts": st.Opts,
		"health": st.Health, "health_detail": st.HealthDetail,
		"admin": isAdmin(), "tun_effective": st.TunEffective, "tun_detail": st.TunDetail,
		"kernels": kernel.Available(),
		"proxies": total,
		"tab":     st.Tab, "selected": st.Selected, "selected_group": st.SelectedGroup,
		"free_selected": st.FreeSelectedIP, "free_current": st.FreeCurrentIP, "free_last": st.FreeLastIP,
		"groups": groups, "servers": groups, "domain": domain,
		"filter": st.GroupFilter, "list_open": st.ListOpen,
		"rows": activeRows,
	})
}

// apiPrefs 开关/Tab 变更即落盘
func apiPrefs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tab         string
		Opts        *Options
		GroupFilter string
		ListOpen    map[string]bool
	}
	json.NewDecoder(r.Body).Decode(&req)
	st.mu.Lock()
	tabChanged := req.Tab != "" && req.Tab != st.Tab
	if req.Tab != "" {
		st.Tab = req.Tab
	}
	if req.GroupFilter != "" {
		st.GroupFilter = req.GroupFilter
		if idx := groupIndexLocked(req.GroupFilter); idx >= 0 {
			st.Active = idx
			st.Proxies, st.SubURL = st.Servers[idx].Proxies, st.Servers[idx].SubURL
		}
	}
	optsChanged := false
	if req.Opts != nil {
		nu := normalizeOptions(*req.Opts)
		// v0.5.9：已连接时改虚拟网卡/系统代理/国内直连/断线保护，
		// 旧会话不会自动变——真机勾了全局、旧系统代理会话还在跑，
		// curl 出口仍本机。改开关即断开，逼重新连接，不留假全局。
		optsChanged = st.Connected && (nu.TUN != st.Opts.TUN || nu.SysProxy != st.Opts.SysProxy ||
			nu.ChinaDirect != st.Opts.ChinaDirect || nu.KillSwitch != st.Opts.KillSwitch)
		st.Opts = nu
	}
	if len(req.ListOpen) > 0 {
		if st.ListOpen == nil {
			st.ListOpen = map[string]bool{}
		}
		for k, v := range req.ListOpen {
			st.ListOpen[k] = v
		}
	}
	normalized := st.Opts
	st.mu.Unlock()
	disconnected := false
	if optsChanged {
		stopKeepalive()
		kernel.StopAll()
		st.mu.Lock()
		st.Connected, st.ExitIP, st.Country, st.Mode = false, "", "", ""
		st.TunEffective, st.TunDetail = false, ""
		st.Health, st.HealthDetail = "", ""
		st.FreeCurrentIP = ""
		st.mu.Unlock()
		job.clearProgress() // 改设置自动断开，进度区同步清 (v0.6.20-beta)
		disconnected = true
	}
	// 切页隔离 (v0.3.9)：切到别的模式页，旧模式的连接任务取消，
	// 不能在后台继续跑、改状态、串日志 (免费连不通切服务器真机混乱)
	cancelled := tabChanged && jobCancelIfMode(req.Tab)
	if tabChanged {
		st.mu.Lock()
		connected := st.Connected
		st.mu.Unlock()
		if !connected {
			job.clearStaleSuccessProgress()
		}
	}
	saveState()
	warn := ""
	if req.Opts != nil && req.Opts.TUN && req.Opts.SysProxy {
		warn = "虚拟网卡与系统代理只能选一个，已按系统代理保存（虚拟网卡未生效）"
	}
	if disconnected {
		warn = "设置已改，已自动断开旧连接——点大圆按钮重新连接后新设置才生效（不这样旧会话会假装全局）"
	}
	jsonOut(w, map[string]any{"ok": true, "cancelled_other": cancelled, "disconnected": disconnected, "opts": normalized, "admin": isAdmin(), "warning": warn})
}

// apiSelectServer 切换分组 (筛选标签点选，持久化)；Index 兼容旧调用，ID 优先
func apiSelectServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index int
		ID    string
	}
	json.NewDecoder(r.Body).Decode(&req)
	st.mu.Lock()
	idx := req.Index
	if req.ID != "" {
		idx = groupIndexLocked(req.ID)
	}
	if idx < 0 || idx >= len(st.Servers) {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false, "error": "分组不存在"})
		return
	}
	st.Active = idx
	st.GroupFilter = st.Servers[idx].ID
	cur := st.Servers[idx]
	st.Proxies, st.SubURL = cur.Proxies, cur.SubURL
	groups := groupsPayload()
	st.mu.Unlock()
	saveState()
	jsonOut(w, map[string]any{"ok": true, "domain": cur.displayName(), "groups": groups,
		"filter": cur.ID, "rows": rowsOf(cur.kind(), cur.visibleProxies())})
}

// apiRenameGroup 改组名 (订阅名不好认时自己改，刷新订阅不覆盖)
func apiRenameGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string
		Name string
	}
	json.NewDecoder(r.Body).Decode(&req)
	if !renameGroup(req.ID, req.Name) {
		jsonOut(w, map[string]any{"ok": false, "error": "组名不能为空，也别太长（40字以内）"})
		return
	}
	saveState()
	st.mu.Lock()
	groups := groupsPayload()
	filter := st.GroupFilter
	st.mu.Unlock()
	jsonOut(w, map[string]any{"ok": true, "groups": groups, "filter": filter})
}

// apiDeleteGroup 删除一整组 (v0.5.3 设置页管理)：删的正是已连组先断开，
// 不留死隧道；删完筛选/选中已在 deleteGroup 里修正。
func apiDeleteGroup(w http.ResponseWriter, r *http.Request) {
	var req struct{ ID string }
	json.NewDecoder(r.Body).Decode(&req)
	st.mu.Lock()
	wasConnected := st.Connected && st.Mode == "server" && st.SelectedGroup == req.ID
	st.mu.Unlock()
	if wasConnected {
		stopKeepalive()
		jobCancel()
		cancelLatency()
		kernel.StopAll()
		setSystemProxy(false)
		st.mu.Lock()
		st.Connected, st.ExitIP, st.Country, st.Mode = false, "", "", ""
		st.mu.Unlock()
	}
	if !deleteGroup(req.ID) {
		jsonOut(w, map[string]any{"ok": false, "error": "这一组已经不在了，刷新看看"})
		return
	}
	// 删组后进度区不留已删连接的成功文案 (v0.6.20-beta)：删的正是
	// 已连组全清；未连接时清残留成功文案，删光配置也不再显示上次连接。
	st.mu.Lock()
	stillConnected := st.Connected
	st.mu.Unlock()
	if wasConnected || !stillConnected {
		job.clearStaleSuccessProgress()
		if wasConnected {
			job.clearProgress()
		}
	}
	saveState()
	st.mu.Lock()
	groups, filter := groupsPayload(), st.GroupFilter
	st.mu.Unlock()
	jsonOut(w, map[string]any{"ok": true, "groups": groups, "filter": filter, "disconnected": wasConnected})
}

// apiUpdateGroup 编辑一整组 (v0.5.3)：改名 + 改链接重拉。
// Text 空 = 只改名；Text 非空 = 按新链接重新导入、原地替换该组 (ID 不变)，
// 拉取失败旧组原样保留，不会改一半把节点改没。
func apiUpdateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string
		Name string
		Text string
	}
	json.NewDecoder(r.Body).Decode(&req)
	if strings.TrimSpace(req.Text) == "" {
		if !renameGroup(req.ID, req.Name) {
			jsonOut(w, map[string]any{"ok": false, "error": "组名不能为空，也别太长（40字以内）"})
			return
		}
		saveState()
		st.mu.Lock()
		groups, filter := groupsPayload(), st.GroupFilter
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": true, "groups": groups, "filter": filter})
		return
	}
	res, err := importText(req.Text)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "新链接没拉成，旧组没动：" + err.Error(), "skipped": res.Skipped})
		return
	}
	if !replaceGroupInPlace(req.ID, req.Name, res) {
		jsonOut(w, map[string]any{"ok": false, "error": "这一组已经不在了，刷新看看"})
		return
	}
	saveState()
	st.mu.Lock()
	groups, filter := groupsPayload(), st.GroupFilter
	idx := groupIndexLocked(req.ID)
	name, count := "", 0
	if idx >= 0 {
		name = st.Servers[idx].displayName()
		count = len(st.Servers[idx].visibleProxies())
	}
	st.mu.Unlock()
	jsonOut(w, map[string]any{"ok": true, "groups": groups, "filter": filter,
		"name": name, "count": count, "skipped": res.Skipped})
}

// 更新订阅串行锁 (v0.5.4)：连点/全部更新不并发拉同一组
var refreshMu sync.Mutex

type refreshResult struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Count    int    `json:"count,omitempty"`
	OldCount int    `json:"old_count,omitempty"`
	Skipped  int    `json:"skipped,omitempty"`
	Error    string `json:"error,omitempty"`
}

// refreshOneGroup 按组里存的订阅链接重拉一遍 (v0.5.4)：
// 成功原地换节点 (组名/筛选/折叠保留)，失败旧节点原样保留并明说原因。
func refreshOneGroup(id string) refreshResult {
	st.mu.Lock()
	idx := groupIndexLocked(id)
	if idx < 0 {
		st.mu.Unlock()
		return refreshResult{ID: id, Error: "这一组已经不在了，刷新页面看看"}
	}
	g := st.Servers[idx]
	st.mu.Unlock()
	res := refreshResult{ID: id, Name: g.displayName(), OldCount: len(g.visibleProxies())}
	if !g.updatable() {
		res.Error = "这一组是单节点链接导入的，没有订阅可更新；链接换了去设置页「编辑」粘新链接"
		return res
	}
	// 严格按订阅拉 (v0.5.4)：不能走 importText 的 http 代理兜底，
	// 否则订阅服务器挂了会把订阅地址本身当 1 个 http 节点误替换全组
	body, header, ferr := fetchSubscription(g.SubURL)
	var imp importResult
	var err error
	if ferr != nil {
		err = fmt.Errorf("%s", friendlyFetchError(ferr))
	} else {
		proxies, skipped := parseAnySubscription(body)
		if len(proxies) == 0 {
			err = fmt.Errorf("订阅里没认出节点")
			imp.Skipped = skipped
		} else {
			u, _ := url.Parse(g.SubURL)
			kind, label := "import", subscriptionName(header, u.Host)
			if subLinkRe.MatchString(g.SubURL) {
				kind, label = "panel", u.Host
			}
			imp = importResult{Label: label, Kind: kind, Domain: u.Host,
				Stored: g.SubURL, Proxies: proxies, Skipped: skipped}
		}
	}
	if err != nil {
		res.Error = "更新失败，旧节点保留没动：" + err.Error()
		res.Skipped = imp.Skipped
		return res
	}
	old, newCount, ok := refreshGroupInPlace(id, imp)
	if !ok {
		res.Error = "这一组已经不在了，刷新页面看看"
		return res
	}
	res.OK, res.Count, res.OldCount, res.Skipped = true, newCount, old, imp.Skipped
	return res
}

// apiRefreshSubscription 更新订阅 (v0.5.4)：ID 非空更新单组，ID 空更新全部可更新组。
// 单节点导入组在全部更新时跳过并在结果里明说，不算失败堵住其他组。
func apiRefreshSubscription(w http.ResponseWriter, r *http.Request) {
	var req struct{ ID string }
	json.NewDecoder(r.Body).Decode(&req)
	refreshMu.Lock()
	defer refreshMu.Unlock()
	var results []refreshResult
	if req.ID != "" {
		results = []refreshResult{refreshOneGroup(req.ID)}
	} else {
		st.mu.Lock()
		ids := []string{}
		for _, g := range st.Servers {
			ids = append(ids, g.ID)
		}
		st.mu.Unlock()
		if len(ids) == 0 {
			jsonOut(w, map[string]any{"ok": false, "error": "还没有组，先去设置页配对或导入"})
			return
		}
		for _, id := range ids {
			results = append(results, refreshOneGroup(id))
		}
	}
	anyOK := false
	for _, x := range results {
		if x.OK {
			anyOK = true
		}
	}
	if anyOK {
		saveState()
	}
	st.mu.Lock()
	groups, filter := groupsPayload(), st.GroupFilter
	st.mu.Unlock()
	jsonOut(w, map[string]any{"ok": anyOK, "results": results, "groups": groups, "filter": filter})
}

func apiNodes(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "1"
	nodes, src, err := fetchNodesForce(force)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	nodes = tcpFreeNodes(nodes) // 只列能连的 TCP 台，点哪台试哪台 (v0.6.20-beta)
	total := len(nodes)
	if len(nodes) > 30 {
		nodes = nodes[:30]
	}
	st.mu.Lock()
	cur, sel, last := st.FreeCurrentIP, st.FreeSelectedIP, st.FreeLastIP
	st.mu.Unlock()
	jsonOut(w, map[string]any{"ok": true, "source": src, "count": total, "nodes": nodes,
		"free_current": cur, "free_selected": sel, "free_last": last})
}

// apiFreeLatency 本地直连探测可见免费节点到节点端口的 TCP 延时
// (仅供参考：正式连接经 WARP 前置，直连探测不通不代表连不上)
func apiFreeLatency(w http.ResponseWriter, r *http.Request) {
	var req struct{ IPs []string }
	json.NewDecoder(r.Body).Decode(&req)
	nodes, _, err := fetchNodes()
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	byIP := map[string]Node{}
	for _, n := range nodes {
		byIP[n.IP] = n
	}
	want := req.IPs
	if len(want) > 30 {
		want = want[:30]
	}
	out := map[string]int64{}
	// 预探活对齐安卓：WARP 已通就经 WARP 探 (点选前知道哪台经
	// WARP 可达)，没通才直连探。限并发 6、单台 3 秒，不阻塞
	// 列表显示、不抢连接带宽。
	via := "direct"
	warpPort := 0
	if kernel.warpReusable() {
		via, warpPort = "warp", kernel.WarpPort()
	}
	var mu sync.Mutex
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, ip := range want {
		n, ok := byIP[ip]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(n Node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var ms int64
			if via == "warp" {
				ms = probeFreeNodeViaWarp(n, warpPort)
			} else {
				ms = probeFreeNodeTCP(n)
			}
			mu.Lock()
			out[n.IP] = ms
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	jsonOut(w, map[string]any{"ok": true, "latency": out, "via": via})
}

// apiPair 统一导入入口：自家面板订阅链接 / 通用订阅链接 / 单节点链接都粘这里。
// 每次导入自成一组 (组名取订阅名或域名)，配对组与导入组分开，不挤一坨。
func apiPair(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL  string
		Text string
	}
	json.NewDecoder(r.Body).Decode(&req)
	text := req.Text
	if text == "" {
		text = req.URL
	}
	res, err := importText(text)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error(), "skipped": res.Skipped})
		return
	}
	idx := upsertGroup(res.Label, res.Kind, res.Domain, res.Stored, res.Proxies)
	saveState() // 导入即落盘，关网页/重启不用二次填链接
	st.mu.Lock()
	groups := groupsPayload()
	g := st.Servers[idx]
	st.mu.Unlock()
	jsonOut(w, map[string]any{"ok": true, "count": len(g.visibleProxies()), "skipped": res.Skipped,
		"rows": rowsOf(g.kind(), g.visibleProxies()), "domain": g.displayName(), "name": g.displayName(),
		"kind": g.kind(), "group_id": g.ID, "groups": groups, "filter": g.ID})
}

type connectReq struct {
	Mode          string
	Selected      string
	SelectedGroup string
	FreeIP        string // 点选的免费节点 IP，空=一键自动选
	GroupFilter   string
	HomeOnly      bool // 一键连最快（家宽）(v0.6.12)：只在家宽出口节点里选，直连不参与
	Opts          Options
	FromKeepalive bool `json:"-"` // 保活自动重连内部标记，不清掉线状态 (v0.6.16)
}

// apiConnect 只启动后台任务立刻返回 (v0.3.7)：进度走 /api/progress 轮询，
// 取消走 /api/cancel-connect。以前同步等全流程，真机表现为卡住不动。
func apiConnect(w http.ResponseWriter, r *http.Request) {
	var req connectReq
	json.NewDecoder(r.Body).Decode(&req)
	timeout := 120 * time.Second
	if req.Mode == "free" {
		timeout = 300 * time.Second // 免费全流程上限5分钟，两阶段10台能试完
	}
	stopKeepalive() // 手动新连接取代旧连接保活 (v0.6.16)
	// 新连接取代旧连接 (v0.3.9)：旧任务先取消等退干净再启动，
	// 不再报「正在连接中」把用户堵在旧模式里
	jobSupersede(req.Mode, timeout, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		return runConnect(ctx, logf, stagef, req)
	})
	_, _, gen := jobSnapshot()
	jsonOut(w, map[string]any{"ok": true, "started": true, "gen": gen, "mode": req.Mode})
}

func runConnect(ctx context.Context, logf, stagef func(string, ...any), req connectReq) map[string]any {
	st.mu.Lock()
	req.Opts = normalizeOptions(req.Opts)
	st.Opts = req.Opts
	st.Tab = req.Mode
	if req.Selected != "" {
		st.Selected = req.Selected
		st.SelectedGroup = req.SelectedGroup
	}
	if req.Mode == "free" && req.FreeIP != "" {
		st.FreeSelectedIP = req.FreeIP
	}
	freePick, freeLast := st.FreeSelectedIP, st.FreeLastIP
	prevFreeIP := ""
	if st.Connected && st.Mode == "free" {
		prevFreeIP = st.FreeCurrentIP // 切换失败恢复原节点用 (v0.6.20-beta)
	}
	if req.Mode == "free" && req.FreeIP == "" {
		freePick = "" // 一键连接不沿用旧点选，自动选 (上次连通优先)
	}
	if req.GroupFilter != "" {
		st.GroupFilter = req.GroupFilter
	}
	filter := st.GroupFilter
	scope := scopedNodesLocked(filter)
	// 新连接开始 = 旧连接即将被停 (StopAll)，状态先清，
	// 不能出现「页面在免费、状态卡还挂着服务器已连接」的串台
	st.Connected, st.ExitIP, st.Country = false, "", ""
	st.TunEffective, st.TunDetail = false, ""
	if !req.FromKeepalive {
		st.Health, st.HealthDetail = "", ""
	}
	st.FreeCurrentIP = ""
	st.mu.Unlock()
	if req.Mode == "free" && freePick != "" {
		// 点击立即有反馈：不等拉清单/备网卡，进度区先明说在连哪台
		if prevFreeIP != "" && prevFreeIP != freePick {
			stagef("⏳ 正在切换到你点选的节点 %s…（连不上会恢复原来节点 %s）", freePick, prevFreeIP)
		} else {
			stagef("⏳ 正在连你点选的节点 %s…", freePick)
		}
	}
	cancelLatency() // 连接优先：先停测速，不让测速占满网络/内核
	saveState()
	var notes []string
	// 免费切换快速路径 (2026-12-30 16:46 提速)：只停旧隧道、保住
	// 已通 WARP、跳过清残留枚举，消点切换后 9 秒空档
	freeSwitching := req.Mode == "free" && prevFreeIP != "" && freePick != "" && freePick != prevFreeIP
	if freeSwitching {
		kernel.StopForFreeSwitch()
	} else {
		kernel.StopAll()
	}
	if req.Mode != "free" {
		// 服务器/导入连接前清残留 (含跨版本目录孤儿，v0.6.11)；
		// StartMihomo 前还有端口闸门兜底确认释放
		for _, line := range kernel.cleanupResidualKernels() {
			logf("🧹 %s", line)
		}
	}
	if req.Mode == "free" {
		// v0.6.3 用户定版：免费不要默认全局。勾虚拟网卡=全局，
		// 没勾=系统代理 (默认，只管读系统代理的软件)。
		// 两种都要建 OpenVPN 隧道网卡，非管理员提前明说。
		freeGlobal := req.Opts.TUN
		if freeGlobal {
			logf("免费连接·全局模式：整机流量都走家宽出口（你勾了虚拟网卡）")
		} else {
			logf("免费连接·系统代理模式（默认）：只有浏览器等读系统代理的软件走家宽，其余走本机宽带；想全局勾「虚拟网卡」重连")
		}
		if !isAdmin() {
			logf("❌ 不是管理员运行，建不了隧道网卡")
			return map[string]any{"ok": false,
				"error": "免费连接要建隧道网卡：请关掉本程序，右键图标选「以管理员身份运行」再点一键连接",
				"notes": notes}
		}
		// 内核预检 (2026-12-28 11:32 反馈)：openvpn 缺失时免费连接
		// 整条路不通，开连前直接明说，不拉清单逐台空试。usque/mihomo/
		// tapctl 缺失各有回退 (直连/全局/旧网卡行为)，只随清单报出。
		if missing := kernel.missingKernelFiles("openvpn", "usque", "mihomo", "tapctl"); !kernel.Available()["openvpn"] {
			hint := missingKernelHint(missing)
			logf("❌ %s", hint)
			return map[string]any{"ok": false, "error": hint, "notes": notes}
		}
		// 并行准备 (v0.4.7 提速)：拉清单 / WARP 注册探活 / 清残留+网卡
		// 确认+DNS 预置三条线同时跑，不再串行叠加 (真机串行约 26 秒，
		// 其中清单+WARP 约 6 秒、网卡确认 4 秒全在关键路径上)
		var nodes []Node
		var src string
		var err error
		var warpErr error
		if cn, csrc, ok := cachedFreeNodesForSwitch(freePick, prevFreeIP); freeSwitching && ok {
			// 切换复用：清单不重拉、网卡已在用不重备，WARP 已通
			// StartWarp 直接复用返回（没通才真启动）
			nodes, src = cn, csrc
			stagef("【准备】切换复用现有清单与已通 WARP，直接连点选台…")
			warpErr = kernel.StartWarp(ctx, logf)
		} else if cn, csrc, ok := cachedFreeNodesFresh(freePick); ok {
			// 直选复用新鲜清单：不重拉，只并行起 WARP+备网卡
			nodes, src = cn, csrc
			stagef("【准备】复用新鲜清单，连 WARP 前置、备虚拟网卡…")
			warpCh := make(chan error, 1)
			go func() { warpCh <- kernel.StartWarp(ctx, logf) }()
			for _, line := range kernel.cleanupResidualKernels() {
				logf("🧹 %s", line)
			}
			if _, err := kernel.ensureDedicatedAdapter(ctx, 1); err != nil {
				logf("⚠️ 虚拟网卡预备没成（%v），连节点时再试", err)
			}
			warpErr = <-warpCh
		} else {
			stagef("【准备】拉清单、连 WARP 前置、备虚拟网卡，三件事同时进行…")
			type nodesRes struct {
				nodes []Node
				src   string
				err   error
			}
			nodesCh := make(chan nodesRes, 1)
			go func() {
				ns, src, err := fetchNodesCtx(ctx)
				nodesCh <- nodesRes{ns, src, err}
			}()
			warpCh := make(chan error, 1)
			go func() { warpCh <- kernel.StartWarp(ctx, logf) }()
			prepCh := make(chan struct{}, 1)
			go func() {
				for _, line := range kernel.cleanupResidualKernels() {
					logf("🧹 %s", line)
				}
				// 网卡确认+DNS 预置提前做，试节点时 ensure 直接命中缓存
				if _, err := kernel.ensureDedicatedAdapter(ctx, 1); err != nil {
					logf("⚠️ 虚拟网卡预备没成（%v），连节点时再试", err)
				}
				prepCh <- struct{}{}
			}()
			nr := <-nodesCh
			nodes, src, err = nr.nodes, nr.src, nr.err
			warpErr = <-warpCh
			<-prepCh
		}
		// v0.6.7：直连清单没拉到新鲜的（只剩本地缓存/内置种子兜底，
		// 或兜底都坏了），但 WARP 前置已通——改经 WARP 出口拉一份
		// 新鲜清单。2026-12-27 20:47 反馈正是 WARP 已连上、清单
		// 四源全被拦硬失败；拉不到新鲜的也不怕，兜底清单照样试连。
		if warpErr == nil && (err != nil || len(nodes) == 0 ||
			strings.Contains(src, "本地缓存清单") || strings.Contains(src, "内置清单快照")) {
			logf("直连没拉到新鲜清单，WARP 前置已通，改经 WARP 拉清单…")
			if wn, wsrc, werr := fetchNodesViaWarp(ctx, kernel.WarpPort()); werr == nil && len(wn) > 0 {
				nodes, src, err = wn, wsrc, nil
			} else if err == nil && len(nodes) > 0 {
				logf("经 WARP 也没拉到新鲜清单，先用兜底清单试连")
			}
		}
		if err != nil || len(nodes) == 0 {
			return map[string]any{"ok": false, "error": "免费节点清单拉取失败：六个来源和本地兜底都没拿到清单，检查网络后重试"}
		}
		// 节点预选 (v0.4.8)：点选/上次连通排第一，其次 443 端口节点
		// (WARP 连非 443 全超时，真机实锤)，同 /24 打散，近期
		// AUTH_FAILED 的黑名单台沉底。上次连通记录有无都明说，
		// 方便核查优先是否真生效 (v0.4.7 那轮 167 排第一但 AUTH 了)
		nodes, pickFound := orderFreeNodesBL(nodes, freePick, freeLast, freeBlacklistIPs())
		n443 := 0
		for _, n := range nodes {
			if n.Port == 443 {
				n443++
			}
		}
		if freePick != "" && pickFound {
			logf("清单拉到 %d 台（来源 %s，其中 443 端口 %d 台），你点选的节点 %s 排第一试，不通自动换台", len(nodes), src, n443, freePick)
		} else if freePick != "" {
			logf("清单拉到 %d 台（来源 %s，其中 443 端口 %d 台），点选的节点 %s 已不在清单里，改自动选（443 优先）", len(nodes), src, n443, freePick)
		} else if freeLast != "" && pickFound {
			logf("清单拉到 %d 台（来源 %s，其中 443 端口 %d 台），上次连通的节点 %s 排第一试，其余 443 优先", len(nodes), src, n443, freeLast)
		} else if freeLast != "" {
			logf("清单拉到 %d 台（来源 %s，其中 443 端口 %d 台），上次连通的节点 %s 已不在清单里，按 443 优先试", len(nodes), src, n443, freeLast)
		} else {
			logf("清单拉到 %d 台（来源 %s，其中 443 端口 %d 台），无上次连通记录，按 443 优先、同网段打散试", len(nodes), src, n443)
		}
		// 点选台试不了（UDP/已下线）明说，不静默跳过改自动选：
		// 旧版点韩国 UDP 台被跳过、从日本自动候选跑起，用户无从知道
		pickLabel := freeNodeLabel(nodes, freePick)
		prevLabel := freeNodeLabel(nodes, prevFreeIP)
		pickFailed := false
		if prob := freePickProblem(nodes, freePick); prob != "" {
			pickFailed = true
			if prevFreeIP != "" && prevFreeIP != freePick {
				stagef("⚠️ 你点选的 %s %s，正在恢复原来节点 %s…", pickLabel, prob, prevLabel)
			} else {
				stagef("⚠️ 你点选的 %s %s，自动换台试…", pickLabel, prob)
			}
			logf("⚠️ 你点选的 %s %s", pickLabel, prob)
		}
		// 两阶段：WARP前置优先，整阶段不通回退直连再试一轮 (安卓版同口径；
		// v0.3.1 只试 WARP 一条路，WARP 挂了免费连接必挂)。
		// 切换时只试 点选台→原节点，不随机换台 (freeSwitchPlan)。
		if ctx.Err() != nil {
			return map[string]any{"ok": false, "error": "已取消或超时"}
		}
		pickPort := freePickPort(nodes, freePick)
		phases := freeSwitchPlanPort(freePick, prevFreeIP, warpErr == nil, pickPort)
		if freePick != "" && pickPort > 0 && pickPort != 443 {
			logf("你点选的节点端口 %d 不是 443：照样 WARP 前置先行（非 443 经 WARP 时通时不通，给两次机会），直连殿后只试一次", pickPort)
		}
		if warpErr == nil {
			notes = append(notes, "WARP前置已通（出口探活 warp=on）")
			logf("✅ WARP 前置已通，开始逐台连免费家宽节点")
		} else {
			notes = append(notes, "WARP前置未通（"+warpErr.Error()+"），回退直连")
			logf("⚠️ WARP 前置没通（%v），改直连试", warpErr)
		}
		var lastErr error
		pickWarpTries := 0     // 点选台 WARP 第几次机会 (第二次明说重试)
		warpRestarted := false // WARP 阶段 usque 中途死了只重启一次 (v0.6.5)
		for phaseIdx, phase := range phases {
			warp, onlyIP := phase.warp, phase.onlyIP
			if warp && !kernel.running("usque") && warpErr == nil {
				// 恢复原节点的 WARP 阶段：上一阶段停过 usque，重新拉起
				if rerr := kernel.StartWarp(ctx, logf); rerr != nil {
					logf("⚠️ WARP 前置重新拉起没成（%v），本阶段跳过", rerr)
					continue
				}
			}
			// 候选数 (v0.4.8)：旧版每阶段只试 5 台，非 443 占名额
			// 白等超时后真候选没剩几台。443 优先后扩大到 WARP 10 台、
			// 直连 8 台；快失败 (AUTH/超时约 8 秒) 下总时长仍在
			// 5 分钟全流程上限内
			maxTry := 8
			if warp {
				maxTry = 10
			}
			if onlyIP != "" {
				maxTry = 1 // 点选/恢复阶段只试这一台
				viaName := "直连"
				if warp {
					viaName = "WARP前置"
				}
				if onlyIP == prevFreeIP && freePick != prevFreeIP {
					stagef("⚠️ 你点选的 %s 没连上，正在恢复原来节点 %s（%s）…", pickLabel, prevLabel, viaName)
				} else if warp && onlyIP == freePick {
					pickWarpTries++
					if pickWarpTries > 1 {
						stagef("⏳ 你点选的 %s 经 WARP 第一次没连上，再试一次（非 443 经 WARP 时通时不通）…", pickLabel)
						logf("点选台经 WARP 第一次超时，给第二次机会重试")
					} else if prevFreeIP != "" {
						stagef("⏳ 正在切换到你点选的节点 %s（%s）…", pickLabel, viaName)
					} else {
						stagef("⏳ 正在连你点选的节点 %s（%s）…", pickLabel, viaName)
					}
				} else if prevFreeIP != "" {
					stagef("⏳ 正在切换到你点选的节点 %s（%s）…", pickLabel, viaName)
				} else {
					stagef("⏳ 正在连你点选的节点 %s（%s）…", pickLabel, viaName)
				}
			} else if warp {
				stagef("【阶段1/2·WARP前置】经本地转发器走 WARP 连免费节点，443 端口优先，每台8秒无进展换台（共试%d台）", maxTry)
			} else if len(phases) > 1 {
				stagef("【阶段2/2·直连回退】WARP 阶段没通，改直连免费节点（无 WARP 前置，openvpn 直连节点IP是正常的），443 优先（共试%d台）", maxTry)
				kernel.appendLog("openvpn", "===== WARP 阶段结束，进入直连回退阶段：以下 openvpn 直连节点 IP 是正常的 =====")
			} else {
				stagef("【直连】WARP 前置没通，直接连免费节点（openvpn 直连节点IP是正常的），443 优先（共试%d台）", maxTry)
			}
			// 黑名单跳过：近期同阶段 AUTH_FAILED 的台本轮不重试；
			// 但跳完候选不足 3 台时忽略黑名单，别把自己堵死；
			// 用户点选的台永远试 (他明确要这台)
			avail := 0
			for _, n := range nodes {
				if n.ProtoTCP {
					st.mu.Lock()
					bl := freeBlacklistedLocked(n.IP, warp, time.Now())
					st.mu.Unlock()
					if !bl || n.IP == freePick {
						avail++
					}
				}
			}
			honorBL := avail >= 3
			if !honorBL && len(freeBlacklistIPs()) > 0 {
				logf("黑名单跳过后候选不足 3 台，本阶段忽略黑名单照常试")
			}
			tried := 0
			for _, n := range nodes {
				if tried >= maxTry {
					break
				}
				if onlyIP != "" && n.IP != onlyIP {
					continue
				}
				if onlyIP == "" && freePick != "" && n.IP == freePick && pickFailed {
					continue // 点选台已试满 (WARP 两次+直连一次)，整轮不试第三次
				}
				cfgBytes, err := base64.StdEncoding.DecodeString(n.OpenVPNConfigB64)
				if err != nil || !strings.Contains(string(cfgBytes), "proto tcp") {
					if n.IP == freePick {
						pickFailed = true
						logf("⚠️ 你点选的 %s 不是 TCP 节点，本程序连不了，跳过", pickLabel)
					}
					continue
				}
				if honorBL && n.IP != freePick && n.IP != onlyIP {
					st.mu.Lock()
					bl := freeBlacklistedLocked(n.IP, warp, time.Now())
					st.mu.Unlock()
					if bl {
						logf("⏭ 跳过 %s %s：近期本阶段认证失败（AUTH_FAILED），黑名单 30 分钟内不重试", n.CountryShort, n.IP)
						continue
					}
				}
				if ctx.Err() != nil {
					return map[string]any{"ok": false, "error": "已取消或超时"}
				}
				// WARP 存活闸门 (v0.6.5，2026-12-26 外部反馈)：usque
				// 探活通后中途死了 (被清残留误杀/自身崩溃)，旧版不查，
				// 转发器连本地口全被拒绝、10 台白试约 47 秒才转直连。
				// 每台开试前查进程：死了重启一次 WARP，再不行提前结束
				// 本阶段转直连，不拿死口逐台试。
				if warp && !kernel.running("usque") {
					if warpRestarted {
						logf("⚠️ WARP 前置进程又退出了，提前结束 WARP 阶段转直连，不再逐台白试")
						break
					}
					warpRestarted = true
					logf("⚠️ WARP 前置进程中途退出了（日志：%s），重启一次再继续…", kernel.logTail("usque"))
					if rerr := kernel.StartWarp(ctx, logf); rerr != nil {
						logf("⚠️ WARP 前置重启没成（%v），提前结束 WARP 阶段转直连", rerr)
						break
					}
					logf("✅ WARP 前置已重启并探活通过，继续逐台连")
				}
				tried++
				if pickFailed && freePick != "" && n.IP != freePick && onlyIP == "" {
					logf("↪ 你点选的 %s 没连上，自动换 %s %s 试", pickLabel, n.CountryShort, n.IP)
				}
				pickTag := ""
				if freePick != "" && n.IP == freePick {
					pickTag = "·你点选的"
				}
				var label string
				if warp {
					label = fmt.Sprintf("阶段1/2·WARP前置 第%d/%d台%s %s%s %s:%d", tried, maxTry, pickTag, flagEmoji(n.CountryShort), n.CountryShort, n.IP, n.Port)
					stagef("【%s】评分%d ping%dms，经本地转发器走 WARP（socks 127.0.0.1:%d）连，等隧道起来…",
						label, n.Score, n.Ping, kernel.WarpPort())
				} else if len(phases) > 1 {
					label = fmt.Sprintf("阶段2/2·直连回退 第%d/%d台%s %s%s %s:%d", tried, maxTry, pickTag, flagEmoji(n.CountryShort), n.CountryShort, n.IP, n.Port)
					stagef("【%s】评分%d ping%dms，直连（无 WARP 前置），等隧道起来…", label, n.Score, n.Ping)
				} else {
					label = fmt.Sprintf("直连 第%d/%d台%s %s%s %s:%d", tried, maxTry, pickTag, flagEmoji(n.CountryShort), n.CountryShort, n.IP, n.Port)
					stagef("【%s】评分%d ping%dms，直连（无 WARP 前置），等隧道起来…", label, n.Score, n.Ping)
				}
				if freeGlobal {
					kernel.waitSwitchCleanup(ctx) // 全局模式迟到清理会删 def1 路由，试连前等落完
				}
				patient := false // 直连殿后只试一次、8 秒快速判死，不再 15 秒耐心窗
				adapter, err := kernel.StartOpenVPN(ctx, string(cfgBytes), warp, freeGlobal, patient, label)
				if err != nil {
					lastErr = err
					if strings.Contains(err.Error(), "AUTH_FAILED") {
						blacklistFreeNode(n.IP, warp)
						logf("✗ 这台没连上：%v，已记黑名单 30 分钟（同阶段跳过），换下一台", err)
					} else {
						logf("✗ 这台没连上：%v，换下一台", err)
					}
					if n.IP == freePick {
						pickFailed = true
					}
					kernel.stop("openvpn")
					continue
				}
				if !freeGlobal {
					// 系统代理模式 (v0.6.4 修 EOF)：先给隧道网卡加高
					// metric 默认路由经对端网关，mihomo 绑网卡拨号
					// 才有路；再起 mihomo 7890。任一不成换台明说
					if err := kernel.addTunnelDefaultRoute(ctx, adapter, kernel.TunnelPeer()); err != nil {
						lastErr = fmt.Errorf("系统代理路由没加上：%v", err)
						logf("✗ %v，换下一台", lastErr)
						if n.IP == freePick {
							pickFailed = true
						}
						kernel.stop("openvpn")
						continue
					}
					if err := kernel.StartMihomo(ctx, freeSysProxyYAML(adapter, req.Opts.ChinaDirect), logf); err != nil {
						lastErr = fmt.Errorf("系统代理口没起来：%v", err)
						logf("✗ %v，换下一台", lastErr)
						if n.IP == freePick {
							pickFailed = true
						}
						kernel.stop("mihomo")
						kernel.stop("openvpn")
						continue
					}
					logf("隧道起来了，系统代理口已开（出站绑网卡 %s），验经代理出口是不是真家宽 IP…", adapter)
				} else {
					logf("隧道起来了，验数据面出口是不是真家宽 IP（不通快速换台，不报假通）…")
				}
				// 数据面验活 (v0.4.8)：Initialization 不等于通——真机
				// 直连台 init 后 ping-restart 数据面死。出口探活与
				// 日志死讯 (ping-restart/abort) 并行看，谁先判死谁算，
				// 不等探活两轮耗满才换台
				var exit map[string]string
				var perr error
				// 反验没偷偷全局的直连探活与经代理验出口并行跑，
				// 不串行叠加；出口真值仍以经代理回读为准
				type probeRes struct {
					out map[string]string
					err error
				}
				directCh := make(chan probeRes, 1)
				if !freeGlobal {
					go func() {
						d, derr := probeDirect(ctx)
						directCh <- probeRes{d, derr}
					}()
				}
				if freeGlobal {
					exit, perr = kernel.probeExitFast(ctx)
				} else {
					exit, perr = probeViaProxy(ctx)
				}
				if perr != nil {
					lastErr = fmt.Errorf("节点 %s 隧道起来但出口不通：%v", n.CountryShort, perr)
					logf("✗ 出口验活不通：%v，换下一台", perr)
					if n.IP == freePick {
						pickFailed = true
					}
					kernel.stop("mihomo")
					kernel.stop("openvpn")
					continue
				}
				if !freeGlobal {
					// 写系统代理与直连反验收尾并行：反验只作日志
					// 明说，最多再等 2 秒，不拖住已验真的连接
					proxyDone := make(chan struct{}, 1)
					go func() { setSystemProxy(true, logf); proxyDone <- struct{}{} }()
					select {
					case dr := <-directCh:
						if dr.err == nil {
							if dr.out["ip"] == exit["ip"] {
								logf("⚠️ 不读系统代理的出口也是 %s，和家宽出口相同——可能有别的 VPN/残留路由在接管整机，本程序没加全局路由", dr.out["ip"])
							} else {
								logf("✅ 没全局：不读系统代理的出口是本机 %s，只有读系统代理的软件走家宽 %s", dr.out["ip"], exit["ip"])
							}
						}
					case <-time.After(2 * time.Second):
						logf("（没全局反验还没回，不等它，出口已由经代理回读确认）")
					}
					<-proxyDone
				}
				st.mu.Lock()
				st.Connected, st.Mode, st.Since, st.Country, st.ExitIP = true, "free", time.Now(), n.CountryShort, exit["ip"]
				st.FreeCurrentIP, st.FreeLastIP = n.IP, n.IP
				if freeGlobal {
					st.TunEffective, st.TunDetail = true, "免费连接全局模式已生效（整机走家宽，出口已回读）"
				} else {
					st.TunEffective, st.TunDetail = false, "免费连接系统代理模式（默认，只管读系统代理的软件；勾虚拟网卡重连才全局）"
				}
				st.mu.Unlock()
				saveState()
				via := "直连"
				if warp {
					via = "WARP前置"
				}
				modeNote := "系统代理模式"
				if freeGlobal {
					modeNote = "全局模式"
				}
				notes = append(notes, "已连免费节点 "+n.CountryShort+"（"+via+"，"+modeNote+"）")
				switch {
				case prevFreeIP != "" && freePick != "" && freePick != prevFreeIP && n.IP == prevFreeIP:
					stagef("%s", freeRestoreStage(pickLabel, prevLabel, exit["ip"], via))
					notes = append(notes, "点选的节点没连上，已恢复原来节点")
				case pickFailed && freePick != "" && n.IP != freePick:
					stagef("%s", freeAutoSwapStage(pickLabel, flagEmoji(n.CountryShort)+n.CountryShort+" "+n.IP, exit["ip"], via))
					notes = append(notes, "点选的节点没连上，自动换台连上")
				default:
					stagef("✅ 已连上：%s%s 出口 %s（%s）", flagEmoji(n.CountryShort), n.CountryShort, exit["ip"], via)
				}
				return map[string]any{"ok": true, "notes": notes, "exit_ip": exit["ip"], "country": n.CountryShort, "free_ip": n.IP}
			}
			if warp && laterPhaseNeedsWarp(phases, phaseIdx) {
				// 切换保活：后面恢复原节点还要走 WARP，进程不许停
				logf("WARP 阶段换了 %d 台都没通，WARP 保持不关（恢复原节点还要用）", tried)
			} else if warp {
				notes = append(notes, "WARP前置阶段换台未通，回退直连再试")
				logf("WARP 阶段换了 %d 台都没通，停 WARP 改直连", tried)
				kernel.stop("usque")
			}
		}
		failHead := "免费节点都试完了没通"
		if prevFreeIP != "" && freePick != "" && freePick != prevFreeIP {
			failHead = fmt.Sprintf("你点选的 %s 没连上，恢复原来节点 %s 也没成，现在是断开状态", pickLabel, prevLabel)
		} else if freePick != "" {
			failHead = fmt.Sprintf("你点选的 %s 没连上，自动换台也没通", pickLabel)
		}
		stagef("❌ %s（WARP 与直连都试过），看下面转发器记录和 openvpn/usque 日志", failHead)
		return map[string]any{"ok": false,
			"error": failHead + "：" + fmt.Sprint(lastErr) + "；转发器记录（WARP段成败）：" + kernel.forwarderLines(10) +
				"；usque日志：" + kernel.logTail("usque"),
			"notes": notes}
	}
	if req.Opts.TUN && !isAdmin() {
		return map[string]any{"ok": false,
			"error": "虚拟网卡（全局模式）要管理员权限：请关掉本程序右键以管理员身份运行，或取消勾选虚拟网卡改用系统代理"}
	}
	if len(scope) == 0 {
		return map[string]any{"ok": false, "error": "先粘贴订阅链接或节点链接导入"}
	}
	if req.HomeOnly && req.Selected == "" {
		home := scope[:0:0]
		for _, n := range scope {
			if !serverDirectExit(n.Group.kind(), n.Proxy) {
				home = append(home, n)
			}
		}
		if len(home) == 0 {
			return map[string]any{"ok": false, "error": "当前筛选里没有家宽节点（都是直连），换个组或先配对自己的服务器"}
		}
		logf("🏠 一键连最快（家宽）：只在 %d 个家宽节点里选，直连节点不参与", len(home))
		scope = home
	}
	stagef("【服务器】开始连接（筛选范围 %d 个）…", len(scope))
	// 内核预检：mihomo 缺失时逐个候选都会「内核没起来」，开连前明说一次
	if missing := kernel.missingKernelFiles("mihomo"); len(missing) > 0 {
		hint := missingKernelHint(missing)
		logf("❌ %s", hint)
		return map[string]any{"ok": false, "error": hint, "notes": notes}
	}
	// 候选顺序：手动点行只试该行 (按分组+节点名定位，跨组同名不串)；
	// 一键连接在当前筛选范围 (所有/某一组) 内按握手整圈排序逐个试 (安卓口径)
	uniq := uniqueScopedProxies(scope)
	var candIdx []int
	if req.Selected != "" {
		for i, n := range scope {
			if n.Proxy.Name == req.Selected && (req.SelectedGroup == "" || n.Group.ID == req.SelectedGroup) {
				candIdx = []int{i}
				break
			}
		}
	}
	if len(candIdx) == 0 {
		// 几百节点不全测：只测前 40 个选最快 (配对组在前)，限并发 8
		measureSet := uniq
		if len(measureSet) > 40 {
			measureSet = measureSet[:40]
		}
		logf("先测速选最快（只测前 %d 个，限并发）…", len(measureSet))
		lat := measureLatency(ctx, measureSet)
		ranked := rankByHandshake(measureSet, lat)
		pos := map[string]int{}
		for i, px := range uniq {
			pos[px.Name] = i
		}
		for _, px := range ranked {
			candIdx = append(candIdx, pos[px.Name])
		}
		if len(candIdx) > 8 { // 一键最多试 8 个最快的，不让用户干等整组
			candIdx = candIdx[:8]
		}
		if len(candIdx) > 0 {
			first := scope[candIdx[0]]
			hs := lat[uniq[candIdx[0]].Name].Handshake
			if hs >= 0 {
				notes = append(notes, fmt.Sprintf("自动选最快 %s · %s（握手整圈 %dms）",
					first.Group.displayName(), first.Proxy.Name, hs))
			} else {
				notes = append(notes, "自动选 "+first.Group.displayName()+" · "+first.Proxy.Name+"（测速没测成，逐个试连）")
			}
		}
	}
	var lastErr error
	for _, ci := range candIdx {
		if ctx.Err() != nil {
			kernel.StopAll()
			return map[string]any{"ok": false, "error": "已取消或超时"}
		}
		cand := scope[ci]
		stagef("【服务器】试连 %s · %s …", cand.Group.displayName(), cand.Proxy.Name)
		if serverDirectExit(cand.Group.kind(), cand.Proxy) {
			logf("⚠️ 这条是服务器直连：出口是服务器IP，不是家宽。想要家宽出口，断开后手动点带「家宽」字样的节点")
		}
		ordered := []Proxy{uniq[ci]}
		for i, px := range uniq {
			if i != ci {
				ordered = append(ordered, px)
			}
		}
		if req.Opts.TUN && !isAdmin() {
			return map[string]any{"ok": false,
				"error": "虚拟网卡（全局模式）要管理员权限：请关掉本程序，右键图标选「以管理员身份运行」再连接；或改用系统代理（只管浏览器）",
				"notes": notes}
		}
		yaml := mihomoYAML(ordered, req.Opts)
		if err := kernel.StartMihomo(ctx, yaml, logf); err != nil {
			lastErr = err
			logf("✗ 内核没起来：%v，换下一个", err)
			continue
		}
		tunDetail := "系统代理模式（虚拟网卡未启用，只管读系统代理的软件）"
		if req.Opts.TUN {
			detail, verr := verifyTunEffective(ctx, logf)
			if verr != nil {
				kernel.StopAll()
				return map[string]any{"ok": false,
					"error": "虚拟网卡没真生效，已停下不报假通：" + verr.Error() + "。请确认以管理员运行、没有别的 VPN 占网卡后重试，或改用系统代理",
					"notes": notes}
			}
			tunDetail = detail
			notes = append(notes, "✅ "+detail)
			logf("✅ %s", detail)
		}
		if req.Opts.SysProxy && !req.Opts.TUN {
			setSystemProxy(true, logf)
		}
		// 验活：经代理回读出口，通了才算已连接
		logf("内核起来了，验出口…")
		exit, err := probeViaProxy(ctx)
		if err != nil {
			// 内核日志里有明确报错 (如 Wendy 的 501 CONNECT) 时
			// 翻译成大白话显示，别只报「出口不通」
			if hint := explainExitFailure(kernel.logTailN("mihomo", 40)); hint != "" {
				lastErr = fmt.Errorf("%s · %s 出口不通：%s", cand.Group.displayName(), cand.Proxy.Name, hint)
				logf("✗ 出口不通：%s，换下一个", hint)
			} else {
				lastErr = fmt.Errorf("%s · %s 出口不通：%v", cand.Group.displayName(), cand.Proxy.Name, err)
				// 验活错误细节进日志 (2026-12-30 21:10 导入节点反馈)：
				// 只报「出口不通」分不清节点死、协议参数不对还是被重置
				logf("✗ 出口不通（%v），换下一个", err)
			}
			kernel.StopAll()
			continue
		}
		if req.Opts.TUN {
			// 数据面闸门 (v0.5.9)：网卡/路由回读过不等于流量真走，
			// 真机 curl 出口仍本机就是这么漏的。发不读系统代理的
			// 请求查出口，必须与代理出口一致才报已连接；路由刚
			// 接管时给几秒 settle 重试，对不上停下明说不报假通。
			logf("验全局：发不读系统代理的请求查出口（命令行/游戏同理），须与代理出口一致…")
			var direct map[string]string
			var derr error
			for i := 0; i < 4; i++ {
				direct, derr = probeDirect(ctx)
				if derr == nil && direct["ip"] == exit["ip"] {
					break
				}
				select {
				case <-ctx.Done():
					kernel.StopAll()
					return map[string]any{"ok": false, "error": "已取消或超时"}
				case <-time.After(2 * time.Second):
				}
			}
			if derr != nil || direct["ip"] != exit["ip"] {
				dip := "没查到"
				if derr == nil {
					dip = direct["ip"]
				} else {
					dip += "（" + derr.Error() + "）"
				}
				kernel.StopAll()
				return map[string]any{"ok": false,
					"error": fmt.Sprintf("全局没真生效，已停下不报假通：浏览器（经代理）出口 %s，但不读系统代理的请求出口 %s，说明流量绕过了虚拟网卡。请确认以管理员运行、关掉别的 VPN 后重连；还不行点问题反馈发日志，或改用系统代理", exit["ip"], dip),
					"notes": notes}
			}
			logf("✅ 全局验活通过：不读系统代理的请求出口也是 %s，所有软件都走当前节点（任意节点都可全局，不只家宽）", direct["ip"])
			notes = append(notes, "✅ 全局验活通过：不读系统代理的请求出口也是 "+direct["ip"])
		}
		if req.Opts.SysProxy && !req.Opts.TUN {
			notes = append(notes, "系统代理已开（浏览器走当前节点）")
		}
		st.mu.Lock()
		st.Connected, st.Mode, st.Since, st.ExitIP, st.Country = true, req.Mode, time.Now(), exit["ip"], exit["loc"]
		st.Selected, st.SelectedGroup = cand.Proxy.Name, cand.Group.ID
		st.Active = cand.GroupIndex
		st.Proxies, st.SubURL = cand.Group.Proxies, cand.Group.SubURL
		st.TunEffective, st.TunDetail = req.Opts.TUN, tunDetail
		st.mu.Unlock()
		saveState()
		stagef("✅ 已连上：%s 出口 %s（%s）", cand.Proxy.Name, exit["ip"], tunDetail)
		startServerKeepalive() // 存续期保活探活，掉线自动重连 (v0.6.16)
		return map[string]any{"ok": true, "notes": notes, "exit_ip": exit["ip"],
			"country": exit["loc"], "selected": cand.Proxy.Name, "selected_group": cand.Group.ID}
	}
	if req.Selected != "" {
		// 手动点选只试一台是设计，但措辞要明说，免得以为整组都试过
		logf("❌ 你点选的这台没通（手动点选只试这一台）。想让程序自动换台试，用「一键连最快」；这条订阅刚导入的话，先更新一次订阅再试")
	} else {
		logf("❌ 候选节点都试完了没通")
	}
	return map[string]any{"ok": false,
		"error": fmt.Sprint(lastErr) + "；日志：" + kernel.logTail("mihomo"),
		"notes": notes}
}

// apiLatency 按当前筛选范围测速，结果按「分组ID|节点名」回，前端逐行对号
func apiLatency(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GroupFilter string
		Keys        []string // 只测页面上看得见的行 (分组ID|节点名)，几百节点不全测
		All         bool     // 一键测速 (v0.5.1)：当前筛选范围全部节点真连接测
		Stream      bool     // 流式回填 (v0.5.2)：SSE 逐个推，通一个显示一个
	}
	json.NewDecoder(r.Body).Decode(&req)
	st.mu.Lock()
	filter := req.GroupFilter
	if filter == "" {
		filter = st.GroupFilter
	}
	scope := scopedNodesLocked(filter)
	st.mu.Unlock()
	if len(req.Keys) > 0 {
		want := map[string]bool{}
		for _, k := range req.Keys {
			want[k] = true
		}
		filtered := scope[:0]
		for _, n := range scope {
			if want[latencyKey(n.Group.ID, n.Proxy.Name)] {
				filtered = append(filtered, n)
			}
		}
		scope = filtered
	}
	capN := 60
	if req.All {
		capN = 500 // 一键测速放宽，并发仍限8不打满
	}
	if len(scope) > capN {
		scope = scope[:capN]
	}
	uniq := uniqueScopedProxies(scope)
	keyOf := map[string]string{} // uniq 节点名 -> 前端 key (分组ID|节点名)
	for i, n := range scope {
		keyOf[uniq[i].Name] = latencyKey(n.Group.ID, n.Proxy.Name)
	}
	if req.Stream {
		// SSE 流式 (v0.5.2)：测完一个推一个，前端逐行回填+进度计数，
		// 不等几百个全测完 (v2rayN 习惯)。最后一帧 done 带汇总。
		fl, _ := w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		var mu sync.Mutex
		done, okN := 0, 0
		send := func(v any) {
			mu.Lock()
			defer mu.Unlock()
			b, _ := json.Marshal(v)
			fmt.Fprintf(w, "data: %s\n\n", b)
			if fl != nil {
				fl.Flush()
			}
		}
		measureLatencyStream(newLatencyCtx(), uniq, func(name string, r latencyResult) {
			mu.Lock()
			done++
			if r.Handshake >= 0 {
				okN++
			}
			d, ok := done, okN
			mu.Unlock()
			send(map[string]any{"key": keyOf[name], "result": r,
				"done": d, "total": len(scope), "ok_count": ok})
		})
		mu.Lock()
		d, ok := done, okN
		mu.Unlock()
		send(map[string]any{"finished": true, "tested": d, "total": len(scope), "ok_count": ok})
		return
	}
	lat := measureLatency(newLatencyCtx(), uniq)
	out := map[string]latencyResult{}
	for i, n := range scope {
		out[latencyKey(n.Group.ID, n.Proxy.Name)] = lat[uniq[i].Name]
	}
	okN := 0
	for _, v := range out {
		if v.Handshake >= 0 {
			okN++
		}
	}
	jsonOut(w, map[string]any{"ok": true, "latency": out, "tested": len(out), "ok_count": okN})
}

// apiElevate 勾虚拟网卡但非管理员时一键提权重启 (v0.5.6)：
// 旧版勾选只是存开关，不弹 UAC、连接时才报错或被互斥静默关掉。
func apiElevate(w http.ResponseWriter, r *http.Request) {
	if isAdmin() {
		jsonOut(w, map[string]any{"ok": true, "admin": true, "detail": "已经是管理员运行，虚拟网卡连接后生效"})
		return
	}
	stopKeepalive()
	jobCancel()
	cancelLatency()
	kernel.StopAll()
	setSystemProxy(false)
	saveState()
	if err := relaunchElevated(); err != nil {
		jsonOut(w, map[string]any{"ok": false, "admin": false,
			"error": "提权没成（" + err.Error() + "）：请关掉本程序，右键图标选「以管理员身份运行」"})
		return
	}
	jsonOut(w, map[string]any{"ok": true, "admin": false, "restarting": true,
		"detail": "已弹管理员确认，确认后程序以管理员重启，页面稍等自动恢复"})
	go func() {
		time.Sleep(900 * time.Millisecond)
		os.Exit(0)
	}()
}

func apiDisconnect(w http.ResponseWriter, r *http.Request) {
	// v0.5.0 断开全清：取消任务→杀全部内核(含残留)→清路由→关系统代理
	// →状态清零回读。旧版只杀进程，def1 路由残留=断开不管用。
	stopKeepalive() // 手动断开立即停保活，代次作废在途重连 (v0.6.16)
	jobCancel()
	cancelLatency()
	kernel.StopAll() // 内含残留清理+路由清理+关系统代理
	setSystemProxy(false)
	st.mu.Lock()
	st.Connected, st.ExitIP, st.Country, st.Mode = false, "", "", ""
	st.FreeCurrentIP = ""
	st.TunEffective, st.TunDetail = false, ""
	st.Health, st.HealthDetail = "", ""
	st.mu.Unlock()
	job.clearProgress() // 断开立即清进度区，不显示上次已连上 (v0.6.20-beta)
	jsonOut(w, map[string]any{"ok": true, "connected": false,
		"detail": "✅ 已断开：内核/路由/系统代理已清，现在是直连"})
}

func openBrowser() {
	url := "http://" + listen
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		exec.Command("open", url).Start()
	default:
		exec.Command("xdg-open", url).Start()
	}
}

// startupFailMessage 本地界面（127.0.0.1:18089）起不来时的弹窗文案。
func startupFailMessage(err error) string {
	return "云上老兵·家宽 没能启动本地界面（" + listen + " 被占用或被拦截）。\n\n" +
		"多半是旧版还在运行：先看系统托盘有没有「家宽」图标，有就从托盘打开主窗口，或退出旧版后再开本版。\n\n" +
		"错误：" + fmt.Sprint(err)
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, uiHTML)
	})
	mux.HandleFunc("/icon.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(iconPNG)
	})
	loadState()         // 恢复配对服务器/节点/开关/上次Tab
	healResidualProxy() // 启动自愈：清上次杀进程/崩溃残留的系统代理 (v0.6.8)
	mux.HandleFunc("/api/status", apiStatus)
	mux.HandleFunc("/api/prefs", apiPrefs)
	mux.HandleFunc("/api/select-server", apiSelectServer)
	mux.HandleFunc("/api/rename-group", apiRenameGroup)
	mux.HandleFunc("/api/delete-group", apiDeleteGroup)
	mux.HandleFunc("/api/update-group", apiUpdateGroup)
	mux.HandleFunc("/api/refresh-subscription", apiRefreshSubscription)
	mux.HandleFunc("/api/nodes", apiNodes)
	mux.HandleFunc("/api/free-latency", apiFreeLatency)
	mux.HandleFunc("/api/pair", apiPair)
	mux.HandleFunc("/api/connect", apiConnect)
	mux.HandleFunc("/api/latency", apiLatency)
	mux.HandleFunc("/api/disconnect", apiDisconnect)
	mux.HandleFunc("/api/elevate", apiElevate)
	mux.HandleFunc("/api/check-global", apiCheckGlobal)
	mux.HandleFunc("/api/progress", apiProgress)
	mux.HandleFunc("/api/cancel-connect", apiCancelConnect)
	mux.HandleFunc("/api/exit-nodes", apiExitNodes)
	mux.HandleFunc("/api/switch-exit", apiSwitchExit)
	mux.HandleFunc("/api/import", apiPair)
	mux.HandleFunc("/api/update", apiUpdate)
	mux.HandleFunc("/api/clone-node", apiCloneNode)
	mux.HandleFunc("/api/delete-node", apiDeleteNode)
	mux.HandleFunc("/api/restore-nodes", apiRestoreNodes)
	mux.HandleFunc("/api/cf-domain-sync", apiCFDomainSync)
	go func() {
		var lastErr error
		for i := 0; i < 60; i++ {
			ln, err := net.Listen("tcp", listen)
			if err == nil {
				// 本实例拿到 UI 端口才清残留内核 (v0.6.11)：双开时
				// 拿不到端口的实例不清理，不误杀对方正在用的内核。
				// 清理行与代理自愈同通道进复制日志；无残留不刷屏。
				go func() {
					note := func(format string, args ...any) {
						job.noteStartup(fmt.Sprintf(format, args...))
					}
					if err := kernel.ensureMihomoPortsFree(context.Background(), note); err != nil &&
						err != errPortManaged {
						note("⚠️ 启动清残留没清干净：%v，连接时会再清一次", err)
					}
				}()
				if serr := http.Serve(ln, mux); serr != nil {
					showStartupError(startupFailMessage(serr))
				}
				return
			}
			lastErr = err
			time.Sleep(500 * time.Millisecond)
		}
		// v0.6.9 起主 exe 是 GUI 子系统（不弹黑窗口），stdout 无处可去：
		// 本地界面起不来必须弹窗明说，不能让用户对着死页面猜。
		showStartupError(startupFailMessage(lastErr))
	}()
	fmt.Println("云上老兵·家宽 Windows", version, "http://"+listen)

	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		systray.Run(func() {
			systray.SetIcon(iconICO)
			systray.SetTitle("家宽")
			systray.SetTooltip("云上老兵·家宽")
			mOpen := systray.AddMenuItem("打开主窗口", "")
			mKR := systray.AddMenuItem("换出口：韩国", "")
			mJP := systray.AddMenuItem("换出口：日本", "")
			mOff := systray.AddMenuItem("断开", "")
			systray.AddSeparator()
			mQuit := systray.AddMenuItem("退出", "")
			go func() {
				for {
					select {
					case <-mOpen.ClickedCh:
						openBrowser()
					case <-mKR.ClickedCh:
						go doSwitchExit("KR", "")
					case <-mJP.ClickedCh:
						go doSwitchExit("JP", "")
					case <-mOff.ClickedCh:
						stopKeepalive()
						jobCancel()
						kernel.StopAll()
						st.mu.Lock()
						st.Connected, st.ExitIP, st.Country = false, "", ""
						st.Health, st.HealthDetail = "", ""
						st.mu.Unlock()
						job.clearProgress()
					case <-mQuit.ClickedCh:
						stopKeepalive()
						kernel.StopAll() // 杀内核子进程+关系统代理
						systray.Quit()
						os.Exit(0) // 主进程彻底退出，不留残留
					}
				}
			}()
			openBrowser()
		}, func() {})
	} else {
		select {}
	}
}
