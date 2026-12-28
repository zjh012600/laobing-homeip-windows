package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// 克隆改优选 (v0.6.13 内测)：只对能套 Cloudflare 的 VMess-WS 与
// VLESS HTTPUpgrade 节点显示。复制节点，只改入口地址 (老兵优选
// lb1–lb8 或手填)、橙云域名与端口 (VMess 2086 / HTTPUpgrade 2087，
// CF 支持的端口)；UUID、路径等凭据字段原样保留。优选只换入口，
// 出口仍是源站。
//
// v0.6.14：橙云域名按组记住 (SavedServer.CFDomain，随加密落盘)，
// 同组再克隆自动预填；一键生成 lb1–lb8 八条（已有跳过）；
// 自家面板配对组填/改域名后异步写回面板
// (POST {面板}/app/{凭据}/cf-domain)，其它设备不用再填；
// 第三方导入组只记本机。界面文案大白话，不出现技术字段名。
var preferredHosts = []string{
	"lb1.nishuonishuo.ccwu.cc", "lb2.nishuonishuo.ccwu.cc",
	"lb3.nishuonishuo.ccwu.cc", "lb4.nishuonishuo.ccwu.cc",
	"lb5.nishuonishuo.ccwu.cc", "lb6.nishuonishuo.ccwu.cc",
	"lb7.nishuonishuo.ccwu.cc", "lb8.nishuonishuo.ccwu.cc",
}

// clonePreselect 克隆弹窗入口下拉的预选值 (v0.6.15)：源节点已是
// lb1–lb8 入口就预选它自己（修真机 bug：点 lb3 节点弹窗却显示
// lb1，顺手保存还会误生成重复 lb1）；源节点是手填入口克隆出来的
// 预选「手填」并带回原地址；普通直连节点默认 lb1。返回
// (下拉值, 手填框内容)，下拉值为空表示选「手填…」。
func clonePreselect(p Proxy) (addr, custom string) {
	server := strings.TrimSpace(strings.ToLower(p.Server))
	for _, h := range preferredHosts {
		if server == h {
			return h, ""
		}
	}
	if p.Cloned && server != "" {
		return "", server
	}
	return preferredHosts[0], ""
}

func canClonePreferred(p Proxy) bool {
	if p.Type == "vmess" && p.Network == "ws" {
		return true
	}
	return p.Type == "vless" && (p.HttpUpgrade || p.Network == "httpupgrade")
}

func clonePort(p Proxy) int {
	if p.Type == "vmess" {
		return 2086
	}
	return 2087
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)

// normalizeCFDomain 用户填的橙云域名收拾干净：容忍粘了 https://、
// 尾巴带路径/端口/点。收拾完仍不对由 validCFDomain 拦。
func normalizeCFDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, ". ")
}

func validCFDomain(s string) bool { return hostRe.MatchString(s) }

// prefillCFDomain 克隆弹窗预填优先级：源节点自带（面板已预填）
// > 本组记住的 > 空。面板预填组克隆零填写，只选入口。
func prefillCFDomain(srcDomain, remembered string) string {
	if d := normalizeCFDomain(srcDomain); d != "" {
		return d
	}
	return normalizeCFDomain(remembered)
}

// maskCFDomain 域名进日志/提示前打码，不留明文全量：cf.example.com -> c***.com
func maskCFDomain(d string) string {
	d = normalizeCFDomain(d)
	if d == "" {
		return "***"
	}
	parts := strings.Split(d, ".")
	head := parts[0]
	if len(head) > 1 {
		head = head[:1]
	}
	return head + "***." + parts[len(parts)-1]
}

// clonePreferred 复制 p 改优选入口；address=入口地址，domain=橙云域名。
func clonePreferred(p Proxy, address, domain string) (Proxy, error) {
	if !canClonePreferred(p) {
		return Proxy{}, fmt.Errorf("这个节点套不了 Cloudflare，只有 VMess 和 VLESS HTTPUpgrade 能克隆改优选")
	}
	address = strings.TrimSpace(strings.ToLower(address))
	domain = normalizeCFDomain(domain)
	if !hostRe.MatchString(address) {
		return Proxy{}, fmt.Errorf("入口地址不对，选 lb1–lb8 或手填一个域名")
	}
	if !validCFDomain(domain) {
		return Proxy{}, fmt.Errorf("先填你的橙云域名（在 Cloudflare 开了橙色云朵的那个，只填一次，之后自动记住）")
	}
	c := p
	c.Server = address
	c.Port = clonePort(p)
	c.Host = domain
	if c.SNI != "" || c.TLS || c.Security == "tls" {
		c.SNI = domain
	}
	short := strings.Split(address, ".")[0]
	c.Name = p.Name + " · 优选 " + short
	c.Cloned = true
	return c, nil
}

// generatePreferredClones 一键生成 lb1–lb8 八条：同名、或同入口
// 地址+端口+协议的已有节点跳过不重复（VMess 与 HTTPUpgrade 端口
// 不同，互不挡）。域名为空/不对直接报错，不生成空域名节点。
func generatePreferredClones(existing []Proxy, src Proxy, domain string) (added []Proxy, skipped int, err error) {
	domain = normalizeCFDomain(domain)
	if !validCFDomain(domain) {
		return nil, 0, fmt.Errorf("先填你的橙云域名（只填一次，之后自动记住），再一键生成")
	}
	if !canClonePreferred(src) {
		return nil, 0, fmt.Errorf("这个节点套不了 Cloudflare，只有 VMess 和 VLESS HTTPUpgrade 能克隆改优选")
	}
	names := map[string]bool{}
	addrs := map[string]bool{}
	addrKey := func(p Proxy) string {
		return fmt.Sprintf("%s|%s|%d", p.Type, strings.ToLower(p.Server), p.Port)
	}
	for _, px := range existing {
		names[px.Name] = true
		addrs[addrKey(px)] = true
	}
	for _, addr := range preferredHosts {
		c, e := clonePreferred(src, addr, domain)
		if e != nil {
			return nil, 0, e
		}
		if names[c.Name] || addrs[addrKey(c)] {
			skipped++
			continue
		}
		names[c.Name] = true
		addrs[addrKey(c)] = true
		added = append(added, c)
	}
	return added, skipped, nil
}

// duplicateClone 单条克隆去重 (v0.6.15)：同组已有同协议、同入口、
// 同端口、同橙云域名、同凭据与路径的节点（含源节点本身，如点
// lb3 节点预选 lb3 直接保存），返回已有节点名，不再生成重复条。
// 凭据/域名不同的是真不同的节点，不挡。一键生成的去重在
// generatePreferredClones（同名或同入口跳过）。
func duplicateClone(existing []Proxy, c Proxy) (string, bool) {
	for _, px := range existing {
		if px.Type == c.Type && px.Port == c.Port &&
			strings.EqualFold(px.Server, c.Server) &&
			strings.EqualFold(px.Host, c.Host) &&
			px.UUID == c.UUID && px.Path == c.Path {
			return px.Name, true
		}
	}
	return "", false
}

// shouldWriteBackCFDomain 是否把域名写回面板：只有自家面板配对组；
// 域名与源节点自带的一样说明面板已经有了（预填），不用回写；
// 用户新填/改的、或本机记住但面板还没有的，都写回（顺带重试上次失败）。
func shouldWriteBackCFDomain(g SavedServer, domain, srcDomain string) bool {
	if g.kind() != "panel" {
		return false
	}
	domain = normalizeCFDomain(domain)
	return domain != "" && domain != normalizeCFDomain(srcDomain)
}

// writeBackCFDomain 把橙云域名写回自家面板：
// POST {面板base}/app/{凭据}/cf-domain {"domain":"..."}，成功 {"ok":true}。
// 返回 attempted=false 表示这组不写回（第三方导入组），不是失败。
func writeBackCFDomain(g SavedServer, domain string) (attempted bool, err error) {
	if g.kind() != "panel" {
		return false, nil
	}
	base, token, ok := panelBaseTokenForGroup(g)
	if !ok {
		return true, fmt.Errorf("找不到这台服务器的面板地址")
	}
	raw, _ := json.Marshal(map[string]string{"domain": normalizeCFDomain(domain)})
	b, err := panelHTTP("POST", base+"/app/"+token+"/cf-domain", string(raw))
	if err != nil {
		return true, err
	}
	var d struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal(b, &d) != nil || !d.OK {
		return true, fmt.Errorf("面板没有确认收到")
	}
	return true, nil
}

// 橙云域名写回是异步的：克隆先落盘返回，写回结果经
// /api/cf-domain-sync 通知前端弹提示，日志里也记一行（域名打码）。
var cfSync struct {
	mu      sync.Mutex
	pending bool
	notice  string
}

// startCFDomainSync 异步写回面板；返回是否已启动（前端据此轮询结果）。
// 失败不挡克隆：本机已经记住，提示里明说。
func startCFDomainSync(g SavedServer, domain string) bool {
	if g.kind() != "panel" {
		return false
	}
	cfSync.mu.Lock()
	cfSync.pending = true
	cfSync.notice = ""
	cfSync.mu.Unlock()
	go func() {
		_, err := writeBackCFDomain(g, domain)
		var notice string
		if err != nil {
			reason := strings.ReplaceAll(err.Error(), normalizeCFDomain(domain), maskCFDomain(domain))
			notice = "⚠️ 橙云域名已记住本机，写回面板失败（" + reason + "），克隆节点照常能用"
			job.note("橙云域名 %s 已记住本机，写回面板失败：%s", maskCFDomain(domain), reason)
		} else {
			notice = "✅ 已同步到面板，其它设备不用再填橙云域名"
			job.note("橙云域名 %s 已同步到面板，其它设备不用再填", maskCFDomain(domain))
		}
		cfSync.mu.Lock()
		cfSync.pending = false
		cfSync.notice = notice
		cfSync.mu.Unlock()
	}()
	return true
}

// apiCFDomainSync 前端轮询写回结果：notice 读一次就清，不重复弹。
func apiCFDomainSync(w http.ResponseWriter, r *http.Request) {
	cfSync.mu.Lock()
	pending, notice := cfSync.pending, cfSync.notice
	cfSync.notice = ""
	cfSync.mu.Unlock()
	jsonOut(w, map[string]any{"ok": true, "pending": pending, "notice": notice})
}

// apiCloneNode 克隆改优选：单条（选入口）或一键生成 lb1–lb8（All）。
// 新节点并入同组列表落盘，可测速连接；更新订阅时克隆节点保留
// (refreshGroupInPlace)。橙云域名按组记住，面板组异步写回。
func apiCloneNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GroupID, Name, Address, Domain string
		All                            bool
	}
	json.NewDecoder(r.Body).Decode(&req)
	domain := normalizeCFDomain(req.Domain)
	if !validCFDomain(domain) {
		jsonOut(w, map[string]any{"ok": false,
			"error": "先填你的橙云域名（只填一次，之后自动记住），再生成优选节点"})
		return
	}
	st.mu.Lock()
	idx := groupIndexLocked(req.GroupID)
	if idx < 0 {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false, "error": "这一组已经不在了，刷新页面看看"})
		return
	}
	g := &st.Servers[idx]
	var src *Proxy
	for i := range g.Proxies {
		if g.Proxies[i].Name == req.Name {
			src = &g.Proxies[i]
			break
		}
	}
	if src == nil {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false, "error": "这个节点已经不在了，刷新页面看看"})
		return
	}
	srcCopy, srcDomain := *src, src.Host
	var added []Proxy
	skipped := 0
	duplicateName := ""
	if req.All {
		var err error
		added, skipped, err = generatePreferredClones(g.Proxies, srcCopy, domain)
		if err != nil {
			st.mu.Unlock()
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	} else {
		clone, err := clonePreferred(srcCopy, req.Address, domain)
		if err != nil {
			st.mu.Unlock()
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if dup, ok := duplicateClone(g.Proxies, clone); ok {
			// 这个入口已经有了，不重复生成（橙云域名照常记住/写回）
			duplicateName, skipped = dup, 1
		} else {
			// 同名克隆加序号，避免 mihomo 重名串台
			base, n := clone.Name, 2
			taken := map[string]bool{}
			for _, px := range g.Proxies {
				taken[px.Name] = true
			}
			for taken[clone.Name] {
				clone.Name = fmt.Sprintf("%s (%d)", base, n)
				n++
			}
			added = []Proxy{clone}
		}
	}
	g.Proxies = append(g.Proxies, added...)
	g.CFDomain = domain // 按组记住，下次自动预填
	groupCopy := *g
	if st.Active == idx {
		st.Proxies = g.Proxies
	}
	groups, filter := groupsPayload(), st.GroupFilter
	st.mu.Unlock()
	saveState()
	syncPending := false
	if shouldWriteBackCFDomain(groupCopy, domain, srcDomain) {
		syncPending = startCFDomainSync(groupCopy, domain)
	}
	names := []string{}
	for _, px := range added {
		names = append(names, px.Name)
	}
	name := duplicateName
	if len(names) > 0 {
		name = names[0]
	}
	jsonOut(w, map[string]any{"ok": true, "name": name, "names": names,
		"added": len(added), "skipped": skipped, "duplicate": duplicateName != "",
		"sync_pending": syncPending, "groups": groups, "filter": filter})
}
