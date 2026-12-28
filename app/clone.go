package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// 克隆改优选 (v0.6.13 内测)：只对能套 Cloudflare 的 VMess-WS 与
// VLESS HTTPUpgrade 节点显示。复制节点，只改入口地址 (老兵优选
// lb1–lb8 或手填)、Host/SNI (用户自己的橙云域名) 与端口
// (VMess 2086 / HTTPUpgrade 2087，CF 支持的端口)；UUID、路径等
// 凭据字段原样保留。优选只换入口，出口仍是源站。
var preferredHosts = []string{
	"lb1.nishuonishuo.ccwu.cc", "lb2.nishuonishuo.ccwu.cc",
	"lb3.nishuonishuo.ccwu.cc", "lb4.nishuonishuo.ccwu.cc",
	"lb5.nishuonishuo.ccwu.cc", "lb6.nishuonishuo.ccwu.cc",
	"lb7.nishuonishuo.ccwu.cc", "lb8.nishuonishuo.ccwu.cc",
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

// clonePreferred 复制 p 改优选入口；address=入口地址，host=橙云域名。
func clonePreferred(p Proxy, address, host string) (Proxy, error) {
	if !canClonePreferred(p) {
		return Proxy{}, fmt.Errorf("这个节点套不了 Cloudflare，只有 VMess 和 VLESS HTTPUpgrade 能克隆改优选")
	}
	address = strings.TrimSpace(strings.ToLower(address))
	host = strings.TrimSpace(strings.ToLower(host))
	if !hostRe.MatchString(address) {
		return Proxy{}, fmt.Errorf("入口地址不对，选 lb1–lb8 或手填一个域名")
	}
	if !hostRe.MatchString(host) {
		return Proxy{}, fmt.Errorf("Host 要填你自己的橙云域名（在 Cloudflare 开了橙色云朵的那个）")
	}
	c := p
	c.Server = address
	c.Port = clonePort(p)
	c.Host = host
	if c.SNI != "" || c.TLS || c.Security == "tls" {
		c.SNI = host
	}
	short := strings.Split(address, ".")[0]
	c.Name = p.Name + " · 优选 " + short
	c.Cloned = true
	return c, nil
}

// apiCloneNode 克隆改优选：新节点并入同组列表落盘，可测速连接；
// 更新订阅时克隆节点保留 (refreshGroupInPlace)。
func apiCloneNode(w http.ResponseWriter, r *http.Request) {
	var req struct{ GroupID, Name, Address, Host string }
	json.NewDecoder(r.Body).Decode(&req)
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
	clone, err := clonePreferred(*src, req.Address, req.Host)
	if err != nil {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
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
	g.Proxies = append(g.Proxies, clone)
	if st.Active == idx {
		st.Proxies = g.Proxies
	}
	groups, filter := groupsPayload(), st.GroupFilter
	st.mu.Unlock()
	saveState()
	jsonOut(w, map[string]any{"ok": true, "name": clone.Name, "groups": groups, "filter": filter})
}
