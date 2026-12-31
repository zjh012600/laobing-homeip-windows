package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// 单条节点删除 (v0.6.15)：面板预填后订阅自动带优选节点
// (VMess 8 条、HTTPUpgrade 再 8 条)，加本地克隆行，多余的删不掉。
// 两类分开处理：
//   - 克隆生成的本地节点：真删除，更新订阅不回来（刷新只保留
//     还在列表里的克隆行，删掉的自然不再并入）。
//   - 订阅自带节点（面板优选/原有协议/第三方导入）：本机隐藏，
//     墓碑 (SavedServer.Deleted) 随状态加密落盘，更新订阅后同
//     标识不复活；面板/订阅里还在，组头「恢复已删除节点」可找回。
//
// 隐藏节点仍留在 g.Proxies 里（只是不下发、不计数、不测速、
// 不参与一键连最快），恢复时立刻回来，不用等下次更新订阅。
// 墓碑标识 = 名称+协议+地址+端口：订阅刷新后同一条节点标识不变；
// 面板改名/换地址等于新节点，会重新出现（用户再删一次即可）。

func nodeTombstoneKey(p Proxy) string {
	return fmt.Sprintf("%s|%s|%s|%d", p.Name, p.Type,
		strings.ToLower(strings.TrimSpace(p.Server)), p.Port)
}

func (g SavedServer) deletedSet() map[string]bool {
	set := map[string]bool{}
	for _, k := range g.Deleted {
		set[k] = true
	}
	return set
}

// visibleProxies 用户看得见的节点（扣掉本机删除隐藏的订阅节点）。
// 组头条数、列表、测速、一键连最快都只认这一份。
func (g SavedServer) visibleProxies() []Proxy {
	set := g.deletedSet()
	out := []Proxy{}
	for _, px := range g.Proxies {
		if !set[nodeTombstoneKey(px)] {
			out = append(out, px)
		}
	}
	return out
}

// deletedProxies 本机删除隐藏、当前清单里还在的订阅节点（可恢复）。
// 订阅里已经没了的墓碑不计数、不显示，恢复全部时一并清掉。
func (g SavedServer) deletedProxies() []Proxy {
	set := g.deletedSet()
	out := []Proxy{}
	for _, px := range g.Proxies {
		if set[nodeTombstoneKey(px)] {
			out = append(out, px)
		}
	}
	return out
}

// mergeRefreshedProxies 更新订阅/重新导入后合并：新订阅节点 +
// 本地克隆行保留。墓碑不靠这里过滤（隐藏在 visibleProxies），
// 所以删掉的订阅节点刷新后仍隐藏、克隆行删掉后不再并入。
func mergeRefreshedProxies(old SavedServer, incoming []Proxy) []Proxy {
	merged := append([]Proxy(nil), incoming...)
	taken := map[string]bool{}
	for _, px := range merged {
		taken[px.Name] = true
	}
	for _, px := range old.Proxies {
		if px.Cloned && !taken[px.Name] {
			merged = append(merged, px)
		}
	}
	return merged
}

// apiDeleteNode 删除一条节点：克隆行真删除，订阅行本机隐藏。
// 正在连接的节点拦下明说，不偷偷断开。
func apiDeleteNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GroupID, Name, Type, Server string
		Port                        int
	}
	json.NewDecoder(r.Body).Decode(&req)
	st.mu.Lock()
	idx := groupIndexLocked(req.GroupID)
	if idx < 0 {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false, "error": "这一组已经不在了，刷新页面看看"})
		return
	}
	g := &st.Servers[idx]
	key := nodeTombstoneKey(Proxy{Name: req.Name, Type: req.Type, Server: req.Server, Port: req.Port})
	set := g.deletedSet()
	found := -1
	for i, px := range g.Proxies {
		if nodeTombstoneKey(px) == key && !set[key] {
			found = i
			break
		}
	}
	if found < 0 {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false, "error": "这个节点已经不在了，刷新页面看看"})
		return
	}
	px := g.Proxies[found]
	if st.Connected && st.Mode == "server" &&
		st.SelectedGroup == req.GroupID && st.Selected == px.Name {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false,
			"error": "这条正在连接，先断开连接再删除"})
		return
	}
	if px.Cloned {
		g.Proxies = append(g.Proxies[:found], g.Proxies[found+1:]...)
	} else {
		g.Deleted = append(g.Deleted, key)
	}
	if st.SelectedGroup == req.GroupID && st.Selected == px.Name {
		st.Selected, st.SelectedGroup = "", ""
	}
	if st.Active == idx {
		st.Proxies = g.Proxies
	}
	groups, filter := groupsPayload(), st.GroupFilter
	connected := st.Connected
	st.mu.Unlock()
	if !connected {
		job.clearStaleSuccessProgress() // 删节点后不留上次已连上文案
	}
	saveState()
	jsonOut(w, map[string]any{"ok": true, "name": px.Name, "cloned": px.Cloned,
		"groups": groups, "filter": filter})
}

// apiRestoreNodes 恢复本机删除的订阅节点：Key 非空恢复一条，
// Key 空恢复全部（连订阅里已没了的旧墓碑一并清掉）。
func apiRestoreNodes(w http.ResponseWriter, r *http.Request) {
	var req struct{ GroupID, Key string }
	json.NewDecoder(r.Body).Decode(&req)
	st.mu.Lock()
	idx := groupIndexLocked(req.GroupID)
	if idx < 0 {
		st.mu.Unlock()
		jsonOut(w, map[string]any{"ok": false, "error": "这一组已经不在了，刷新页面看看"})
		return
	}
	g := &st.Servers[idx]
	restored := 0
	if req.Key == "" {
		restored = len(g.deletedProxies())
		g.Deleted = nil
	} else {
		kept := g.Deleted[:0]
		for _, k := range g.Deleted {
			if k == req.Key {
				restored++
			} else {
				kept = append(kept, k)
			}
		}
		g.Deleted = kept
		if restored == 0 {
			st.mu.Unlock()
			jsonOut(w, map[string]any{"ok": false, "error": "这条已经恢复过了，刷新页面看看"})
			return
		}
	}
	groups, filter := groupsPayload(), st.GroupFilter
	st.mu.Unlock()
	saveState()
	jsonOut(w, map[string]any{"ok": true, "restored": restored,
		"groups": groups, "filter": filter})
}
