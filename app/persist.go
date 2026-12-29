package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 状态持久化 (v0.3.2)：关网页/重启程序后恢复配对服务器、节点、开关、上次Tab，
// 不用二次填订阅链接。整份状态在 Windows 上用 DPAPI (当前用户) 加密落盘，
// 订阅链接与节点凭据不以明文存文件，也不回传前端 (前端只拿域名+节点行)。

// SavedServer 是一个节点分组 (v0.3.4)：
// Kind=panel 是自家服务器配对，Kind=import 是导入的订阅/节点链接，两类分开显示；
// Name 是组名 (订阅名或域名，可改名)，Domain 是来源域名。
type SavedServer struct {
	ID      string
	Name    string
	Kind    string // panel / import
	Renamed bool   // 用户改过名，刷新订阅时不覆盖
	Domain  string
	SubURL  string
	Proxies []Proxy
	// CFDomain 用户填过的橙云域名 (v0.6.14)：按组记住，克隆改优选时
	// 自动预填；随整份状态加密落盘，更新订阅/重启后还在。
	CFDomain string
	// Deleted 本机删除的订阅节点墓碑 (v0.6.15，标识见 delete.go)：
	// 随整份状态加密落盘，更新订阅后同标识不复活，可在组头恢复。
	Deleted []string
}

func (g SavedServer) displayName() string {
	name := strings.TrimSpace(g.Name)
	// 用户改过的名原样显示；自动名等于来源域名（含端口）时只显
	// 第一段短名，组头不露完整域名（录屏与隐私，2026-12-29 真机截图）。
	if name != "" && (g.Renamed || name != strings.TrimSpace(g.Domain)) {
		return name
	}
	host := strings.TrimSpace(g.Domain)
	if host == "" {
		host = name
	}
	if host != "" {
		host, _, _ = strings.Cut(host, ":")
		if !isIPLiteral(host) {
			if short, _, ok := strings.Cut(host, "."); ok && short != "" {
				return short
			}
		}
		return host
	}
	return "未命名分组"
}

func isIPLiteral(host string) bool {
	for _, c := range host {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return strings.Contains(host, ".")
}

func (g SavedServer) kind() string {
	if g.Kind == "panel" || g.Kind == "import" {
		return g.Kind
	}
	// 旧状态迁移：面板短链 (/s/<token>) 是配对，其余是导入
	if subLinkRe.MatchString(strings.TrimSpace(g.SubURL)) {
		return "panel"
	}
	return "import"
}

type SavedState struct {
	Servers        []SavedServer
	Active         int
	Opts           Options
	Tab            string
	Selected       string
	SelectedGroup  string
	GroupFilter    string           // all / 分组 ID
	FreeSelectedIP string           // 点选的免费节点 (v0.4.7)
	FreeLastIP     string           // 上次连通的免费节点，一键优先试
	FreeBlacklist  map[string]int64 // ip|warp/direct -> 过期 unix (v0.4.8 AUTH 台短期跳过)
	ListOpen       map[string]bool  // 列表折叠状态 (v0.5.1)
}

func stateDir() string {
	if d := os.Getenv("LAOBING_STATE_DIR"); d != "" {
		return d
	}
	base, err := os.UserConfigDir() // Windows: %APPDATA%
	if err != nil || base == "" {
		exe, _ := os.Executable()
		base = filepath.Dir(exe)
	}
	return filepath.Join(base, "LaobingHomeIP")
}

func statePath() string { return filepath.Join(stateDir(), "state.bin") }

// snapshotLocked 调用方须持有 st.mu
func snapshotLocked() SavedState {
	return SavedState{
		Servers:        append([]SavedServer(nil), st.Servers...),
		Active:         st.Active,
		Opts:           st.Opts,
		Tab:            st.Tab,
		Selected:       st.Selected,
		SelectedGroup:  st.SelectedGroup,
		GroupFilter:    st.GroupFilter,
		FreeSelectedIP: st.FreeSelectedIP,
		FreeLastIP:     st.FreeLastIP,
		FreeBlacklist:  st.FreeBlacklist,
		ListOpen:       st.ListOpen,
	}
}

func saveState() {
	st.mu.Lock()
	snap := snapshotLocked()
	st.mu.Unlock()
	raw, err := json.Marshal(snap)
	if err != nil {
		return
	}
	enc, err := protectBytes(raw)
	if err != nil {
		return
	}
	dir := stateDir()
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	tmp := statePath() + ".tmp"
	if os.WriteFile(tmp, enc, 0o600) != nil {
		return
	}
	os.Rename(tmp, statePath()) // 原子替换，写一半断电不丢旧状态
}

func loadState() {
	enc, err := os.ReadFile(statePath())
	if err != nil {
		return
	}
	raw, err := unprotectBytes(enc)
	if err != nil {
		return
	}
	var snap SavedState
	if json.Unmarshal(raw, &snap) != nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.Servers = snap.Servers
	normalizeGroupsLocked()
	st.Active = snap.Active
	st.Opts = normalizeOptions(snap.Opts) // 旧状态 TUN+系统代理同开只留系统代理
	st.Tab = snap.Tab
	st.Selected = snap.Selected
	st.SelectedGroup = snap.SelectedGroup
	st.GroupFilter = snap.GroupFilter
	st.FreeSelectedIP = snap.FreeSelectedIP
	st.FreeLastIP = snap.FreeLastIP
	st.FreeBlacklist = snap.FreeBlacklist
	st.ListOpen = snap.ListOpen
	if st.GroupFilter == "" {
		st.GroupFilter = "all"
	}
	if st.Active < 0 || st.Active >= len(st.Servers) {
		st.Active = 0
	}
	if len(st.Servers) > 0 {
		cur := st.Servers[st.Active]
		st.Proxies = cur.Proxies
		st.SubURL = cur.SubURL
	}
}

func newGroupID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err == nil {
		return "g" + hex.EncodeToString(b)
	}
	return fmt.Sprintf("g%d", len(st.Servers)+1)
}

// normalizeGroupsLocked 旧状态迁移 + 补齐 ID/组名/类型；调用方须持有 st.mu
func normalizeGroupsLocked() {
	seenID := map[string]bool{}
	for i := range st.Servers {
		g := &st.Servers[i]
		if g.ID == "" || seenID[g.ID] {
			g.ID = newGroupID()
		}
		seenID[g.ID] = true
		g.Kind = g.kind()
		if strings.TrimSpace(g.Name) == "" {
			g.Name = g.displayName()
		}
	}
}

// uniqueGroupName 组名撞车加序号 (导入的节点 / 导入的节点 (2) …)，except 为自身下标
func uniqueGroupNameLocked(name string, except int) string {
	taken := map[string]bool{}
	for i, g := range st.Servers {
		if i != except {
			taken[g.displayName()] = true
		}
	}
	if !taken[name] {
		return name
	}
	for n := 2; ; n++ {
		cand := fmt.Sprintf("%s (%d)", name, n)
		if !taken[cand] {
			return cand
		}
	}
}

// upsertGroup 导入/配对后存成分组，返回下标。
// 同一条订阅链接再次导入 = 刷新该组 (保留用户改的名)；
// 同一台面板服务器重新配对 = 更新该组；其余一律新建组，不再挤掉旧组。
func upsertGroup(name, kind, domain, subURL string, proxies []Proxy) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	normalizeGroupsLocked()
	for i, g := range st.Servers {
		sameSub := subURL != "" && g.SubURL == subURL
		samePanel := kind == "panel" && g.kind() == "panel" && domain != "" && g.Domain == domain
		if sameSub || samePanel {
			// 重新粘同一链接等于更新订阅：克隆行保留、本机删除的
			// 订阅节点不复活 (v0.6.15)，记住的橙云域名也不丢。
			g.Domain, g.SubURL, g.Kind = domain, subURL, kind
			g.Proxies = mergeRefreshedProxies(g, proxies)
			if !g.Renamed {
				g.Name = uniqueGroupNameLocked(name, i)
			}
			st.Servers[i] = g
			st.Active = i
			st.GroupFilter = g.ID
			st.Proxies, st.SubURL = g.Proxies, subURL
			return i
		}
	}
	g := SavedServer{
		ID: newGroupID(), Kind: kind, Domain: domain, SubURL: subURL, Proxies: proxies,
	}
	g.Name = uniqueGroupNameLocked(name, -1)
	st.Servers = append(st.Servers, g)
	st.Active = len(st.Servers) - 1
	st.GroupFilter = g.ID
	st.Proxies, st.SubURL = proxies, subURL
	return st.Active
}

// upsertServer 兼容旧调用/旧测试：按面板配对存组
func upsertServer(domain, subURL string, proxies []Proxy) int {
	return upsertGroup(domain, "panel", domain, subURL, proxies)
}

// renameGroup 用户改组名，落盘由调用方负责
func renameGroup(id, name string) bool {
	name = strings.TrimSpace(name)
	if id == "" || name == "" || len([]rune(name)) > 40 {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for i := range st.Servers {
		if st.Servers[i].ID == id {
			st.Servers[i].Name = uniqueGroupNameLocked(name, i)
			st.Servers[i].Renamed = true
			return true
		}
	}
	return false
}

// deleteGroup 删除一整组 (v0.5.3)：导入错了能删掉，不再留着占地方。
// 同步修正 Active/筛选/选中/当前节点，落盘由调用方负责。返回是否删到。
func deleteGroup(id string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	idx := groupIndexLocked(id)
	if idx < 0 {
		return false
	}
	st.Servers = append(st.Servers[:idx], st.Servers[idx+1:]...)
	if st.GroupFilter == id {
		st.GroupFilter = "all"
	}
	if st.SelectedGroup == id {
		st.Selected, st.SelectedGroup = "", ""
	}
	if st.ListOpen != nil {
		delete(st.ListOpen, "grp:"+id)
		delete(st.ListOpen, "more:grp:"+id)
	}
	if len(st.Servers) == 0 {
		st.Active, st.Proxies, st.SubURL = 0, nil, ""
		return true
	}
	if st.Active > idx {
		st.Active--
	}
	if st.Active >= len(st.Servers) {
		st.Active = len(st.Servers) - 1
	}
	if st.Active < 0 {
		st.Active = 0
	}
	cur := st.Servers[st.Active]
	st.Proxies, st.SubURL = cur.Proxies, cur.SubURL
	return true
}

// replaceGroupInPlace 改链接重拉后原地替换该组节点 (v0.5.3)：
// ID 不变 (筛选/折叠/选中不丢)，组名用户给新名才改、否则保留原名。
func replaceGroupInPlace(id, name string, res importResult) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	idx := groupIndexLocked(id)
	if idx < 0 {
		return false
	}
	g := st.Servers[idx]
	// 克隆行保留、本机删除的订阅节点不复活 (mergeRefreshedProxies)
	g.Proxies = mergeRefreshedProxies(g, res.Proxies)
	g.Kind, g.Domain, g.SubURL = res.Kind, res.Domain, res.Stored
	if n := strings.TrimSpace(name); n != "" {
		g.Name = uniqueGroupNameLocked(n, idx)
		g.Renamed = true
	}
	st.Servers[idx] = g
	st.Active = idx
	st.GroupFilter = g.ID
	st.Proxies, st.SubURL = g.Proxies, g.SubURL
	// 选中节点若已不在新清单里（或被本机删除隐藏），清掉免得指向空气
	if st.SelectedGroup == id {
		found := false
		for _, px := range g.visibleProxies() {
			if px.Name == st.Selected {
				found = true
			}
		}
		if !found {
			st.Selected, st.SelectedGroup = "", ""
		}
	}
	return true
}

// groupIndexLocked 按 ID 找组；调用方须持有 st.mu
func groupIndexLocked(id string) int {
	for i, g := range st.Servers {
		if g.ID == id {
			return i
		}
	}
	return -1
}

// updatable 是否有订阅链接可更新 (v0.5.4)：单节点链接导入的组没存订阅，
// 只能编辑换链接，不能一键更新，前端据此藏/禁用按钮并明说。
func (g SavedServer) updatable() bool {
	u := strings.TrimSpace(g.SubURL)
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}

// refreshGroupInPlace 更新订阅后原地替换节点 (v0.5.4)：
// 组名/ID/筛选/Active/折叠状态全保留 (不像编辑改链接那样跳筛选)，
// 只换节点清单；选中节点消失且没连着才清选中，连着的不动 (内核还在跑旧节点)。
func refreshGroupInPlace(id string, res importResult) (oldCount, newCount int, ok bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	idx := groupIndexLocked(id)
	if idx < 0 {
		return 0, 0, false
	}
	g := st.Servers[idx]
	oldCount = len(g.visibleProxies())
	// 克隆行保留、本机删除的订阅节点不复活 (mergeRefreshedProxies)
	g.Proxies = mergeRefreshedProxies(g, res.Proxies)
	g.Kind, g.Domain, g.SubURL = res.Kind, res.Domain, res.Stored
	st.Servers[idx] = g
	if st.Active == idx {
		st.Proxies, st.SubURL = g.Proxies, g.SubURL
	}
	if st.SelectedGroup == id && !(st.Connected && st.Mode == "server") {
		found := false
		for _, px := range g.visibleProxies() {
			if px.Name == st.Selected {
				found = true
			}
		}
		if !found {
			st.Selected, st.SelectedGroup = "", ""
		}
	}
	// newCount 报合并后看得见的总数（含保留的克隆节点、扣掉本机
	// 删除隐藏的），toast 才不会显示「7 → 6」误导用户以为克隆行
	// 被更新冲掉了，也不会把已删的算回来。
	return oldCount, len(g.visibleProxies()), true
}
