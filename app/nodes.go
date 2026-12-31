package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// VPNGate 免费节点池（源与安卓版一致：官方优先，镜像兜底）
// v0.6.7 对齐安卓六源：补 ghfast 加速镜像 + http 官方源。此前 Windows
// 只有四源，2026-12-27 20:47 反馈用户网络四源全被拦、清单拉取失败
// 硬退出（WARP 前置其实已通），安卓靠六源+种子+缓存没这问题。
var vpngateSources = []string{
	"https://www.vpngate.net/api/iphone/",
	"https://zjh012600.github.io/laobing-homeip/vpngate.csv",
	"https://cdn.jsdelivr.net/gh/zjh012600/laobing-homeip@main/mirror/vpngate.csv",
	"https://ghfast.top/https://raw.githubusercontent.com/zjh012600/laobing-homeip/main/mirror/vpngate.csv",
	"https://raw.githubusercontent.com/zjh012600/laobing-homeip/main/mirror/vpngate.csv",
	"http://www.vpngate.net/api/iphone/",
}

// 内置种子清单快照（v0.6.7，安卓 seed.csv 同法）：在线全拉不到时
// 兜底照样能试连，不再硬失败。快照 2026-12-27 镜像 98 台。
//
//go:embed seed.csv
var seedCSV string

const seedSnapshotDate = "2026-12-27"

type Node struct {
	Host, IP, Country, CountryShort string
	Score, Ping, Speed              int64
	Sessions                        int
	Port                            int    // OpenVPN remote 端口 (v0.4.8 候选排序用)
	ProtoTCP                        bool   `json:"-"`
	OpenVPNConfigB64                string `json:"-"`
}

var nodeCache []Node
var nodeCacheAt time.Time
var nodeCacheSrc string

func fetchNodes() ([]Node, string, error) {
	return fetchNodesCtx(context.Background())
}

// fetchNodesForce 刷新节点按钮用：绕过 10 分钟缓存真拉一轮
func fetchNodesForce(force bool) ([]Node, string, error) {
	if force {
		nodeCache, nodeCacheAt = nil, time.Time{}
	}
	return fetchNodesCtx(context.Background())
}

// orderFreeNodes 免费节点试连顺序 (v0.4.7)：点选的排第一，不通仍按
// 原逻辑自动换台 (WARP 优先、失败回退直连，指定节点在两阶段都排第一)；
// 没点选时上次连通的排第一 (已知能通，省换台时间)；其余 /24 打散。
// 返回第二值表示优先节点是否还在清单里。
func orderFreeNodes(nodes []Node, pickIP, lastIP string) ([]Node, bool) {
	return orderFreeNodesBL(nodes, pickIP, lastIP, nil)
}

// orderFreeNodesBL v0.4.8 候选策略：真机一轮全灭复盘——WARP 前置连
// 非 443 端口 (1919/1538/63145) 全部无回复超时，每台白等 8 秒；
// 443 节点才有机会。顺序：点选/上次连通第一，其次 443 节点 (/24
// 打散)，再非 443 (/24 打散)；黑名单 (近期 AUTH_FAILED) 沉底不删除，
// 候选不够时仍能试。bl 的 key 是 IP (任一阶段黑过即沉底排序，
// 阶段内是否跳过由调用方按 ip|warp / ip|direct 精确判)。
func orderFreeNodesBL(nodes []Node, pickIP, lastIP string, bl map[string]bool) ([]Node, bool) {
	priIP := pickIP
	if priIP == "" {
		priIP = lastIP
	}
	var p443, other []Node
	for _, n := range nodes {
		if n.Port == 443 || n.Port == 0 {
			p443 = append(p443, n)
		} else {
			other = append(other, n)
		}
	}
	rest := append(diversifyNodes(p443), diversifyNodes(other)...)
	if len(bl) > 0 {
		var ok, bad []Node
		for _, n := range rest {
			if bl[n.IP] && n.IP != priIP {
				bad = append(bad, n)
			} else {
				ok = append(ok, n)
			}
		}
		rest = append(ok, bad...)
	}
	if priIP == "" {
		return rest, false
	}
	for i, n := range rest {
		if n.IP == priIP {
			out := []Node{n}
			out = append(out, rest[:i]...)
			out = append(out, rest[i+1:]...)
			return out, true
		}
	}
	return rest, false
}

// freeBlacklistKey 黑名单按阶段分：WARP 出口被拒认证 (AUTH_FAILED)
// 不代表直连也拒 (真机 219.100.37.167 WARP 段 AUTH、直连段却收到
// PUSH_REPLY)，所以 key 带阶段，只跳过同阶段的重试。
func freeBlacklistKey(ip string, warp bool) string {
	if warp {
		return ip + "|warp"
	}
	return ip + "|direct"
}

const freeBlacklistTTL = 30 * time.Minute

// freeBlacklistedLocked 调用方须持有 st.mu；过期条目顺手清掉
func freeBlacklistedLocked(ip string, warp bool, now time.Time) bool {
	exp, ok := st.FreeBlacklist[freeBlacklistKey(ip, warp)]
	if !ok {
		return false
	}
	if now.Unix() >= exp {
		delete(st.FreeBlacklist, freeBlacklistKey(ip, warp))
		return false
	}
	return true
}

// blacklistFreeNode AUTH_FAILED 台记黑名单 30 分钟 (落盘，重启仍跳过)
func blacklistFreeNode(ip string, warp bool) {
	st.mu.Lock()
	if st.FreeBlacklist == nil {
		st.FreeBlacklist = map[string]int64{}
	}
	st.FreeBlacklist[freeBlacklistKey(ip, warp)] = time.Now().Add(freeBlacklistTTL).Unix()
	st.mu.Unlock()
	saveState()
}

// freeBlacklistIPs 任一阶段黑过的 IP 集合 (排序沉底用)
func freeBlacklistIPs() map[string]bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := map[string]bool{}
	now := time.Now()
	for k, exp := range st.FreeBlacklist {
		if now.Unix() >= exp {
			delete(st.FreeBlacklist, k)
			continue
		}
		out[strings.SplitN(k, "|", 2)[0]] = true
	}
	return out
}

// probeFreeNodeTCP 本地直连探测节点 OpenVPN 端口延时 (列表测速状态)。
// 只供参考：正式连接经 WARP 前置，直连不通 (如被限) 不代表连不上。
// probeFreeNodeViaWarp 经已通 WARP 前置探活节点端口 (对齐安卓
// 预探活：点选前就知道哪台经 WARP 可达)。超时 3 秒快速判，
// 限并发由调用方控制，不抢连接带宽。返回 -1=不可达。
func probeFreeNodeViaWarp(n Node, socksPort int) int64 {
	port := freeNodePort(n)
	start := time.Now()
	c, err := dialViaSocks5Timeout(socksPort, n.IP, port, 3*time.Second)
	if err != nil {
		return -1
	}
	c.Close()
	return time.Since(start).Milliseconds()
}

func freeNodePort(n Node) int {
	if n.Port > 0 {
		return n.Port
	}
	if cfg, err := base64.StdEncoding.DecodeString(n.OpenVPNConfigB64); err == nil {
		if _, p := ovpnRemoteTarget(string(cfg)); p > 0 {
			return p
		}
	}
	return 443
}

func probeFreeNodeTCP(n Node) int64 {
	port := n.Port
	if port <= 0 {
		port = 443
		if cfg, err := base64.StdEncoding.DecodeString(n.OpenVPNConfigB64); err == nil {
			if _, p := ovpnRemoteTarget(string(cfg)); p > 0 {
				port = p
			}
		}
	}
	start := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(n.IP, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return -1
	}
	c.Close()
	return time.Since(start).Milliseconds()
}

// nodesDiskCachePath 上次拉到的清单落盘位置（stateDir，跨版本不丢）
func nodesDiskCachePath() string {
	return filepath.Join(stateDir(), "nodes.csv")
}

// saveNodesDiskCache 拉到新清单就落盘，下次在线全被拦时兜底
func saveNodesDiskCache(body string) {
	dir := stateDir()
	if os.MkdirAll(dir, 0o755) != nil {
		return
	}
	tmp := nodesDiskCachePath() + ".tmp"
	if os.WriteFile(tmp, []byte(body), 0o600) == nil {
		os.Rename(tmp, nodesDiskCachePath())
	}
}

// loadNodesFallback 在线全失败时兜底：本地缓存清单优先（标年龄），
// 没有就用内置种子快照。安卓 loadSeedOrCache 同口径。
func loadNodesFallback() ([]Node, string, bool) {
	if b, err := os.ReadFile(nodesDiskCachePath()); err == nil && len(b) > 10000 {
		if nodes, err := parseVPNGateCSV(string(b)); err == nil && len(nodes) >= 10 {
			label := "本地缓存清单（在线没拉到，先用上次的照样试连）"
			if fi, err := os.Stat(nodesDiskCachePath()); err == nil {
				if h := int(time.Since(fi.ModTime()).Hours()); h >= 1 {
					label = fmt.Sprintf("本地缓存清单（%d小时前，在线没拉到，先用上次的照样试连）", h)
				}
			}
			return nodes, label, true
		}
	}
	if nodes, err := parseVPNGateCSV(seedCSV); err == nil && len(nodes) >= 10 {
		return nodes, "内置清单快照 " + seedSnapshotDate + "（在线没拉到，先用内置的照样试连）", true
	}
	return nil, "", false
}

// fetchNodesRace 六源并行竞速：台数够的清单先到先得，小清单等更大源择优。
// 此前串行逐源 8 秒超时：国内网络前几源被拦时，用户要干等
// 24 秒才轮到能通的镜像，六源全拦要等 48 秒才报错。
// transport 非 nil 时经它出站（经 WARP socks 拉清单用）。
func fetchNodesRace(ctx context.Context, transport *http.Transport) ([]Node, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		nodes []Node
		src   string
		body  string
		err   error
	}
	ch := make(chan res, len(vpngateSources))
	client := &http.Client{Timeout: 10 * time.Second}
	if transport != nil {
		client.Transport = transport
	}
	for _, src := range vpngateSources {
		go func(src string) {
			req, _ := http.NewRequestWithContext(ctx, "GET", src, nil)
			resp, err := client.Do(req)
			if err != nil {
				ch <- res{err: err}
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			nodes, err := parseVPNGateCSV(string(body))
			if err != nil || len(nodes) < 10 {
				ch <- res{err: fmt.Errorf("%s 解析失败", src)}
				return
			}
			ch <- res{nodes: nodes, src: src, body: string(body)}
		}(src)
	}
	// 择优不只拼快 (2026-12-31 00:26 反馈)：镜像曾产出只有 17 台的
	// 小清单、又最快返回，先到先得就把新鲜的 90+ 台大清单挡在外面，
	// 候选全挤在同一簇日本节点逐台撞墙。台数够 (≥40) 的先到先得；
	// 先到的清单太小就多等 3 秒收其余源，取台数最多的一份。
	const goodListSize = 40
	var lastErr error
	var best *res
	var grace <-chan time.Time
	remaining := len(vpngateSources)
	for remaining > 0 {
		select {
		case r := <-ch:
			remaining--
			if r.err != nil {
				lastErr = r.err
				if ctx.Err() != nil {
					return nil, "", ctx.Err()
				}
				continue
			}
			if best == nil || len(r.nodes) > len(best.nodes) {
				rr := r
				best = &rr
			}
			if len(best.nodes) >= goodListSize {
				saveNodesDiskCache(best.body)
				nodeCache, nodeCacheAt, nodeCacheSrc = best.nodes, time.Now(), best.src
				return best.nodes, best.src, nil
			}
			if grace == nil {
				grace = time.After(3 * time.Second)
			}
		case <-grace:
			remaining = 0
		}
	}
	if best != nil {
		saveNodesDiskCache(best.body)
		nodeCache, nodeCacheAt, nodeCacheSrc = best.nodes, time.Now(), best.src
		return best.nodes, best.src, nil
	}
	return nil, "", lastErr
}

// fetchNodesViaWarp 经已通的 WARP 前置 socks 拉清单（v0.6.7）：
// 直连六源全被拦、但 WARP 已连上时（2026-12-27 20:47 反馈正是
// 这种），清单改走 WARP 出口拉，不让「WARP 通了却没清单」硬失败。
func fetchNodesViaWarp(ctx context.Context, socksPort int) ([]Node, string, error) {
	if socksPort <= 0 {
		return nil, "", fmt.Errorf("WARP 本地口未就绪")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
			return dialViaSocks5(socksPort, host, port)
		},
	}
	nodes, src, err := fetchNodesRace(ctx, transport)
	if err != nil {
		return nil, "", err
	}
	return nodes, src + "（经WARP拉取）", nil
}

// fetchNodesCtx 拉清单带上下文：取消/超时立刻停。
// 在线六源竞速全失败时回退本地缓存/内置种子，不再硬报错
// （种子都解析不了才真失败，那是打包坏了）。
func fetchNodesCtx(ctx context.Context) ([]Node, string, error) {
	// 10分钟缓存：官方源慢/被限时不让每次连接都等一轮竞速超时
	if len(nodeCache) > 0 && time.Since(nodeCacheAt) < 10*time.Minute {
		return nodeCache, nodeCacheSrc, nil
	}
	nodes, src, err := fetchNodesRace(ctx, nil)
	if err == nil {
		return nodes, src, nil
	}
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	if fb, label, ok := loadNodesFallback(); ok {
		// 兜底清单也进内存缓存 10 分钟，免得每次连接都等一轮全超时；
		// 刷新按钮 fetchNodesForce 会清缓存真拉
		nodeCache, nodeCacheAt, nodeCacheSrc = fb, time.Now(), label
		return fb, label, nil
	}
	return nil, "", fmt.Errorf("免费节点清单拉取失败（六个来源都没通，本地也没有可用清单）：检查网络后重试")
}

func parseVPNGateCSV(text string) ([]Node, error) {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "*") || strings.TrimSpace(l) == "" {
			continue
		}
		lines = append(lines, strings.TrimPrefix(l, "#"))
	}
	r := csv.NewReader(strings.NewReader(strings.Join(lines, "\n")))
	r.FieldsPerRecord = -1
	// VPNGate 的 Message 字段会出现裸引号 (如 recommend "vpngate.dnc.ne.jp")，
	// 严格 CSV 解析会整表报错、清单全灭；安卓是逗号直切免疫，这里放宽
	r.LazyQuotes = true
	recs, err := r.ReadAll()
	if err != nil || len(recs) < 2 {
		return nil, fmt.Errorf("csv 空")
	}
	var nodes []Node
	for _, rec := range recs[1:] {
		if len(rec) < 15 {
			continue
		}
		score, _ := strconv.ParseInt(rec[2], 10, 64)
		ping, _ := strconv.ParseInt(rec[3], 10, 64)
		speed, _ := strconv.ParseInt(rec[4], 10, 64)
		sess, _ := strconv.Atoi(rec[7])
		n := Node{Host: rec[0], IP: rec[1], Score: score, Ping: ping,
			Speed: speed, Country: rec[5], CountryShort: rec[6], Sessions: sess,
			OpenVPNConfigB64: rec[14]}
		if cfg, err := base64.StdEncoding.DecodeString(rec[14]); err == nil {
			_, n.Port = ovpnRemoteTarget(string(cfg))
			n.ProtoTCP = strings.Contains(string(cfg), "proto tcp")
		}
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Score > nodes[j].Score })
	return nodes, nil
}

// subnet24 取 IP 的 /24 前缀 (非 IPv4 返回原串)
func subnet24(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return strings.Join(parts[:3], ".")
	}
	return ip
}

// diversifyNodes 按 /24 打散候选顺序 (v0.4.4)：评分榜首常被同一簇
// (如 219.100.37.x 同机房多台) 霸榜，逐台试等于在同一簇上反复撞
// AUTH_FAILED/限流。第一轮每 /24 只取评分最高一台，余下按原序排后，
// 前 5 台尽量来自不同簇；簇不够时自动用余下补齐，不减少候选。
func diversifyNodes(nodes []Node) []Node {
	seen := map[string]bool{}
	var first, rest []Node
	for _, n := range nodes {
		k := subnet24(n.IP)
		if seen[k] {
			rest = append(rest, n)
		} else {
			seen[k] = true
			first = append(first, n)
		}
	}
	return append(first, rest...)
}

// flagEmoji 国家代码 -> 国旗 emoji (v0.4.9 所有节点出现处带国旗，
// 阶段横幅/日志里的免费节点也带；未知代码回 🌐)
func flagEmoji(cc string) string {
	if len(cc) != 2 {
		return "🌐"
	}
	cc = strings.ToUpper(cc)
	a, b := cc[0], cc[1]
	if a < 'A' || a > 'Z' || b < 'A' || b > 'Z' {
		return "🌐"
	}
	return string([]rune{rune(0x1F1E6 + int(a-'A')), rune(0x1F1E6 + int(b-'A'))})
}

// ---- 免费点选/切换 (v0.6.20-beta, 2026-12-30 真机截图) ----
// Bug2 根因：列表按评分混排 TCP/UDP 节点，试连循环只试 proto tcp，
// 点选的 UDP 台被静默跳过、从第一台自动候选开始跑，用户选韩国
// 却连上日本且全程无解释。Bug1：已连时点切换，顶部状态仍显示
// 「已连接」盖住正在切换，用户以为无反应；切换失败也没有回退提示。

// tcpFreeNodes 免费连接只支持 TCP 节点 (内核统一 proto tcp-client，
// WARP 前置 socks 也只转发 TCP)：列表只给能连的台，点哪台试哪台。
func tcpFreeNodes(nodes []Node) []Node {
	out := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		if n.ProtoTCP {
			out = append(out, n)
		}
	}
	return out
}

// freeNodeLabel 点选/原节点的人话标签：国旗+国家代码+IP，清单里
// 找不到就只显 IP。
func freeNodeLabel(nodes []Node, ip string) string {
	for _, n := range nodes {
		if n.IP == ip {
			return flagEmoji(n.CountryShort) + n.CountryShort + " " + ip
		}
	}
	return ip
}

// freePickProblem 点选台为什么根本试不了：不在清单 / UDP 协议。
// 空串=可以试。旧版这两种都静默跳过改自动选，用户无从知道。
func freePickProblem(nodes []Node, pickIP string) string {
	if pickIP == "" {
		return ""
	}
	for _, n := range nodes {
		if n.IP == pickIP {
			if !n.ProtoTCP {
				return "是 UDP 协议节点，本程序免费连接只支持 TCP 节点（WARP 前置只能转发 TCP），这台连不了"
			}
			return ""
		}
	}
	return "已不在最新清单里（节点下线或清单刷新了）"
}

type freePhase struct {
	warp   bool
	onlyIP string // 非空=本阶段只试这一台（点选/恢复原节点）
}

// freeSwitchPlan 试连阶段计划：
//   - 切换（已连免费且点选另一台）：只试 点选台(WARP→直连)，
//     都不通再只试 原节点(WARP→直连) 恢复，不随机换台冒充切换成功。
//   - 其它：WARP 阶段整轮候选（点选排第一）→直连阶段整轮。
//
// freePickPort 点选台的 remote 端口 (清单里找不到返回 0)
func freePickPort(nodes []Node, pickIP string) int {
	for _, n := range nodes {
		if n.IP == pickIP {
			return n.Port
		}
	}
	return 0
}

// 点选/切换一律 WARP 前置先行、直连殿后只试一次 (2026-12-30
// 16:46 真机纠正直连先行口径)：韩国 995 直连两次各等满 15 秒
// 全灭，最后 WARP 前置连 995 一次就通——非 443 经 WARP 并非
// 必死，直连先行白耗 32 秒。pickPort 保留签名供日志/调用方，
// 不再决定顺序。
func freeSwitchPlan(pickIP, prevIP string, warpOK bool) []freePhase {
	return freeSwitchPlanPort(pickIP, prevIP, warpOK, 443)
}

func freeSwitchPlanPort(pickIP, prevIP string, warpOK bool, pickPort int) []freePhase {
	_ = pickPort
	// 点选台 WARP 给两次机会 (2026-12-30 16:55 真机)：非 443 经
	// WARP 时通时不通 (上一轮韩国 995 一次通、这一轮 8 秒超时)，
	// 瞬时失败重试一次再直连/换台，不一棍子打死用户点选的台。
	if pickIP != "" && prevIP != "" && pickIP != prevIP {
		var plan []freePhase
		if warpOK {
			plan = append(plan, freePhase{true, pickIP}, freePhase{true, pickIP})
		}
		plan = append(plan, freePhase{false, pickIP})
		if warpOK {
			plan = append(plan, freePhase{true, prevIP})
		}
		plan = append(plan, freePhase{false, prevIP})
		return plan
	}
	if pickIP != "" && prevIP == "" {
		// 断开后直选：点选台 WARP 两次→直连一次，都不通再整轮
		// 自动换台 (整轮里跳过已失败的点选台，不试第三次)
		if warpOK {
			return []freePhase{{true, pickIP}, {true, pickIP}, {false, pickIP}, {true, ""}, {false, ""}}
		}
		return []freePhase{{false, pickIP}, {false, ""}}
	}
	if warpOK {
		return []freePhase{{true, ""}, {false, ""}}
	}
	return []freePhase{{false, ""}}
}

// cachedFreeNodesFresh 直选复用新鲜清单：内存清单 10 分钟内且
// 点选台在里面就不重拉 (列表刚加载过、用户看着点选的台就在
// 手边，重拉竞速白耗数秒)。返回副本防排序污染缓存。
func cachedFreeNodesFresh(pickIP string) ([]Node, string, bool) {
	if pickIP == "" || len(nodeCache) == 0 || time.Since(nodeCacheAt) >= 10*time.Minute {
		return nil, "", false
	}
	for _, n := range nodeCache {
		if n.IP == pickIP {
			out := make([]Node, len(nodeCache))
			copy(out, nodeCache)
			return out, nodeCacheSrc + "（复用新鲜清单，未重拉）", true
		}
	}
	return nil, "", false
}

// cachedFreeNodesForSwitch 切换复用现有清单：已连免费时点选台与
// 原节点都在内存清单里就不重拉（清单可能已过 10 分钟缓存期，
// 但点选台是用户刚在列表里点的、原节点正在连，配置都在手边；
// 重拉一轮竞速白耗数秒）。返回副本防排序污染缓存。
func cachedFreeNodesForSwitch(pickIP, prevIP string) ([]Node, string, bool) {
	if pickIP == "" || prevIP == "" || len(nodeCache) == 0 {
		return nil, "", false
	}
	foundPick, foundPrev := false, false
	for _, n := range nodeCache {
		if n.IP == pickIP {
			foundPick = true
		}
		if n.IP == prevIP {
			foundPrev = true
		}
	}
	if !foundPick || !foundPrev {
		return nil, "", false
	}
	out := make([]Node, len(nodeCache))
	copy(out, nodeCache)
	return out, nodeCacheSrc + "（切换复用现有清单，未重拉）", true
}

// freeRestoreStage 切换失败恢复原节点的阶段文案（大白话明说）。
func freeRestoreStage(pickLabel, prevLabel, exitIP, via string) string {
	return fmt.Sprintf("⚠️ 你点选的 %s 没连上，已恢复原来节点 %s，出口 %s（%s）", pickLabel, prevLabel, exitIP, via)
}

// freeAutoSwapStage 未连接点选失败、自动换台连上时的阶段文案。
func freeAutoSwapStage(pickLabel, nodeLabel, exitIP, via string) string {
	return fmt.Sprintf("✅ 已连上：%s 出口 %s（%s）——你点选的 %s 没连上，自动换的这台", nodeLabel, exitIP, via, pickLabel)
}

// laterPhaseNeedsWarp 本阶段之后还有没有 WARP 阶段：切换计划里
// 点选台 WARP 失败后还要恢复原节点走 WARP，阶段间停 usque 会把
// 恢复路径的本地口弄没（2026-12-30 真机 refused），必须保活。
func laterPhaseNeedsWarp(phases []freePhase, idx int) bool {
	for _, p := range phases[idx+1:] {
		if p.warp {
			return true
		}
	}
	return false
}
