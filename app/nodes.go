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

// fetchNodesRace 六源并行竞速，先解析成功者胜、其余取消。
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
	var lastErr error
	for range vpngateSources {
		r := <-ch
		if r.err == nil {
			saveNodesDiskCache(r.body)
			nodeCache, nodeCacheAt, nodeCacheSrc = r.nodes, time.Now(), r.src
			return r.nodes, r.src, nil
		}
		lastErr = r.err
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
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
