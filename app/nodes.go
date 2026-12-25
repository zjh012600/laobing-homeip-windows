package main

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// VPNGate 免费节点池（源与安卓版一致：官方优先，镜像兜底）
var vpngateSources = []string{
	"https://www.vpngate.net/api/iphone/",
	"https://zjh012600.github.io/laobing-homeip/vpngate.csv",
	"https://cdn.jsdelivr.net/gh/zjh012600/laobing-homeip@main/mirror/vpngate.csv",
	"https://raw.githubusercontent.com/zjh012600/laobing-homeip/main/mirror/vpngate.csv",
}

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

// fetchNodesCtx 拉清单带上下文：取消/超时立刻停，不等四源轮完
func fetchNodesCtx(ctx context.Context) ([]Node, string, error) {
	// 10分钟缓存：官方源慢/被限时不让每次连接都等一轮四源超时
	if len(nodeCache) > 0 && time.Since(nodeCacheAt) < 10*time.Minute {
		return nodeCache, nodeCacheSrc, nil
	}
	client := &http.Client{Timeout: 8 * time.Second}
	var lastErr error
	for _, src := range vpngateSources {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", src, nil)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		nodes, err := parseVPNGateCSV(string(body))
		if err == nil && len(nodes) > 0 {
			nodeCache, nodeCacheAt, nodeCacheSrc = nodes, time.Now(), src
			return nodes, src, nil
		}
		lastErr = fmt.Errorf("%s 解析失败", src)
	}
	return nil, "", lastErr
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
