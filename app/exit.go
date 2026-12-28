package main

// 换出口国家 (v0.3.3)：与安卓版同接口，面板 /app/<token>/exit-nodes + /switch。
// token 从已配对订阅链接里解析，只在后端用，不下发前端。
// 延迟口径与安卓对齐：TCP 协议测到服务器，UDP 协议 (Hy2/TUIC) 无 TCP 可测，
// 用 mihomo delay API 测整圈并标注「整圈」，不许 TCP 拨号失败就误报「不通」。

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var subLinkRe = regexp.MustCompile(`^(https?://[^/]+)/s/([A-Za-z0-9_-]{16,64})`)

// panelGroup 当前换出口针对的配对组：筛选到导入组时没有；
// 筛选「所有」时用当前组 (是配对组) 或第一个配对组。导入组不参与换出口。
func panelGroup() (SavedServer, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	normalizeGroupsLocked()
	if st.GroupFilter != "" && st.GroupFilter != "all" {
		if idx := groupIndexLocked(st.GroupFilter); idx >= 0 {
			if st.Servers[idx].kind() == "panel" {
				return st.Servers[idx], true
			}
			return SavedServer{}, false
		}
	}
	if st.Active >= 0 && st.Active < len(st.Servers) && st.Servers[st.Active].kind() == "panel" {
		return st.Servers[st.Active], true
	}
	for _, g := range st.Servers {
		if g.kind() == "panel" {
			return g, true
		}
	}
	return SavedServer{}, false
}

func panelBaseToken() (string, string, bool) {
	g, ok := panelGroup()
	if !ok {
		return "", "", false
	}
	return panelBaseTokenForGroup(g)
}

// panelBaseTokenForGroup 从某一组的配对链接里提取面板地址与凭据
// (v0.6.14 橙云域名写回按组走，不借当前筛选组)。导入组没有。
func panelBaseTokenForGroup(g SavedServer) (string, string, bool) {
	if g.kind() != "panel" {
		return "", "", false
	}
	m := subLinkRe.FindStringSubmatch(strings.TrimSpace(g.SubURL))
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// panelStatusError 面板已应答但状态码不对 (404/400/429 等)：
// 换不校验证书再发一遍只会重复请求（写回/切换都是 POST），不重试。
type panelStatusError struct{ code int }

func (e *panelStatusError) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

// panelHTTP 面板请求；自签证书面板兜底跳过校验 (用户自己的服务器，安卓同口径)
func panelHTTP(method, url, body string) ([]byte, error) {
	do := func(insecure bool) ([]byte, error) {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, url, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "LaobingHomeIP-Windows/"+version)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		tr := &http.Transport{Proxy: nil}
		if insecure {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
		client := &http.Client{Timeout: 20 * time.Second, Transport: tr}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 400 {
			// 不带响应体进错误：可能回显用户填的域名等，日志要打码
			return nil, &panelStatusError{code: resp.StatusCode}
		}
		return b, nil
	}
	b, err := do(false)
	if err != nil {
		var se *panelStatusError
		if errors.As(err, &se) {
			return nil, err // 面板已应答，状态码不对不重复发
		}
		return do(true) // 自签证书等连接层失败才兜底重试
	}
	return b, nil
}

func fetchExitNodes() (map[string]any, error) {
	base, token, ok := panelBaseToken()
	if !ok {
		return nil, fmt.Errorf("换出口只对自己服务器的配对组有效，导入的订阅组切不了（先在上面选回配对组）")
	}
	b, err := panelHTTP("GET", base+"/app/"+token+"/exit-nodes", "")
	if err != nil {
		return nil, fmt.Errorf("出口清单拉取失败，面板可能还没更新到新版：%v", err)
	}
	var d map[string]any
	if json.Unmarshal(b, &d) != nil {
		return nil, fmt.Errorf("面板返回看不懂，面板可能还没更新到新版")
	}
	return d, nil
}

func apiExitNodes(w http.ResponseWriter, r *http.Request) {
	d, err := fetchExitNodes()
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	d["ok"] = true
	if g, ok := panelGroup(); ok {
		d["group_name"] = g.displayName()
	}
	jsonOut(w, d)
}

// doSwitchExit 请求面板切换出口 (country 或 node_id)，返回面板原始响应
func doSwitchExit(country, nodeID string) (map[string]any, error) {
	base, token, ok := panelBaseToken()
	if !ok {
		return nil, fmt.Errorf("先粘贴面板订阅链接配对")
	}
	payload := map[string]string{}
	if nodeID != "" {
		payload["node_id"] = nodeID
	} else {
		payload["country"] = country
	}
	raw, _ := json.Marshal(payload)
	b, err := panelHTTP("POST", base+"/app/"+token+"/switch", string(raw))
	if err != nil {
		return nil, fmt.Errorf("切换请求失败：%v", err)
	}
	var d map[string]any
	json.Unmarshal(b, &d)
	if d == nil {
		d = map[string]any{}
	}
	d["ok"] = true
	return d, nil
}

func apiSwitchExit(w http.ResponseWriter, r *http.Request) {
	var req struct{ Country, NodeID string }
	json.NewDecoder(r.Body).Decode(&req)
	d, err := doSwitchExit(req.Country, req.NodeID)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, d)
}

// ---- 延迟测速 (安卓口径) ----

type latencyResult struct {
	Ms        int64  `json:"ms"`        // 显示延迟：TCP=到服务器，UDP=整圈；-1 不通
	Kind      string `json:"kind"`      // 到服务器 / 整圈
	Handshake int64  `json:"handshake"` // 握手整圈 (delay API)，-1 不通，-2 没测成
	UDP       bool   `json:"udp"`
}

func isUDPType(t string) bool { return t == "hysteria2" || t == "tuic" || t == "hysteria" }

func tcpDialMs(server string, port int) int64 {
	best := int64(-1)
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", server, port), 3*time.Second)
		if err == nil {
			c.Close()
			ms := time.Since(t0).Milliseconds()
			if best < 0 || ms < best {
				best = ms
			}
		}
	}
	return best
}

// quicVnProbePacket QUIC版本协商探测包 (安卓v0.6.5同法)：Initial长包头+
// 不支持的版本+填充1200字节，服务器回Version Negotiation，RTT=到服务器
// UDP延迟，与TCP协议的TCP连接RTT同口径。裸Initial多被静默丢弃，故用VN。
func quicVnProbePacket() []byte {
	pkt := make([]byte, 1200)
	pkt[0] = 0xC0
	pkt[1], pkt[2], pkt[3], pkt[4] = 0x12, 0x34, 0x56, 0x78
	pkt[5] = 8
	rand.Read(pkt[6:14])
	pkt[14] = 8
	rand.Read(pkt[15:23])
	pkt[23] = 0
	payloadLen := 1200 - 26
	pkt[24] = byte(0x40 | (payloadLen >> 8))
	pkt[25] = byte(payloadLen & 0xFF)
	pkt[26] = 0
	return pkt
}

func isQuicVersionNegotiation(buf []byte) bool {
	return len(buf) >= 7 && buf[0]&0x80 != 0 &&
		buf[1] == 0 && buf[2] == 0 && buf[3] == 0 && buf[4] == 0
}

// udpServerLatency UDP协议(Hy2/TUIC)到服务器延迟：QUIC VN探测优先，
// TCP端口可达兜底(连上或RST拒绝都是到服务器RTT)，ICMP拒绝垫底；
// kind写口径标注，不假装测到。
func udpServerLatency(server string, port int) (int64, string) {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", server, port))
	if err != nil {
		return -1, "到服务器"
	}
	best, icmpRtt := int64(-1), int64(-1)
	for i := 0; i < 2; i++ {
		c, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			continue
		}
		c.SetDeadline(time.Now().Add(1200 * time.Millisecond))
		t0 := time.Now()
		if _, err := c.Write(quicVnProbePacket()); err == nil {
			buf := make([]byte, 2048)
			n, err := c.Read(buf)
			ms := time.Since(t0).Milliseconds()
			if err == nil && isQuicVersionNegotiation(buf[:n]) {
				if best < 0 || ms < best {
					best = ms
				}
			} else if err != nil && (strings.Contains(err.Error(), "connection reset") ||
				strings.Contains(err.Error(), "connection refused") ||
				strings.Contains(err.Error(), "WSAECONNRESET")) {
				if icmpRtt < 0 || ms < icmpRtt {
					icmpRtt = ms
				}
			}
		}
		c.Close()
	}
	if best >= 0 {
		return best, "到服务器"
	}
	tcpBest := int64(-1)
	for i := 0; i < 2; i++ {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", server, port), 1500*time.Millisecond)
		ms := time.Since(t0).Milliseconds()
		if err == nil {
			c.Close()
			if tcpBest < 0 || ms < tcpBest {
				tcpBest = ms
			}
		} else if strings.Contains(err.Error(), "connection refused") ||
			strings.Contains(err.Error(), "actively refused") {
			if tcpBest < 0 || ms < tcpBest {
				tcpBest = ms
			}
		}
	}
	if tcpBest >= 0 {
		return tcpBest, "到服务器·TCP兜底"
	}
	if icmpRtt >= 0 {
		return icmpRtt, "到服务器·UDP拒绝"
	}
	return -1, "到服务器"
}

// delayAPI 经 mihomo external-controller 测整圈 (经出口到谷歌 204)
func delayAPI(controller int, name string, timeoutMs int) int64 {
	u := fmt.Sprintf("http://127.0.0.1:%d/proxies/%s/delay?timeout=%d&url=%s",
		controller, url.PathEscape(name), timeoutMs,
		url.QueryEscape("https://www.gstatic.com/generate_204"))
	client := &http.Client{Timeout: time.Duration(timeoutMs+3000) * time.Millisecond,
		Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get(u)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return -1
	}
	var d struct {
		Delay int64 `json:"delay"`
	}
	if json.Unmarshal(b, &d) != nil {
		return -1
	}
	return d.Delay
}

// probeDelayAll 起临时测速内核 (动态端口，不碰已连接的 7890/9090，也不撞残留)
// 对协议跑 delay API 整圈；起不来返回 nil，调用方标「没测成」不许误报不通。
// v0.3.5: 并发限 8 + 可取消。几百节点全并发测速会把连接/网络打满，
// 真机出现配对与导入节点全不通疑似测速导致；连接时取消测速，连接优先。
const latencyConcurrency = 8

// startProbeKernel 起临时测速内核，返回 controller 端口；起不来 ctrl=0
func startProbeKernel(proxies []Proxy) (ctrl int, stop func()) {
	if _, err := os.Stat(kernel.path("mihomo")); err != nil {
		return 0, func() {}
	}
	mixed, c := freePort(), freePort()
	yaml := mihomoYAML(proxies, Options{})
	yaml = strings.Replace(yaml, "mixed-port: 7890", fmt.Sprintf("mixed-port: %d", mixed), 1)
	yaml = strings.Replace(yaml, "external-controller: 127.0.0.1:9090",
		fmt.Sprintf("external-controller: 127.0.0.1:%d", c), 1)
	cfg := filepath.Join(kernel.dir, "probe.yaml")
	if os.WriteFile(cfg, []byte(yaml), 0o600) != nil {
		return 0, func() {}
	}
	if err := kernel.startBinary("probe", "mihomo", "-d", kernel.dir, "-f", cfg); err != nil {
		return 0, func() {}
	}
	if !waitPortCtx(context.Background(), c, 10*time.Second) {
		kernel.stop("probe")
		return 0, func() {}
	}
	return c, func() { kernel.stop("probe") }
}

func probeDelayAll(ctx context.Context, proxies []Proxy) map[string]int64 {
	out := map[string]int64{}
	var mu sync.Mutex
	measureLatencyStream(ctx, proxies, func(name string, r latencyResult) {
		mu.Lock()
		out[name] = r.Handshake
		mu.Unlock()
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// measureLatencyStream 流式测速 (v0.5.2)：每个节点真连接+到服务器延时测完
// 立刻 emit，不等全部测完 (v2rayN 习惯：通一个显示一个，363 个节点全测完
// 要几分钟，旧版页面一直空白像卡死)。并发仍限 8。
func measureLatencyStream(ctx context.Context, proxies []Proxy, emit func(string, latencyResult)) {
	ctrl, stop := startProbeKernel(proxies)
	defer stop()
	var wg sync.WaitGroup
	sem := make(chan struct{}, latencyConcurrency)
	for _, p := range proxies {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p Proxy) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			hs := int64(-2) // 内核没起来=没测成，不误报不通
			if ctrl > 0 {
				timeout := 5000
				if isUDPType(p.Type) {
					timeout = 6000
				}
				hs = delayAPI(ctrl, p.Name, timeout)
				if hs < 0 && isUDPType(p.Type) && ctx.Err() == nil {
					hs = delayAPI(ctrl, p.Name, timeout)
				}
			}
			var r latencyResult
			if isUDPType(p.Type) {
				ms, kind := udpServerLatency(p.Server, p.Port)
				r = latencyResult{Ms: ms, Kind: kind, Handshake: hs, UDP: true}
			} else {
				r = latencyResult{Ms: tcpDialMs(p.Server, p.Port), Kind: "到服务器", Handshake: hs}
			}
			emit(p.Name, r)
		}(p)
	}
	wg.Wait()
}

// measureLatency 六协议同口径测速：主显到服务器延时，真连接验证另标 (v0.5.2)
func measureLatency(ctx context.Context, proxies []Proxy) map[string]latencyResult {
	out := map[string]latencyResult{}
	var mu sync.Mutex
	measureLatencyStream(ctx, proxies, func(name string, r latencyResult) {
		mu.Lock()
		out[name] = r
		mu.Unlock()
	})
	return out
}

// rankByHandshake 一键连接排序：握手整圈通的按整圈快慢，测不成的排后不判死
func rankByHandshake(proxies []Proxy, lat map[string]latencyResult) []Proxy {
	arr := append([]Proxy(nil), proxies...)
	sort.SliceStable(arr, func(i, j int) bool {
		a, b := lat[arr[i].Name].Handshake, lat[arr[j].Name].Handshake
		if (a >= 0) != (b >= 0) {
			return a >= 0
		}
		if a >= 0 && b >= 0 {
			return a < b
		}
		return false
	})
	return arr
}
