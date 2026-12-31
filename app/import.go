package main

// 导入链接 (v0.3.3 起，v0.3.4 分组)：不止配对自家服务器——
// 通用订阅链接 (机场等，返回节点链接/base64/Clash YAML 都认) 与
// 单节点链接 (vless/vmess/hy2/tuic/anytls/ss/trojan/socks5/http/hysteria)
// 粘贴即可导入。每次导入自成一组：组名取订阅名 (profile-title/文件名)，
// 没有就取域名；自家面板短链归「我的服务器」，其余归「导入」组，持久化保存。

import (
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// nodeSchemes 单节点链接协议 (粘贴文本里出现即按节点导入，不当订阅地址去拉)
var nodeSchemes = []string{
	"vless://", "vmess://", "hysteria2://", "hy2://", "hysteria://",
	"tuic://", "anytls://", "ss://", "trojan://", "socks5://", "socks://",
}

func looksLikeNodeLinks(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		for _, s := range nodeSchemes {
			if strings.HasPrefix(strings.ToLower(line), s) {
				return true
			}
		}
	}
	return false
}

// dedupNames 节点重名加序号，mihomo 配置里重名会互相覆盖
func dedupNames(proxies []Proxy) []Proxy {
	seen := map[string]int{}
	for i := range proxies {
		if proxies[i].Name == "" {
			proxies[i].Name = proxies[i].Type
		}
		seen[proxies[i].Name]++
		if seen[proxies[i].Name] > 1 {
			proxies[i].Name = fmt.Sprintf("%s (%d)", proxies[i].Name, seen[proxies[i].Name])
		}
	}
	return proxies
}

// parseAnySubscription 认三种订阅内容：节点链接逐行 / 整串 base64 / Clash YAML
// 返回节点与跳过数 (不支持的协议类型)
func parseAnySubscription(body string) ([]Proxy, int) {
	raw := strings.TrimSpace(body)
	if strings.Contains(raw, "proxies:") {
		if ps, skipped, ok := parseClashYAML(raw); ok {
			return dedupNames(ps), skipped
		}
	}
	// 整串 base64 (标准/URL 安全，带不带填充都试)
	if !strings.Contains(raw, "://") {
		compact := strings.Join(strings.Fields(raw), "")
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			if dec, err := enc.DecodeString(compact); err == nil && strings.Contains(string(dec), "://") {
				raw = string(dec)
				break
			}
		}
	}
	var out []Proxy
	skipped := 0
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if p, ok := parseLink(line); ok {
			out = append(out, p)
		} else if strings.Contains(line, "://") {
			skipped++
		}
	}
	return dedupNames(out), skipped
}

func parseSubscription(body string) []Proxy {
	ps, _ := parseAnySubscription(body)
	return ps
}

// ---- Clash YAML 订阅 ----

func yamlStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprint(v)
		}
	}
	return ""
}

func yamlBool(m map[string]any, k string) bool {
	v, _ := m[k].(bool)
	return v
}

func yamlMap(m map[string]any, k string) map[string]any {
	if v, ok := m[k].(map[string]any); ok {
		return v
	}
	return nil
}

var clashTypes = map[string]string{
	"vless": "vless", "vmess": "vmess", "hysteria2": "hysteria2",
	"hysteria": "hysteria", "tuic": "tuic", "anytls": "anytls",
	"ss": "ss", "trojan": "trojan", "socks5": "socks5", "http": "http",
}

func parseClashYAML(raw string) ([]Proxy, int, bool) {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if yaml.Unmarshal([]byte(raw), &doc) != nil || len(doc.Proxies) == 0 {
		return nil, 0, false
	}
	var out []Proxy
	skipped := 0
	for _, m := range doc.Proxies {
		typ, ok := clashTypes[strings.ToLower(yamlStr(m, "type"))]
		if !ok {
			skipped++
			continue
		}
		port := 0
		fmt.Sscan(yamlStr(m, "port"), &port)
		p := Proxy{
			Name: yamlStr(m, "name"), Type: typ, Server: yamlStr(m, "server"), Port: port,
			UUID: yamlStr(m, "uuid"), Password: yamlStr(m, "password", "auth-str", "auth"),
			Network: yamlStr(m, "network"), SNI: yamlStr(m, "sni", "servername"),
			Flow: yamlStr(m, "flow"), Cipher: yamlStr(m, "cipher"),
			AlterID: yamlStr(m, "alterId"), TLS: yamlBool(m, "tls"),
			Insecure:    yamlBool(m, "skip-cert-verify"),
			Fingerprint: yamlStr(m, "client-fingerprint"),
			PinSHA256:   yamlStr(m, "fingerprint"),
			Obfs:        yamlStr(m, "obfs"), ObfsPass: yamlStr(m, "obfs-password"),
			Up: yamlStr(m, "up"), Down: yamlStr(m, "down"),
			Congestion: yamlStr(m, "congestion-controller"),
			UDPRelay:   yamlStr(m, "udp-relay-mode"),
			Plugin:     yamlStr(m, "plugin"),
		}
		if p.TLS && p.Security == "" {
			p.Security = "tls"
		}
		if ws := yamlMap(m, "ws-opts"); ws != nil {
			p.Path = yamlStr(ws, "path")
			if h := yamlMap(ws, "headers"); h != nil {
				p.Host = yamlStr(h, "Host", "host")
			}
			if yamlBool(ws, "v2ray-http-upgrade") {
				p.HttpUpgrade = true
			}
		}
		if g := yamlMap(m, "grpc-opts"); g != nil {
			p.Path = yamlStr(g, "grpc-service-name")
		}
		if r := yamlMap(m, "reality-opts"); r != nil {
			p.RealityPub = yamlStr(r, "public-key")
			p.ShortID = yamlStr(r, "short-id")
			p.Security = "reality"
			p.TLS = true
		}
		if po := yamlMap(m, "plugin-opts"); po != nil {
			p.PluginMode = yamlStr(po, "mode")
			p.PluginHost = yamlStr(po, "host")
			p.PluginPath = yamlStr(po, "path")
			p.PluginTLS = yamlBool(po, "tls")
		}
		if alpn, ok := m["alpn"].([]any); ok && len(alpn) > 0 {
			parts := []string{}
			for _, a := range alpn {
				parts = append(parts, fmt.Sprint(a))
			}
			p.ALPN = strings.Join(parts, ",")
		} else {
			p.ALPN = yamlStr(m, "alpn")
		}
		if p.Server == "" || p.Port == 0 {
			skipped++
			continue
		}
		out = append(out, p)
	}
	return out, skipped, true
}

// fetchSubscription 拉通用订阅：带 Clash UA，很多机场按 UA 决定返回格式。
// 响应头一并返回，组名从 profile-title / 文件名里取。
// 出站依次试 已连接的本地代理口 → 系统代理 → 直连 (与检查更新同候选，
// v0.6.21-beta)：代理开着时直连拉不到订阅是老王/Wendy 两条反馈的同层问题；
// 某条路网络错误或非 2xx 就换下一条，全失败返回最后的错误。
func fetchSubscription(link string) (string, http.Header, error) {
	var lastErr error
	for _, cand := range updateProxyCandidates() {
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
		if cand != nil {
			tr.Proxy = http.ProxyURL(cand)
		}
		client := &http.Client{Timeout: 10 * time.Second, Transport: tr}
		req, err := http.NewRequest("GET", link, nil)
		if err != nil {
			return "", nil, err
		}
		req.Header.Set("User-Agent", "clash.meta")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode >= 400 {
			lastErr = fmt.Errorf("订阅地址返回 HTTP %d，检查链接是不是复制完整了", resp.StatusCode)
			continue
		}
		return string(b), resp.Header, nil
	}
	return "", nil, lastErr
}

// friendlyFetchError 把拉订阅的原始错误翻成大白话 (v0.6.21-beta)：
// 证书类错误最常见于自家面板自签/过期证书，用户看不懂 x509 原文。
func friendlyFetchError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if strings.Contains(s, "x509") || strings.Contains(s, "certificate") {
		return "证书校验没过（面板证书自签、过期或域名对不上都会这样）：" + s
	}
	return s
}

// subscriptionName 组名：profile-title (常为 base64: 前缀) > 下载文件名 > 域名
func subscriptionName(h http.Header, host string) string {
	if h != nil {
		if t := strings.TrimSpace(h.Get("profile-title")); t != "" {
			if strings.HasPrefix(strings.ToLower(t), "base64:") {
				enc := strings.TrimSpace(t[len("base64:"):])
				for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
					if dec, err := e.DecodeString(enc); err == nil && strings.TrimSpace(string(dec)) != "" {
						return strings.TrimSpace(string(dec))
					}
				}
			} else {
				return t
			}
		}
		if cd := h.Get("Content-Disposition"); cd != "" {
			if _, params, err := mime.ParseMediaType(cd); err == nil {
				fn := params["filename"]
				if fn == "" {
					fn = params["filename*"]
				}
				fn = strings.TrimSpace(path.Base(fn))
				fn = strings.TrimSuffix(fn, path.Ext(fn))
				switch strings.ToLower(fn) {
				case "", "config", "subscription", "clash", "subscribe", "proxy", "proxies":
					// 通用文件名不当组名，落到域名
				default:
					return fn
				}
			}
		}
	}
	return host
}

// nodeLinksGroupName 单节点链接组名：单个用节点名；多个同域名用域名；否则「导入的节点」
func nodeLinksGroupName(proxies []Proxy) (name, domain string) {
	if len(proxies) == 1 {
		return proxies[0].Name, proxies[0].Server
	}
	host := proxies[0].Server
	for _, p := range proxies[1:] {
		if p.Server != host {
			return "导入的节点", ""
		}
	}
	return host, host
}

type importResult struct {
	Label   string // 组名 (订阅名或域名)
	Kind    string // panel=我的服务器配对 / import=导入组
	Domain  string // 来源域名
	Stored  string // 存下来的订阅链接 (单节点导入为空)
	Proxies []Proxy
	Skipped int
}

// importText 导入入口：节点链接直接解析；http(s) 链接先当订阅拉取，
// 拉不到节点再当 http 代理单节点试。自家面板短链 (/s/<token>) 归配对组，
// 通用订阅/节点链接归导入组，两类不混。
func importText(text string) (importResult, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return importResult{}, fmt.Errorf("先把链接粘贴进来")
	}
	if looksLikeNodeLinks(text) {
		proxies, skipped := parseAnySubscription(text)
		if len(proxies) == 0 {
			return importResult{Skipped: skipped}, fmt.Errorf("没认出节点链接，检查是不是复制完整了")
		}
		name, domain := nodeLinksGroupName(proxies)
		return importResult{Label: name, Kind: "import", Domain: domain, Proxies: proxies, Skipped: skipped}, nil
	}
	if strings.HasPrefix(text, "http://") || strings.HasPrefix(text, "https://") {
		link := strings.Fields(text)[0]
		body, header, ferr := fetchSubscription(link)
		var proxies []Proxy
		skipped := 0
		if ferr == nil {
			proxies, skipped = parseAnySubscription(body)
		}
		if len(proxies) > 0 {
			u, _ := url.Parse(link)
			if subLinkRe.MatchString(link) { // 自家面板订阅 = 服务器配对
				return importResult{Label: u.Host, Kind: "panel", Domain: u.Host,
					Stored: link, Proxies: proxies, Skipped: skipped}, nil
			}
			return importResult{Label: subscriptionName(header, u.Host), Kind: "import",
				Domain: u.Host, Stored: link, Proxies: proxies, Skipped: skipped}, nil
		}
		// 自家面板订阅短链拉不到/认不出节点就明说，绝不把链接本身
		// 当 http 代理节点导入 (v0.6.21-beta，Wendy 反馈：只出 1 个
		// http 假节点，连它等于拿面板网页当代理，面板回 501)。
		if subLinkRe.MatchString(link) {
			if ferr != nil {
				return importResult{}, fmt.Errorf("服务器订阅没拉下来：%s。先确认浏览器能打开面板、面板证书没警告；还不行就打开面板「节点订阅」区，复制「订阅原文（base64）」整段粘贴到这里导入", friendlyFetchError(ferr))
			}
			return importResult{Skipped: skipped}, fmt.Errorf("服务器订阅拉下来了但没认出节点，检查面板里协议是不是都关了，或复制面板「订阅原文（base64）」整段粘贴到这里导入")
		}
		// 当 http/https 代理单节点链接再试 (http://user:pass@host:port#名字)。
		// 带路径/查询串的链接是订阅地址不是代理节点，拉不到就报错，
		// 同样不生成假 http 节点。
		if u, uerr := url.Parse(link); uerr == nil &&
			(u.Path == "" || u.Path == "/") && u.RawQuery == "" {
			if p, ok := parseLink(link); ok {
				return importResult{Label: p.Name, Kind: "import", Domain: p.Server,
					Proxies: []Proxy{p}}, nil
			}
		}
		if ferr != nil {
			return importResult{}, fmt.Errorf("链接拉取失败，检查是不是复制了订阅链接：%s", friendlyFetchError(ferr))
		}
		return importResult{Skipped: skipped}, fmt.Errorf("订阅里没认出节点，换个链接试试")
	}
	// 整串 base64 订阅内容直接粘贴也认
	proxies, skipped := parseAnySubscription(text)
	if len(proxies) > 0 {
		name, domain := nodeLinksGroupName(proxies)
		return importResult{Label: name, Kind: "import", Domain: domain, Proxies: proxies, Skipped: skipped}, nil
	}
	return importResult{Skipped: skipped}, fmt.Errorf("没认出链接：粘贴订阅链接，或 vless/vmess/ss/trojan 等节点链接")
}
