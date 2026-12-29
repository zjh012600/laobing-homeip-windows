package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// quicRejectRule 拦入站 UDP 443 (QUIC/HTTP3)：Google/YouTube/Gemini
// 的 QUIC 经代理 UDP 转发或直连常被掐 (ERR_QUIC_PROTOCOL_ERROR /
// 超时)，拒绝后浏览器回退 TCP/HTTP2 经代理走。只匹配入站代理流量，
// 不影响 Hy2/TUIC 节点自身 UDP 出站 (那是 mihomo 拨号，不走 rules)、
// 不影响 DNS UDP 53。必须排 rules 第一行，国内直连分流之前。
const quicRejectRule = "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n"

// 订阅链接解析六协议（与安卓版同口径）+ mihomo 配置生成
type Proxy struct {
	Name, Type, Server  string
	Port                int
	UUID, Password      string
	Network, Path, Host string
	SNI, Flow           string
	RealityPub, ShortID string
	Up, Down            string
	// 以下与安卓版 Server.java 已通配置对齐
	Security    string // reality / tls / none
	Fingerprint string // fp, Reality 必填 client-fingerprint
	PinSHA256   string // Hy2 证书指纹
	Obfs        string
	ObfsPass    string
	ALPN        string // TUIC
	Congestion  string // TUIC
	UDPRelay    string // TUIC
	Insecure    bool   // insecure=1 才 skip-cert-verify
	AlterID     string // VMess
	Cipher      string // VMess
	TLS         bool   // VMess tls 字段
	// 导入链接扩展 (v0.3.3)：ss 插件 / 通用
	Plugin      string // ss plugin: obfs / v2ray-plugin
	PluginMode  string
	PluginHost  string
	PluginPath  string
	PluginTLS   bool
	HttpUpgrade bool // VLESS HTTPUpgrade: mihomo network:ws + v2ray-http-upgrade
	Cloned      bool // 克隆改优选生成的节点，更新订阅时保留 (v0.6.13 内测)
}

// str 取 VMess JSON 字符串字段, 缺失返回空 (避免 fmt.Sprint(nil)="<nil>")
func str(m map[string]any, k string) string {
	if v, ok := m[k]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func parseLink(link string) (Proxy, bool) {
	// VMess 是 base64 JSON, url.Parse 也能"成功"把整串当 Host, 必须先判 scheme
	if strings.HasPrefix(link, "vmess://") {
		{
			rest := strings.TrimPrefix(link, "vmess://")
			if i := strings.Index(rest, "#"); i >= 0 {
				rest = rest[:i]
			}
			b, e := base64.RawStdEncoding.DecodeString(strings.TrimRight(rest, "="))
			if e != nil {
				return Proxy{}, false
			}
			var m map[string]any
			if json.Unmarshal(b, &m) != nil {
				return Proxy{}, false
			}
			port, _ := strconv.Atoi(str(m, "port"))
			if port == 0 {
				port = 443
			}
			alterID := str(m, "aid")
			if alterID == "" {
				alterID = "0"
			}
			cipher := str(m, "scy")
			if cipher == "" {
				cipher = "auto"
			}
			net := str(m, "net")
			if net == "" {
				net = "tcp"
			}
			return Proxy{Name: str(m, "ps"), Type: "vmess", Server: str(m, "add"),
				Port: port, UUID: str(m, "id"), Network: net,
				Path: str(m, "path"), Host: str(m, "host"), SNI: str(m, "sni"),
				AlterID: alterID, Cipher: cipher, TLS: str(m, "tls") == "tls"}, true
		}
	}
	if strings.HasPrefix(strings.ToLower(link), "ss://") {
		return parseSSLink(link)
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return Proxy{}, false
	}
	port, _ := strconv.Atoi(u.Port())
	name, _ := url.QueryUnescape(u.Fragment)
	q := u.Query()
	p := Proxy{Name: name, Server: u.Hostname(), Port: port,
		Network: q.Get("type"), Path: q.Get("path"), Host: q.Get("host"), SNI: q.Get("sni"),
		Flow: q.Get("flow"), RealityPub: q.Get("pbk"), ShortID: q.Get("sid"),
		Up: q.Get("upmbps"), Down: q.Get("downmbps"),
		Security: q.Get("security"), Fingerprint: q.Get("fp"),
		PinSHA256: q.Get("pinSHA256"), Obfs: q.Get("obfs"), ObfsPass: q.Get("obfs-password"),
		ALPN: q.Get("alpn"), Congestion: q.Get("congestion_control"), UDPRelay: q.Get("udp_relay_mode"),
		Insecure: q.Get("insecure") == "1" || q.Get("allow_insecure") == "1" || q.Get("allowInsecure") == "true"}
	if u.User != nil {
		p.UUID = u.User.Username()
		p.Password, _ = u.User.Password()
		if p.Password == "" {
			p.Password = p.UUID
		}
	}
	// 通用导入链接的常见别名参数
	if p.SNI == "" {
		p.SNI = q.Get("peer")
	}
	if p.Path == "" {
		p.Path = q.Get("serviceName")
	}
	if q.Get("allowInsecure") == "1" {
		p.Insecure = true
	}
	switch u.Scheme {
	case "vless":
		p.Type = "vless"
	case "hysteria2", "hy2":
		p.Type = "hysteria2"
	case "hysteria":
		p.Type = "hysteria"
		if p.Password == "" {
			p.Password = q.Get("auth")
		}
		if p.Up == "" {
			p.Up, p.Down = q.Get("upmbps"), q.Get("downmbps")
		}
	case "tuic":
		p.Type = "tuic"
	case "anytls":
		p.Type = "anytls"
	case "trojan":
		p.Type = "trojan"
		p.TLS = true
	case "socks5", "socks":
		p.Type = "socks5"
		if u.User == nil {
			p.UUID, p.Password = "", ""
		}
	case "http", "https":
		// http 代理单节点 (订阅链接走 importText 先拉取，拉不到才落到这里)
		p.Type = "http"
		p.TLS = u.Scheme == "https"
		if p.Port == 0 {
			p.Port = 8080
		}
	default:
		return Proxy{}, false
	}
	if p.Port == 0 {
		p.Port = 443
	}
	if p.Name == "" {
		p.Name = p.Type
	}
	return p, true
}

// parseSSLink Shadowsocks 链接两种格式：
// SIP002 ss://base64(method:password)@host:port/?plugin=...#name
// 旧格式 ss://base64(method:password@host:port)#name；明文 method:password@ 也认
func parseSSLink(link string) (Proxy, bool) {
	rest := link[len("ss://"):]
	name := ""
	if i := strings.Index(rest, "#"); i >= 0 {
		name, _ = url.QueryUnescape(rest[i+1:])
		rest = rest[:i]
	}
	plugin := ""
	if i := strings.Index(rest, "?"); i >= 0 {
		plugin = rest[i+1:]
		rest = rest[:i]
	}
	rest = strings.TrimSuffix(rest, "/")
	var method, password, hostport string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		userinfo, hp := rest[:at], rest[at+1:]
		hostport = hp
		if strings.Contains(userinfo, ":") {
			parts := strings.SplitN(userinfo, ":", 2)
			method = parts[0]
			password, _ = url.QueryUnescape(parts[1])
		} else {
			dec, err := decodeB64Loose(userinfo)
			if err != nil {
				return Proxy{}, false
			}
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) != 2 {
				return Proxy{}, false
			}
			method, password = parts[0], parts[1]
		}
	} else {
		dec, err := decodeB64Loose(rest)
		if err != nil {
			return Proxy{}, false
		}
		s := string(dec)
		at := strings.LastIndex(s, "@")
		if at < 0 {
			return Proxy{}, false
		}
		parts := strings.SplitN(s[:at], ":", 2)
		if len(parts) != 2 {
			return Proxy{}, false
		}
		method, password, hostport = parts[0], parts[1], s[at+1:]
	}
	host, portStr, err := splitHostPortLoose(hostport)
	if err != nil || host == "" {
		return Proxy{}, false
	}
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		return Proxy{}, false
	}
	p := Proxy{Name: name, Type: "ss", Server: host, Port: port,
		Cipher: method, Password: password}
	if plugin != "" {
		q, _ := url.ParseQuery(plugin)
		// plugin=obfs-local;obfs=http;obfs-host=xxx 或 v2ray-plugin;mode=websocket;...
		raw := q.Get("plugin")
		segs := strings.Split(raw, ";")
		if len(segs) > 0 {
			p.Plugin = segs[0]
			if p.Plugin == "obfs-local" {
				p.Plugin = "obfs"
			}
			for _, seg := range segs[1:] {
				kv := strings.SplitN(seg, "=", 2)
				v := ""
				if len(kv) == 2 {
					v = kv[1]
				}
				switch kv[0] {
				case "obfs", "mode":
					p.PluginMode = v
				case "obfs-host", "host":
					p.PluginHost = v
				case "path":
					p.PluginPath = v
				case "tls":
					p.PluginTLS = true
				}
			}
		}
	}
	if p.Name == "" {
		p.Name = "ss"
	}
	return p, true
}

func decodeB64Loose(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(strings.TrimRight(s, "=")); err == nil {
			return b, nil
		}
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("base64 解不开")
}

func splitHostPortLoose(hp string) (string, string, error) {
	hp = strings.TrimSuffix(hp, "/")
	if strings.HasPrefix(hp, "[") { // IPv6
		end := strings.Index(hp, "]")
		if end < 0 || end+1 >= len(hp) || hp[end+1] != ':' {
			return "", "", fmt.Errorf("地址格式不对")
		}
		return hp[1:end], hp[end+2:], nil
	}
	i := strings.LastIndex(hp, ":")
	if i < 0 {
		return "", "", fmt.Errorf("地址缺端口")
	}
	return hp[:i], hp[i+1:], nil
}

type Options struct {
	TUN         bool // 虚拟网卡全局模式
	SysProxy    bool
	ChinaDirect bool
	KillSwitch  bool
	WarpFront   bool // WARP前置链式（免费连接）
	WarpPort    int  // usque 本地 socks 端口 (动态选, 防残留占用)
}

// normalizeOptions 虚拟网卡与系统代理互斥：旧状态两项都勾时以系统代理为准。
// v0.5.6 前端勾选即互斥明示、后端归一化回前端同步，不再静默假生效
// (用户定版全局默认不勾；v0.3.5 真机 TUN 被旧持久化带起，与系统代理冲突出口不通)
func normalizeOptions(o Options) Options {
	if o.TUN && o.SysProxy {
		o.TUN = false
	}
	return o
}

func mihomoYAML(proxies []Proxy, o Options) string {
	var b strings.Builder
	b.WriteString("# 云上老兵·家宽 Windows mihomo 配置（自动生成）\n")
	b.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: true\n")
	b.WriteString("external-controller: 127.0.0.1:9090\n")
	if o.TUN {
		// wintun 虚拟网卡：需管理员权限，strict-route 实现断线保护；
		// device 给 mihomo 自己的网卡名，与免费连接的专用网卡
		// LaobingHomeIP 分开，两边不抢同一块 (v0.4.3)
		// v0.5.9 真机 curl 出口仍本机：stack system 在 Windows 上
		// 有流量绕过 TUN 的实测前科，改 mihomo 推荐的 gvisor；
		// strict-route 不再绑断线保护开关——全局模式本身就必须
		// 防泄漏，关断线保护不等于允许流量绕过虚拟网卡；
		// ipv6:true 让 auto-route 连 IPv6 一起接管，防 curl 走
		// IPv6 直连泄漏本机出口。
		b.WriteString("tun:\n  enable: true\n  device: LaobingHomeIP-Mihomo\n  stack: gvisor\n  auto-route: true\n  auto-detect-interface: true\n  strict-route: true\n  endpoint-independent-nat: true\n")
		b.WriteString("  dns-hijack:\n    - any:53\n")
	}
	// DNS防污染(v0.5.5): respect-rules让解析跟分流走——非CN域名经家宽出口
	// DoH解析(1.1.1.1 IP走MATCH代理), 不再被223.5.5.5把Google等国外域名
	// 解析成CN IP误判直连; CN域名经nameserver-policy用223.5.5.5直连解析
	// 拿国内CDN。代理服务器域名本身用proxy-server-nameserver直连解析防回环。
	b.WriteString("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  respect-rules: true\n  nameserver:\n    - 'https://1.1.1.1/dns-query'\n  proxy-server-nameserver:\n    - 223.5.5.5\n    - 8.8.8.8\n")
	if o.ChinaDirect {
		b.WriteString("  nameserver-policy:\n    'geosite:cn':\n      - 223.5.5.5\n")
	}
	if o.WarpFront {
		// usque 本地 SOCKS 出口，链式 dialer-proxy
		wp := o.WarpPort
		if wp == 0 {
			wp = 10808
		}
		fmt.Fprintf(&b, "proxies:\n  - {name: WARP前置, type: socks5, server: 127.0.0.1, port: %d}\n", wp)
	} else {
		b.WriteString("proxies:\n")
	}
	names := []string{}
	for _, p := range proxies {
		names = append(names, p.Name)
		fmt.Fprintf(&b, "  - name: %q\n    type: %s\n    server: %q\n    port: %d\n", p.Name, p.Type, p.Server, p.Port)
		// 以下字段与安卓版 Server.java 已通配置逐项对齐
		switch p.Type {
		case "vless":
			fmt.Fprintf(&b, "    uuid: %q\n    udp: true\n", p.UUID)
			if p.Flow != "" {
				fmt.Fprintf(&b, "    flow: %s\n", p.Flow)
			}
			network := p.Network
			if network == "" {
				network = "tcp"
			}
			// mihomo 口径: HTTPUpgrade = network: ws + v2ray-http-upgrade: true
			hu := p.HttpUpgrade || network == "httpupgrade"
			if hu {
				network = "ws"
			}
			fmt.Fprintf(&b, "    network: %s\n", network)
			if network == "ws" {
				path := p.Path
				if path == "" {
					path = "/"
				}
				fmt.Fprintf(&b, "    ws-opts:\n      path: %q\n", path)
				if hu {
					b.WriteString("      v2ray-http-upgrade: true\n")
				}
				if p.Host != "" {
					fmt.Fprintf(&b, "      headers:\n        Host: %q\n", p.Host)
				}
			}
			if network == "grpc" && p.Path != "" {
				fmt.Fprintf(&b, "    grpc-opts:\n      grpc-service-name: %q\n", p.Path)
			}
			if p.Security == "reality" || p.Security == "tls" || p.RealityPub != "" {
				b.WriteString("    tls: true\n")
				if p.SNI != "" {
					fmt.Fprintf(&b, "    servername: %s\n", p.SNI)
				}
				if p.Security == "reality" || p.RealityPub != "" {
					fmt.Fprintf(&b, "    reality-opts:\n      public-key: %s\n      short-id: %s\n", p.RealityPub, p.ShortID)
				}
				// Reality 基于 uTLS, 缺 client-fingerprint 内核直接报错 (v0.3 真机日志)
				fp := p.Fingerprint
				if fp == "" {
					fp = "chrome"
				}
				fmt.Fprintf(&b, "    client-fingerprint: %s\n", fp)
				if p.PinSHA256 != "" {
					fmt.Fprintf(&b, "    fingerprint: %s\n", p.PinSHA256)
				} else if p.Insecure {
					b.WriteString("    skip-cert-verify: true\n")
				}
			}
		case "vmess":
			alterID := p.AlterID
			if alterID == "" {
				alterID = "0"
			}
			cipher := p.Cipher
			if cipher == "" {
				cipher = "auto"
			}
			fmt.Fprintf(&b, "    uuid: %q\n    alterId: %s\n    cipher: %s\n    udp: true\n", p.UUID, alterID, cipher)
			if p.Network == "ws" {
				path := p.Path
				if path == "" {
					path = "/"
				}
				fmt.Fprintf(&b, "    network: ws\n    ws-opts:\n      path: %q\n", path)
				if p.Host != "" {
					fmt.Fprintf(&b, "      headers:\n        Host: %q\n", p.Host)
				}
			}
			if p.TLS {
				b.WriteString("    tls: true\n")
				if p.SNI != "" {
					fmt.Fprintf(&b, "    servername: %s\n", p.SNI)
				}
				if p.Insecure || p.SNI == "" {
					// 无 SNI 多为自签证书节点，验必败 (2026-12-26 Wendy 反馈同型)
					b.WriteString("    skip-cert-verify: true\n")
				}
			}
		case "hysteria2":
			fmt.Fprintf(&b, "    password: %q\n", p.Password)
			if p.SNI != "" {
				fmt.Fprintf(&b, "    sni: %s\n", p.SNI)
			}
			if p.PinSHA256 != "" {
				fmt.Fprintf(&b, "    fingerprint: %s\n", p.PinSHA256)
			} else if p.Insecure {
				b.WriteString("    skip-cert-verify: true\n")
			}
			if p.Obfs != "" {
				fmt.Fprintf(&b, "    obfs: %s\n    obfs-password: %s\n", p.Obfs, p.ObfsPass)
			}
			if p.Up != "" {
				fmt.Fprintf(&b, "    up: %s Mbps\n    down: %s Mbps\n", p.Up, p.Down)
			}
		case "anytls":
			fmt.Fprintf(&b, "    password: %q\n    udp: true\n", p.Password)
			if p.SNI != "" {
				fmt.Fprintf(&b, "    sni: %s\n", p.SNI)
			}
			if p.Insecure {
				b.WriteString("    skip-cert-verify: true\n")
			}
		case "ss":
			cipher := p.Cipher
			if cipher == "" {
				cipher = "aes-256-gcm"
			}
			fmt.Fprintf(&b, "    cipher: %s\n    password: %q\n    udp: true\n", cipher, p.Password)
			if p.Plugin != "" {
				fmt.Fprintf(&b, "    plugin: %s\n    plugin-opts:\n", p.Plugin)
				if p.PluginMode != "" {
					fmt.Fprintf(&b, "      mode: %s\n", p.PluginMode)
				}
				if p.PluginHost != "" {
					fmt.Fprintf(&b, "      host: %q\n", p.PluginHost)
				}
				if p.PluginPath != "" {
					fmt.Fprintf(&b, "      path: %q\n", p.PluginPath)
				}
				if p.PluginTLS {
					b.WriteString("      tls: true\n")
				}
			}
		case "trojan":
			fmt.Fprintf(&b, "    password: %q\n    udp: true\n", p.Password)
			if p.SNI != "" {
				fmt.Fprintf(&b, "    sni: %s\n", p.SNI)
			}
			if p.ALPN != "" {
				fmt.Fprintf(&b, "    alpn: [%s]\n", p.ALPN)
			}
			if p.Insecure {
				b.WriteString("    skip-cert-verify: true\n")
			}
			if p.Network == "ws" {
				path := p.Path
				if path == "" {
					path = "/"
				}
				fmt.Fprintf(&b, "    network: ws\n    ws-opts:\n      path: %q\n", path)
				if p.Host != "" {
					fmt.Fprintf(&b, "      headers:\n        Host: %q\n", p.Host)
				}
			}
			if p.Network == "grpc" && p.Path != "" {
				fmt.Fprintf(&b, "    network: grpc\n    grpc-opts:\n      grpc-service-name: %q\n", p.Path)
			}
		case "socks5":
			if p.UUID != "" {
				fmt.Fprintf(&b, "    username: %q\n    password: %q\n", p.UUID, p.Password)
			}
			b.WriteString("    udp: true\n")
			if p.TLS {
				b.WriteString("    tls: true\n")
			}
			if p.Insecure {
				b.WriteString("    skip-cert-verify: true\n")
			}
		case "http":
			if p.UUID != "" {
				fmt.Fprintf(&b, "    username: %q\n    password: %q\n", p.UUID, p.Password)
			}
			if p.TLS {
				b.WriteString("    tls: true\n")
				if p.SNI != "" {
					fmt.Fprintf(&b, "    sni: %s\n", p.SNI)
				}
			}
			if p.Insecure || (p.TLS && p.SNI == "") {
				// https 节点无 SNI 多为自签证书，验必败 unknown authority
				// (2026-12-26 Wendy 反馈：http 节点连不上)
				b.WriteString("    skip-cert-verify: true\n")
			}
		case "hysteria":
			if p.Password != "" {
				fmt.Fprintf(&b, "    auth-str: %q\n", p.Password)
			}
			if p.SNI != "" {
				fmt.Fprintf(&b, "    sni: %s\n", p.SNI)
			}
			if p.Insecure {
				b.WriteString("    skip-cert-verify: true\n")
			}
			if p.Up != "" {
				fmt.Fprintf(&b, "    up: %s\n    down: %s\n", p.Up, p.Down)
			}
		case "tuic":
			relay := p.UDPRelay
			if relay == "" {
				relay = "native"
			}
			congestion := p.Congestion
			if congestion == "" {
				congestion = "bbr"
			}
			fmt.Fprintf(&b, "    uuid: %q\n    password: %q\n    udp-relay-mode: %s\n    congestion-controller: %s\n", p.UUID, p.Password, relay, congestion)
			if p.SNI != "" {
				fmt.Fprintf(&b, "    sni: %s\n", p.SNI)
			}
			if p.ALPN != "" {
				fmt.Fprintf(&b, "    alpn: [%s]\n", p.ALPN)
			}
			if p.Insecure {
				b.WriteString("    skip-cert-verify: true\n")
			}
		}
		if o.WarpFront {
			b.WriteString("    dialer-proxy: WARP前置\n")
		}
	}
	b.WriteString("proxy-groups:\n  - name: 家宽出口\n    type: select\n    proxies:\n")
	for _, n := range names {
		fmt.Fprintf(&b, "      - %q\n", n)
	}
	b.WriteString("rules:\n" + quicRejectRule)
	if o.ChinaDirect {
		// 国内直连：中国IP库分流，库随包内置+7天更新（geoip.dat）；
		// GEOIP加no-resolve(v0.5.5): 只判裸IP, 域名不主动解析——否则国外域名
		// 被国内DNS解析成CN IP会误判直连泄漏本机出口(真机实测Google系域名)
		b.WriteString("  - GEOSITE,cn,DIRECT\n  - GEOIP,CN,DIRECT,no-resolve\n")
	}
	b.WriteString("  - MATCH,家宽出口\n")
	return b.String()
}

// freeSysProxyYAML 免费连接系统代理模式 (v0.6.3)：OpenVPN 隧道网卡
// 已建但不接管整机路由，mihomo 开 7890 系统代理口，出站用
// type:direct + interface-name 绑隧道网卡——只有读系统代理的软件
// 流量经家宽出口，其余走本机宽带。国内直连开时国内域名/IP 走
// 内置 DIRECT (物理网卡) 不绕家宽。DNS fake-ip + respect-rules，
// 非 CN 解析经隧道 DoH，CN 经 223.5.5.5 直连。
func freeSysProxyYAML(adapter string, chinaDirect bool) string {
	var b strings.Builder
	b.WriteString("# 云上老兵·家宽 Windows 免费连接系统代理配置（自动生成）\n")
	b.WriteString("mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nipv6: false\n")
	b.WriteString("external-controller: 127.0.0.1:9090\n")
	b.WriteString("dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  respect-rules: true\n  nameserver:\n    - 'https://1.1.1.1/dns-query#免费家宽出口'\n  proxy-server-nameserver:\n    - 223.5.5.5\n    - 8.8.8.8\n")
	if chinaDirect {
		b.WriteString("  nameserver-policy:\n    'geosite:cn':\n      - 223.5.5.5\n")
	}
	fmt.Fprintf(&b, "proxies:\n  - name: 免费家宽出口\n    type: direct\n    udp: true\n    interface-name: %s\n", adapter)
	b.WriteString("rules:\n" + quicRejectRule)
	if chinaDirect {
		b.WriteString("  - GEOSITE,cn,DIRECT\n  - GEOIP,CN,DIRECT,no-resolve\n")
	}
	b.WriteString("  - MATCH,免费家宽出口\n")
	return b.String()
}
