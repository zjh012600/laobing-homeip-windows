package main

import (
	"strings"
	"testing"
)

func TestServerDirectExit(t *testing.T) {
	cases := []struct {
		kind string
		p    Proxy
		want bool
	}{
		// 配对组默认：Hy2 直连标红，其余家宽不标
		{"panel", Proxy{Name: "云上老兵-Hysteria2-直连极速", Type: "hysteria2"}, true},
		{"panel", Proxy{Name: "云上老兵-VLESS Reality-家宽", Type: "vless"}, false},
		{"panel", Proxy{Name: "云上老兵-VMess WS-家宽", Type: "vmess"}, false},
		{"panel", Proxy{Name: "云上老兵-TUIC5-家宽", Type: "tuic"}, false},
		{"panel", Proxy{Name: "云上老兵-AnyTLS-家宽", Type: "anytls"}, false},
		// 面板逐协议切换出口后名字跟着变，判定跟名字走不跟协议走
		{"panel", Proxy{Name: "云上老兵-Hysteria2-家宽", Type: "hysteria2"}, false},
		{"panel", Proxy{Name: "云上老兵-VLESS Reality-直连极速", Type: "vless"}, true},
		{"panel", Proxy{Name: "云上老兵-TUIC5-直连极速", Type: "tuic"}, true},
		{"panel", Proxy{Name: "云上老兵-SOCKS5-直连极速", Type: "socks5"}, true},
		// 重名去重后缀不影响判定
		{"panel", Proxy{Name: "云上老兵-Hysteria2-直连极速 (2)", Type: "hysteria2"}, true},
		{"panel", Proxy{Name: "云上老兵-Hysteria2-家宽 (2)", Type: "hysteria2"}, false},
		// 配对组名字没带标签：只按面板默认兜底 Hy2，明说家宽的不标
		{"panel", Proxy{Name: "hysteria2", Type: "hysteria2"}, true},
		{"panel", Proxy{Name: "家宽Hy2", Type: "hysteria2"}, false},
		{"panel", Proxy{Name: "vless", Type: "vless"}, false},
		// 导入节点判不出出口：协议是 Hy2、名字带直连字样都不误标
		{"import", Proxy{Name: "香港 Hy2 直连", Type: "hysteria2"}, false},
		{"import", Proxy{Name: "日本-直连极速", Type: "hysteria2"}, false},
		{"import", Proxy{Name: "美国01", Type: "ss"}, false},
		{"import", Proxy{Name: "家宽专线", Type: "trojan"}, false},
		// 把面板单节点链接粘进导入框：完整自家命名判得准，照样标/不标
		{"import", Proxy{Name: "云上老兵-Hysteria2-直连极速", Type: "hysteria2"}, true},
		{"import", Proxy{Name: "云上老兵-Hysteria2-家宽", Type: "hysteria2"}, false},
		{"", Proxy{Name: "云上老兵-AnyTLS-直连极速", Type: "anytls"}, true},
	}
	for _, c := range cases {
		if got := serverDirectExit(c.kind, c.p); got != c.want {
			t.Errorf("serverDirectExit(%q, %+v)=%v want %v", c.kind, c.p, got, c.want)
		}
	}
}

func TestRowsDirectWarnAndUIText(t *testing.T) {
	rows := rowsOf("panel", []Proxy{
		{Name: "云上老兵-Hysteria2-直连极速", Type: "hysteria2", Server: "example.com", Port: 443},
		{Name: "云上老兵-VLESS Reality-家宽", Type: "vless", Server: "example.com", Port: 21001},
	})
	if len(rows) != 2 || !rows[0].DirectWarn || rows[1].DirectWarn {
		t.Fatalf("rows=%+v", rows)
	}
	if !strings.Contains(uiHTML, "出口是服务器IP，不是家宽") || !strings.Contains(uiHTML, "DirectWarn") {
		t.Fatal("ui.html 缺直连警示文案/判定字段")
	}
}
