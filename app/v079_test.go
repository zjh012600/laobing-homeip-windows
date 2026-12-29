package main

import (
	"strings"
	"testing"
)

// QUIC 拦截：服务器与免费系统代理两条配置 rules 第一行都是
// UDP 443 REJECT，且在国内直连分流之前；关国内直连也照样拦。
func TestQuicRejectRuleFirst(t *testing.T) {
	ps := []Proxy{{Name: "n1", Type: "hysteria2", Server: "example.com", Port: 443}}
	for name, y := range map[string]string{
		"server-china":   mihomoYAML(ps, Options{ChinaDirect: true}),
		"server-nochina": mihomoYAML(ps, Options{}),
		"server-tun":     mihomoYAML(ps, Options{TUN: true, ChinaDirect: true}),
		"free-china":     freeSysProxyYAML("LaobingHomeIP", true),
		"free-nochina":   freeSysProxyYAML("LaobingHomeIP", false),
	} {
		if !strings.Contains(y, "rules:\n"+quicRejectRule) {
			t.Errorf("%s: rules 第一行不是 QUIC 拦截", name)
		}
		if n := strings.Count(y, quicRejectRule); n != 1 {
			t.Errorf("%s: QUIC 拦截应恰好 1 条，实际 %d", name, n)
		}
		if i, j := strings.Index(y, quicRejectRule), strings.Index(y, "GEOSITE,cn"); j >= 0 && i > j {
			t.Errorf("%s: QUIC 拦截必须在 GEOSITE 分流之前", name)
		}
		// 只拦 UDP 443，不误伤 DNS 53 与 TCP 443。
		if strings.Contains(y, "DST-PORT,53") || strings.Contains(y, "NETWORK,TCP") {
			t.Errorf("%s: 规则误伤 DNS/TCP", name)
		}
	}
}
