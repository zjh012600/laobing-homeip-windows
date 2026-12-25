package main

import (
	"os"
	"strings"
	"testing"
)

func TestParseAndYAML(t *testing.T) {
	sub := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@example.com:21001?type=tcp&security=reality&pbk=aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxkMTI&sid=ab&sni=www.microsoft.com&flow=xtls-rprx-vision#VLESS-Reality",
		"vmess://eyJ2IjogIjIiLCAicHMiOiAiVk1lc3MtV1MiLCAiYWRkIjogImV4YW1wbGUuY29tIiwgInBvcnQiOiAiMjEwMDIiLCAiaWQiOiAiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1IiwgImFpZCI6ICIwIiwgInNjeSI6ICJhdXRvIiwgIm5ldCI6ICJ3cyIsICJ0eXBlIjogIm5vbmUiLCAiaG9zdCI6ICJleGFtcGxlLmNvbSIsICJwYXRoIjogIi92bWVzcyIsICJ0bHMiOiAiIn0=",
		"hysteria2://pass@example.com:443?sni=example.com&insecure=1&upmbps=50&downmbps=100#Hy2",
		"tuic://11111111-2222-3333-4444-555555555555:pass@example.com:21004?sni=example.com&alpn=h3&insecure=1#TUIC",
		"anytls://pass@example.com:21005?sni=example.com&insecure=1#AnyTLS",
	}, "\n")
	ps := parseSubscription(sub)
	if len(ps) != 5 {
		t.Fatalf("want 5 proxies got %d", len(ps))
	}
	y := mihomoYAML(ps, Options{TUN: true, ChinaDirect: true, KillSwitch: true, WarpFront: true})
	for _, want := range []string{
		"tun:", "strict-route: true", "GEOIP,CN,DIRECT,no-resolve", "dialer-proxy: WARP前置", "reality-opts",
		// 与安卓已通配置对齐 (v0.3.1)
		"client-fingerprint: chrome", // Reality 缺此项内核报错
		"alterId: 0", "cipher: auto", "Host: \"example.com\"",
		"alpn: [h3]", "udp-relay-mode: native", "congestion-controller: bbr",
		"skip-cert-verify: true",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("yaml missing %s\n%s", want, y)
		}
	}
	if strings.Contains(y, "<nil>") {
		t.Fatalf("yaml contains <nil>\n%s", y)
	}
	os.WriteFile("/tmp/test-mihomo.yaml", []byte(y), 0o644)
}

func TestFingerprintFromSubscription(t *testing.T) {
	// 订阅 fp 字段优先于默认 chrome
	ps := parseSubscription("vless://11111111-2222-3333-4444-555555555555@example.com:21001?type=tcp&security=reality&pbk=abc&sid=ab&sni=www.microsoft.com&fp=firefox#VLESS")
	y := mihomoYAML(ps, Options{})
	if !strings.Contains(y, "client-fingerprint: firefox") {
		t.Fatalf("fp not honored\n%s", y)
	}
}
