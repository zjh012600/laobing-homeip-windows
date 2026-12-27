package main

import (
	"strings"
	"testing"
)

// VLESS HTTPUpgrade 第6协议: 链接解析 -> mihomo 配置 network:ws + v2ray-http-upgrade,
// Clash YAML 导入回读, 直连红标判定。
func TestHttpUpgradeLinkToYAML(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@example.com:21007?encryption=none&security=tls&sni=example.com&fp=chrome&insecure=0&pinSHA256=AA:BB&type=httpupgrade&host=example.com&path=%2Fhttpupgrade#云上老兵-VLESS HTTPUpgrade-直连极速"
	p, ok := parseLink(link)
	if !ok || p.Type != "vless" || p.Network != "httpupgrade" || p.Path != "/httpupgrade" || p.Host != "example.com" {
		t.Fatalf("parseLink: %+v ok=%v", p, ok)
	}
	y := mihomoYAML([]Proxy{p}, Options{})
	for _, want := range []string{"network: ws", "v2ray-http-upgrade: true", "path: \"/httpupgrade\"", "fingerprint: AA:BB"} {
		if !strings.Contains(y, want) {
			t.Fatalf("yaml missing %q:\n%s", want, y)
		}
	}
	if !serverDirectExit("panel", p) {
		t.Fatal("httpupgrade 直连节点应标红")
	}
}

func TestHttpUpgradeClashImport(t *testing.T) {
	raw := "proxies:\n  - name: 云上老兵-VLESS HTTPUpgrade-直连极速\n    type: vless\n    server: example.com\n    port: 21007\n    uuid: 11111111-2222-3333-4444-555555555555\n    network: ws\n    tls: true\n    servername: example.com\n    ws-opts:\n      path: /httpupgrade\n      v2ray-http-upgrade: true\n      headers:\n        Host: example.com\n    fingerprint: AA:BB\n"
	proxies, _, ok := parseClashYAML(raw)
	if !ok || len(proxies) != 1 || !proxies[0].HttpUpgrade || proxies[0].Path != "/httpupgrade" {
		t.Fatalf("parseClashYAML: %+v ok=%v", proxies, ok)
	}
	y := mihomoYAML(proxies, Options{})
	if !strings.Contains(y, "v2ray-http-upgrade: true") {
		t.Fatalf("yaml missing http-upgrade:\n%s", y)
	}
}
