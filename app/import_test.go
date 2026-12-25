package main

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

func TestImportNodeLinks(t *testing.T) {
	ssSIP002 := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:p@ss")) +
		"@example.com:8388/?plugin=" + "obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com" + "#SS节点"
	ssLegacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret@example.org:443")) + "#旧SS"
	text := strings.Join([]string{
		ssSIP002, ssLegacy,
		"trojan://secret@example.com:443?sni=example.com&allowInsecure=1#Trojan节点",
		"socks5://user:pass@example.com:1080#Socks节点",
		"hysteria://example.com:443?auth=secret&peer=example.com&insecure=1&upmbps=50&downmbps=100#Hy1",
		"ss://aes-128-gcm:plain@example.net:8388#明文SS",
		"unknown://whatever@example.com:1234#不支持",
	}, "\n")
	res, err := importText(text)
	if err != nil {
		t.Fatal(err)
	}
	ps := res.Proxies
	if res.Label != "导入的节点" || res.Kind != "import" || res.Stored != "" || len(ps) != 6 || res.Skipped != 1 {
		t.Fatalf("res=%+v n=%d", res, len(ps))
	}
	y := mihomoYAML(ps, Options{})
	for _, want := range []string{
		"type: ss", "cipher: aes-256-gcm", `password: "p@ss"`, "plugin: obfs", "mode: http",
		"type: trojan", "skip-cert-verify: true",
		"type: socks5", `username: "user"`,
		"type: hysteria", `auth-str: "secret"`,
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("yaml missing %s\n%s", want, y)
		}
	}
}

func TestImportClashYAML(t *testing.T) {
	body := `
port: 7890
proxies:
  - name: 香港01
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    udp: true
  - name: 日本01
    type: trojan
    server: jp.example.com
    port: 443
    password: secret2
    sni: jp.example.com
    skip-cert-verify: true
    network: ws
    ws-opts:
      path: /trojan
      headers:
        Host: jp.example.com
  - name: 不支持
    type: snell
    server: x.example.com
    port: 443
proxy-groups:
  - name: PROXY
    type: select
    proxies: [香港01]
`
	ps, skipped := parseAnySubscription(body)
	if len(ps) != 2 || skipped != 1 {
		t.Fatalf("n=%d skipped=%d", len(ps), skipped)
	}
	y := mihomoYAML(ps, Options{})
	for _, want := range []string{"香港01", "type: ss", "type: trojan", "ws-opts", `Host: "jp.example.com"`} {
		if !strings.Contains(y, want) {
			t.Fatalf("yaml missing %s\n%s", want, y)
		}
	}
}

func TestImportBase64Subscription(t *testing.T) {
	inner := "trojan://a@example.com:443#甲\ntrojan://b@example.com:443#甲\n"
	body := base64.URLEncoding.EncodeToString([]byte(inner))
	ps, _ := parseAnySubscription(body)
	if len(ps) != 2 || ps[0].Name == ps[1].Name {
		t.Fatalf("base64/dedup failed: %+v", ps)
	}
}

func TestLatencyKinds(t *testing.T) {
	if !isUDPType("hysteria2") || !isUDPType("tuic") || isUDPType("vless") || isUDPType("ss") {
		t.Fatal("udp type classification wrong")
	}
	// 握手通的排前、整圈快的排前；没测成 (-2) 不判死排后
	ps := []Proxy{{Name: "慢"}, {Name: "快"}, {Name: "没测成"}, {Name: "不通"}}
	lat := map[string]latencyResult{
		"慢":   {Handshake: 900},
		"快":   {Handshake: 300},
		"没测成": {Handshake: -2},
		"不通":  {Handshake: -1},
	}
	ranked := rankByHandshake(ps, lat)
	if ranked[0].Name != "快" || ranked[1].Name != "慢" {
		t.Fatalf("rank wrong: %+v", ranked)
	}
}

func TestSubscriptionName(t *testing.T) {
	h := http.Header{}
	h.Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte("我的机场")))
	if got := subscriptionName(h, "sub.example.com"); got != "我的机场" {
		t.Fatalf("profile-title base64: %s", got)
	}
	h = http.Header{}
	h.Set("Content-Disposition", `attachment; filename="fast-airport.yaml"`)
	if got := subscriptionName(h, "sub.example.com"); got != "fast-airport" {
		t.Fatalf("filename: %s", got)
	}
	h = http.Header{}
	h.Set("Content-Disposition", `attachment; filename="config.yaml"`)
	if got := subscriptionName(h, "sub.example.com"); got != "sub.example.com" {
		t.Fatalf("generic filename should fall back to host: %s", got)
	}
	if got := subscriptionName(nil, "sub.example.com"); got != "sub.example.com" {
		t.Fatalf("host fallback: %s", got)
	}
}
