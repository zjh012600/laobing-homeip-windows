package main

import (
	"strings"
	"testing"
)

// v0.5.5 分流误判修复：GEOIP no-resolve + DNS nameserver-policy 防污染。
// 真机实测 fonts.googleapis.com 等被223.5.5.5解析成CN IP误判DIRECT。
func TestV055GeoIPNoResolveAndDNSPolicy(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	ps := []Proxy{{Name: "n1", Type: "vless", Server: "example.com", Port: 443, UUID: "u"}}
	y := mihomoYAML(ps, Options{ChinaDirect: true})
	for _, want := range []string{
		"GEOIP,CN,DIRECT,no-resolve",
		"respect-rules: true",
		"https://1.1.1.1/dns-query",
		"nameserver-policy:",
		"'geosite:cn':",
		"proxy-server-nameserver:",
	} {
		if !strings.Contains(y, want) {
			t.Errorf("chinaDirect config missing %q\n%s", want, y)
		}
	}
	if strings.Contains(y, "GEOIP,CN,DIRECT\n") {
		t.Error("old GEOIP without no-resolve still present")
	}
	// 关国内直连：无GEO规则、无CN DNS policy，非CN仍经代理DoH解析
	y2 := mihomoYAML(ps, Options{})
	if strings.Contains(y2, "GEOIP") || strings.Contains(y2, "nameserver-policy") {
		t.Errorf("chinaDirect off must not emit geo/policy\n%s", y2)
	}
	if !strings.Contains(y2, "respect-rules: true") {
		t.Error("chinaDirect off still needs respect-rules DNS via proxy")
	}
}
