package main

import (
	"os"
	"strings"
	"testing"
)

// v0.6.3 用户定版：免费不要默认全局。没勾虚拟网卡=系统代理
// (不加 def1 路由、mihomo 出站绑隧道网卡)，勾了才全局。
func TestV063FreeSysProxyDefault(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 { // 字符串比大小对 0.6.10 会误判
		t.Errorf("version=%s want 0.6.5", version)
	}
	sys, err := buildOpenVPNConfigMode(sampleOvpn, true, 18081, false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"route 0.0.0.0 128.0.0.0", "route 128.0.0.0 128.0.0.0", "162.159.192.0"} {
		if strings.Contains(sys, banned) {
			t.Errorf("sysproxy config must not contain %q", banned)
		}
	}
	if !strings.Contains(sys, "route-nopull") {
		t.Error("sysproxy config missing route-nopull")
	}
	glob, _ := buildOpenVPNConfigMode(sampleOvpn, true, 18081, false, true)
	if !strings.Contains(glob, "route 0.0.0.0 128.0.0.0 vpn_gateway") || strings.Contains(glob, "route-nopull") {
		t.Error("global config must keep def1, no route-nopull")
	}
	y := freeSysProxyYAML("LaobingHomeIP", true)
	for _, want := range []string{"mixed-port: 7890", "type: direct", "interface-name: LaobingHomeIP",
		"GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,免费家宽出口", "ipv6: false"} {
		if !strings.Contains(y, want) {
			t.Errorf("freeSysProxyYAML missing %q", want)
		}
	}
	if strings.Contains(y, "tun:") {
		t.Error("free sysproxy must not enable mihomo tun")
	}
	// 免费系统代理检验判 sysproxy_only，不冒充全局
	in := globalCheckInput{Connected: true, Mode: "free", SysProxy: true,
		StoredExit: "219.1.1.1", ProxyIP: "219.1.1.1", DirectIP: "114.2.2.2"}
	if v, ok, _, _ := judgeGlobalCheck(in); v != "sysproxy_only" || ok {
		t.Errorf("free sysproxy verdict %s %v", v, ok)
	}
	main, _ := os.ReadFile("main.go")
	for _, want := range []string{"freeGlobal := req.Opts.TUN", "freeSysProxyYAML(adapter", "setSystemProxy(true, logf)", "免费连接·系统代理模式（默认）"} {
		if !strings.Contains(string(main), want) {
			t.Errorf("main.go missing %q", want)
		}
	}
	ui, _ := os.ReadFile("ui.html")
	if !strings.Contains(string(ui), "默认系统代理：只有浏览器等读系统代理的软件走家宽") {
		t.Error("ui missing free sysproxy default wording")
	}
}
