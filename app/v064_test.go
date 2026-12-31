package main

import (
	"os"
	"strings"
	"testing"
)

// v0.6.4 修 v0.6.3 免费系统代理 EOF 回归：route-nopull 后隧道网卡
// 只有 /30 直连路由，mihomo interface-name 绑网卡拨公网无路由可选，
// CONNECT 被关、出口验活 EOF，隧道起来也换台。补高 metric 默认路由
// 经隧道对端网关（整机不全局），加完回读 NextHop。
func TestV064FreeSysProxyRoute(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want >=0.6.5", version)
	}
	seg := "PUSH: Received control message: 'PUSH_REPLY,ping 3,ping-restart 10,ifconfig 10.239.85.169 10.239.85.170,dhcp-option DNS 10.239.254.254,route-gateway 10.239.85.170,redirect-gateway def1'\n" +
		"NETSH: netsh.exe interface ip set address 66 static 10.239.85.169 255.255.255.252\n" +
		"Initialization Sequence Completed\n"
	local, peer := parseTunnelIfconfig(seg)
	if local != "10.239.85.169" || peer != "10.239.85.170" {
		t.Errorf("parseTunnelIfconfig=(%q,%q) want (10.239.85.169,10.239.85.170)", local, peer)
	}
	if l, p := parseTunnelIfconfig("no ifconfig here"); l != "" || p != "" {
		t.Errorf("empty segment must parse empty, got (%q,%q)", l, p)
	}
	// 最后一次 PUSH_REPLY 为准（换台重连形态）
	seg2 := seg + "PUSH_REPLY,ifconfig 10.246.1.37 10.246.1.38,route-gateway 10.246.1.38\n"
	if _, p := parseTunnelIfconfig(seg2); p != "10.246.1.38" {
		t.Errorf("last PUSH_REPLY peer=%q want 10.246.1.38", p)
	}
	yaml := freeSysProxyYAML("LaobingHomeIP", true)
	for _, want := range []string{"interface-name: LaobingHomeIP", "dns-query#免费家宽出口", "MATCH,免费家宽出口"} {
		if !strings.Contains(yaml, want) {
			t.Errorf("freeSysProxyYAML missing %q", want)
		}
	}
	win, _ := os.ReadFile("wintun_windows.go")
	for _, want := range []string{"addTunnelDefaultRoute", "-RouteMetric 9999", "NextHop", "Remove-NetRoute"} {
		if !strings.Contains(string(win), want) {
			t.Errorf("wintun_windows.go missing %q", want)
		}
	}
	main, _ := os.ReadFile("main.go")
	if !strings.Contains(string(main), "kernel.addTunnelDefaultRoute(ctx, adapter, kernel.TunnelPeer())") {
		t.Error("main.go must add tunnel route before mihomo in free sys-proxy mode")
	}
	// 路由必须在起 mihomo 之前加
	if strings.Index(string(main), "addTunnelDefaultRoute") > strings.Index(string(main), "freeSysProxyYAML(adapter") {
		t.Error("tunnel route must be added before StartMihomo freeSysProxyYAML")
	}
}
