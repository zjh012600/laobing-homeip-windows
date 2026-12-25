package main

import (
	"strings"
	"testing"
)

// v0.4.6 真机：Initialization 后 WSAECONNABORTED 刷屏重启。根因嫌疑
// 服务端 redirect-gateway def1 让 openvpn 给 remote(127.0.0.1 转发口)
// 加经物理网关的主机路由，打坏本地回环。改忽略推送 redirect-gateway
// + 手动 def1 两条 /1 路由；直连阶段自己加节点 /32 经原网关。
func TestV046ManualDef1NoLoopbackRoute(t *testing.T) {
	src := "client\ndev tun\nproto tcp\nremote 219.100.37.167 443\n" +
		"redirect-gateway def1\nroute 127.0.0.1 255.255.255.255 net_gateway\n" +
		"auth-user-pass\n<ca>\nMIIB\n</ca>\n"
	warp, err := buildOpenVPNConfig(src, true, 6049)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"pull-filter ignore \"redirect-gateway\"\n",
		"route 0.0.0.0 128.0.0.0 vpn_gateway\n",
		"route 128.0.0.0 128.0.0.0 vpn_gateway\n",
		"route 162.159.192.0 255.255.252.0 net_gateway\n",
		"remote 127.0.0.1 6049\n",
	} {
		if !strings.Contains(warp, want) {
			t.Fatalf("warp config missing %q\n%s", want, warp)
		}
	}
	// 节点自带 redirect-gateway 与 127 路由必须剥净 (pull-filter 行除外)
	for _, line := range strings.Split(warp, "\n") {
		lt := strings.TrimSpace(line)
		if strings.HasPrefix(lt, "redirect-gateway") {
			t.Fatalf("redirect-gateway must be stripped\n%s", warp)
		}
		if strings.HasPrefix(lt, "route 127.") {
			t.Fatalf("loopback route must not exist in warp config\n%s", warp)
		}
	}
	direct, err := buildOpenVPNConfig(src, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 直连：手动 def1 + 节点 /32 经原网关防环路，同样无 127 路由
	for _, want := range []string{
		"route 0.0.0.0 128.0.0.0 vpn_gateway\n",
		"route 128.0.0.0 128.0.0.0 vpn_gateway\n",
		"route 219.100.37.167 255.255.255.255 net_gateway\n",
	} {
		if !strings.Contains(direct, want) {
			t.Fatalf("direct config missing %q\n%s", want, direct)
		}
	}
	if strings.Contains(direct, "route 127.") {
		t.Fatalf("loopback route must not exist in direct config\n%s", direct)
	}
}

func TestV046DataPlaneDeadAfterInit(t *testing.T) {
	seg := "Initialization Sequence Completed\n" +
		"write TCPv4_CLIENT: Software caused connection abort (WSAECONNABORTED)\n"
	if !ovpnDataPlaneDead(ovpnAfterInit(seg)) {
		t.Fatal("abort after init must be judged dead")
	}
	ok := "Initialization Sequence Completed\nData Channel: cipher 'AES-128-CBC'\n"
	if ovpnDataPlaneDead(ovpnAfterInit(ok)) {
		t.Fatal("clean init must not be judged dead")
	}
	// Initialization 之前的 reset 不算 (重连后成功段)
	old := "Connection reset, restarting [-1]\nInitialization Sequence Completed\n"
	if ovpnDataPlaneDead(ovpnAfterInit(old)) {
		t.Fatal("reset before init must not kill settled tunnel")
	}
	if !isLoopbackRouteDest("127.0.0.1") || isLoopbackRouteDest("219.100.37.167") {
		t.Fatal("loopback dest detection wrong")
	}
}
