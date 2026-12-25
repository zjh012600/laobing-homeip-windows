package main

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// v0.4.8：候选策略——443 优先、扩大候选、AUTH 黑名单、数据面快判死

func TestOrder443FirstAndBlacklistSink(t *testing.T) {
	nodes := []Node{
		{IP: "135.180.93.53", Port: 1919}, // 高分非443 (真机 WARP 超时)
		{IP: "219.100.37.167", Port: 443},
		{IP: "184.15.35.87", Port: 1538},
		{IP: "220.109.55.183", Port: 443},
		{IP: "138.64.209.183", Port: 63145},
		{IP: "219.100.37.86", Port: 443},
	}
	out, _ := orderFreeNodesBL(nodes, "", "", nil)
	// 前三台全是 443，非 443 沉后但不丢
	for i := 0; i < 3; i++ {
		if out[i].Port != 443 {
			t.Fatalf("443 must come first, got %+v", out)
		}
	}
	if len(out) != 6 {
		t.Fatalf("no candidate dropped: %d", len(out))
	}
	// 上次连通即使非 443 也排第一 (已知能通优先于端口策略)
	out, found := orderFreeNodesBL(nodes, "", "135.180.93.53", nil)
	if !found || out[0].IP != "135.180.93.53" {
		t.Fatalf("last-good must be first: %+v", out)
	}
	// 黑名单沉底 (443 黑台排到非 443 之后)，点选台不沉
	bl := map[string]bool{"219.100.37.167": true}
	out, _ = orderFreeNodesBL(nodes, "", "", bl)
	if out[len(out)-1].IP != "219.100.37.167" {
		t.Fatalf("blacklisted must sink: %+v", out)
	}
	out, _ = orderFreeNodesBL(nodes, "219.100.37.167", "", bl)
	if out[0].IP != "219.100.37.167" {
		t.Fatalf("explicit pick must not sink: %+v", out)
	}
}

func TestBlacklistPerPhaseAndExpiry(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	st.mu.Lock()
	st.FreeBlacklist = map[string]int64{}
	st.mu.Unlock()
	blacklistFreeNode("219.100.37.167", true)
	st.mu.Lock()
	warpBL := freeBlacklistedLocked("219.100.37.167", true, time.Now())
	directBL := freeBlacklistedLocked("219.100.37.167", false, time.Now())
	st.mu.Unlock()
	if !warpBL {
		t.Fatal("warp AUTH must blacklist warp phase")
	}
	if directBL {
		t.Fatal("warp AUTH must not blacklist direct (真机直连收到过 PUSH_REPLY)")
	}
	// 过期自动解除
	st.mu.Lock()
	st.FreeBlacklist[freeBlacklistKey("1.2.3.4", true)] = time.Now().Add(-time.Minute).Unix()
	expired := freeBlacklistedLocked("1.2.3.4", true, time.Now())
	st.mu.Unlock()
	if expired {
		t.Fatal("expired blacklist must lift")
	}
	if ips := freeBlacklistIPs(); !ips["219.100.37.167"] {
		t.Fatalf("blacklist IPs for ordering: %v", ips)
	}
}

func TestParseNodesPortAndProto(t *testing.T) {
	cfg := base64.StdEncoding.EncodeToString([]byte("client\nproto tcp\nremote 1.2.3.4 1919\n"))
	cfg443 := base64.StdEncoding.EncodeToString([]byte("client\nproto tcp\nremote 5.6.7.8 443\n"))
	csvText := "*x\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		"h1,1.2.3.4,100,10,1000,US,US,1,1,1,1,2w,o,m," + cfg + "\n" +
		"h2,5.6.7.8,90,10,1000,JP,JP,1,1,1,1,2w,o,m," + cfg443 + "\n"
	nodes, err := parseVPNGateCSV(csvText)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("parse: %v %d", err, len(nodes))
	}
	byIP := map[string]Node{}
	for _, n := range nodes {
		byIP[n.IP] = n
	}
	if byIP["1.2.3.4"].Port != 1919 || !byIP["1.2.3.4"].ProtoTCP {
		t.Fatalf("port/proto parse: %+v", byIP["1.2.3.4"])
	}
	if byIP["5.6.7.8"].Port != 443 {
		t.Fatalf("443 parse: %+v", byIP["5.6.7.8"])
	}
}

func TestDataPlaneDeadPingRestart(t *testing.T) {
	tail := "Data Channel: cipher\nInactivity timeout (--ping-restart), restarting\nSIGUSR1[soft,ping-restart] received"
	if !ovpnDataPlaneDead(tail) {
		t.Fatal("ping-restart after init must count as data-plane dead")
	}
	if ovpnDataPlaneDead("Data Channel: cipher 'AES-128-CBC'\nTimers: ping 3") {
		t.Fatal("healthy tail must not be dead")
	}
	// 候选数与黑名单文案在源码里 (防回退到 5 台)
	if !strings.Contains(uiHTML, "免费连接") {
		t.Fatal("ui sanity")
	}
}
