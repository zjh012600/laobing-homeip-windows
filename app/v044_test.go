package main

import (
	"strings"
	"testing"
)

// v0.4.4 真机三修回归：tapctl already exists 复用、opened 后不误杀、
// auth-user-pass vpn/vpn 内联、同 /24 打散。

func TestTapctlAlreadyExistsReuse(t *testing.T) {
	out := `Adapter "LaobingHomeIP" already exists (GUID {83A0D659-ED3F-47C9-97E7-9AAD6A61DA7D}).`
	if !tapctlAlreadyExists(out) {
		t.Fatal("already exists must be treated as reuse success")
	}
	if tapctlAlreadyExists("Failed to create adapter") {
		t.Fatal("real create failure must not be reuse")
	}
}

func TestParseTapctlListQuoteVariants(t *testing.T) {
	for _, out := range []string{
		"'LaobingHomeIP' {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} wintun\n",
		"\"LaobingHomeIP\" {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} wintun\n",
		"LaobingHomeIP {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} wintun\n",
	} {
		if !adapterExists(parseTapctlList(out), "LaobingHomeIP") {
			t.Fatalf("list variant not parsed: %q -> %v", out, parseTapctlList(out))
		}
	}
}

func TestWintunOpenedNotInUseError(t *testing.T) {
	// 真机原样：别的适配器 in use 行在前，专用网卡 opened+NETSH 在后
	seg := "open_tun\n" +
		"Adapter {37217669-42DA-4657-A55B-0D995D328250} is already in use\n" +
		"Failed to register {37217669-42DA-4657-A55B-0D995D328250} adapter ring buffers\n" +
		"wintun device [LaobingHomeIP] opened\n" +
		"NETSH: C:\\Windows\\system32\\netsh.exe interface ip set address 65 static 10.234.25.253 255.255.255.252\n"
	if isWintunInUseError(seg) {
		t.Fatal("opened adapter must not be killed as in-use")
	}
	if ovpnProgressRank(seg) < 10 {
		t.Fatalf("opened/NETSH must count as progress, rank=%d", ovpnProgressRank(seg))
	}
}

func TestBuildOpenVPNConfigInlineCreds(t *testing.T) {
	cfg, err := buildOpenVPNConfig(sampleOvpn, true, 18081)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>") {
		t.Fatalf("vpn/vpn inline creds missing\n%s", cfg)
	}
	// 裸 auth-user-pass 行不得残留 (只剩内联块)
	for _, line := range strings.Split(cfg, "\n") {
		if strings.TrimSpace(line) == "auth-user-pass" {
			t.Fatalf("bare auth-user-pass must be stripped\n%s", cfg)
		}
	}
}

func TestDiversifyNodesSkipsSame24(t *testing.T) {
	nodes := []Node{
		{IP: "219.100.37.167"}, {IP: "219.100.37.86"}, {IP: "219.100.37.31"},
		{IP: "219.100.37.52"}, {IP: "219.100.37.84"},
		{IP: "1.2.3.4"}, {IP: "5.6.7.8"}, {IP: "9.10.11.12"}, {IP: "13.14.15.16"},
	}
	out := diversifyNodes(nodes)
	if len(out) != len(nodes) {
		t.Fatalf("diversify must keep all candidates: %d", len(out))
	}
	seen := map[string]bool{}
	for _, n := range out[:5] {
		k := subnet24(n.IP)
		if seen[k] {
			t.Fatalf("first 5 must be distinct /24, got %v", out[:5])
		}
		seen[k] = true
	}
	if out[0].IP != "219.100.37.167" {
		t.Fatalf("highest score stays first: %v", out[0])
	}
}
