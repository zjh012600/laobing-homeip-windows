package main

import (
	"strings"
	"testing"
)

// v0.4.2 真机：PUSH_REPLY 收到后死在 open_tun，系统现成 wintun
// 网卡被占用。v0.4.3 专用网卡名/tapctl 解析/占用判读单测。
func TestDedicatedAdapterName(t *testing.T) {
	if dedicatedAdapterName(1) != "LaobingHomeIP" ||
		dedicatedAdapterName(2) != "LaobingHomeIP2" ||
		dedicatedAdapterName(3) != "LaobingHomeIP3" {
		t.Fatal("dedicated adapter names must be unique per try")
	}
}

func TestParseTapctlList(t *testing.T) {
	out := "'OpenVPN Wintun' {37217669-42DA-4657-A55B-0D995D328250} wintun\n" +
		"'LaobingHomeIP' {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} wintun\n" +
		"'OpenVPN TAP-Windows6' {9C6B25CA-0AF0-4752-AD4A-032947F6A6FD} tap-windows6\n"
	names := parseTapctlList(out)
	if len(names) != 2 || !adapterExists(names, "laobinghomeip") ||
		adapterExists(names, "LaobingHomeIP2") {
		t.Fatalf("parse tapctl list = %v", names)
	}
}

func TestIsWintunInUseError(t *testing.T) {
	seg := "open_tun\nAdapter {37217669-42DA-4657-A55B-0D995D328250} is already in use\n" +
		"Failed to register {37217669-42DA-4657-A55B-0D995D328250} adapter ring buffers\n" +
		"All wintun adapters on this system are currently in use or disabled.\n" +
		"Exiting due to fatal error"
	if !isWintunInUseError(seg) {
		t.Fatal("wintun in-use log must be detected")
	}
	if isWintunInUseError("AUTH_FAILED") || isWintunInUseError("Initialization Sequence Completed") {
		t.Fatal("non-wintun log must not be flagged")
	}
}

func TestBuildOpenVPNConfigAuthRetryNoneAndNoDevNode(t *testing.T) {
	src := "client\ndev tun\ndev-node \"OpenVPN Wintun\"\nwindows-driver tap-windows6\n" +
		"auth-retry interact\nproto tcp\nremote 219.100.37.84 443\n<ca>\nMIIB\n</ca>\n"
	cfg, err := buildOpenVPNConfig(src, true, 18081)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "auth-retry none\n") || strings.Count(cfg, "auth-retry") != 1 {
		t.Fatalf("auth-retry must be none once (AUTH_FAILED fast swap)\n%s", cfg)
	}
	if strings.Contains(cfg, "dev-node") || strings.Contains(cfg, "windows-driver") {
		t.Fatalf("node dev-node/windows-driver must be stripped, ours via args\n%s", cfg)
	}
}
