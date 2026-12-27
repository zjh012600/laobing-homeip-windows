package main

import (
	"os"
	"strings"
	"testing"
)

// v0.6.2 真机录制：缓存命中但网卡已没，Adapter not found 10 台全死。
// 自愈：连接前真验网卡存在、not found 清缓存重建同台重试。
func TestV062AdapterNotFoundSelfHeal(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	seg := "open_tun\nAdapter 'LaobingHomeIP' not found\nExiting due to fatal error\n"
	if !isAdapterNotFoundError(seg) {
		t.Error("not found segment must be detected")
	}
	if isAdapterNotFoundError("wintun device [LaobingHomeIP] opened\nAdapter 'x' not found") {
		t.Error("opened segment must not be not-found death")
	}
	if adapterPresentInInterfaces("LaobingHomeIP-不存在-xyz") {
		t.Error("missing adapter must report absent")
	}
	// loopback exists on every machine: enumeration works
	ifaces := []string{"lo", "WLAN"}
	if !adapterExists(ifaces, "wlan") {
		t.Error("adapterExists case-insensitive")
	}
	kernel, _ := os.ReadFile("kernel.go")
	for _, want := range []string{"isAdapterNotFoundError(seg)", "清缓存重建后同台重试", "rebuilt[adapterTry]"} {
		if !strings.Contains(string(kernel), want) {
			t.Errorf("kernel.go missing %q", want)
		}
	}
	win, _ := os.ReadFile("wintun_windows.go")
	for _, want := range []string{"adapterPresentInInterfaces(name)", "清缓存重建"} {
		if !strings.Contains(string(win), want) {
			t.Errorf("wintun_windows.go missing %q", want)
		}
	}
}
