package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// v0.4.5 真机第4台：PUSH_REPLY+opened 后 NETSH 设址/删DNS/设DNS
// 每步 10-14 秒，35 秒硬上限在设 DNS 途中杀掉已通隧道。

const segOpenedNetsh = "PUSH: Received control message: 'PUSH_REPLY,ifconfig 10.211.1.5 10.211.1.6'\n" +
	"open_tun\nwintun device [LaobingHomeIP] opened\n" +
	"NETSH: C:\\Windows\\system32\\netsh.exe interface ip set address 65 static 10.211.1.5 255.255.255.252\n"

func TestOpenedExtendsWait(t *testing.T) {
	if w := ovpnNoProgressWindow(segOpenedNetsh); w != 45*time.Second {
		t.Fatalf("opened no-progress window = %v, want 45s", w)
	}
	if c := ovpnHardCap(segOpenedNetsh); c != 120*time.Second {
		t.Fatalf("opened hard cap = %v, want 120s", c)
	}
	// 未 opened 的死节点仍快换，不拖慢换台
	if w := ovpnNoProgressWindow("Attempting to establish TCP connection"); w != 8*time.Second {
		t.Fatalf("pre-push window = %v, want 8s", w)
	}
	if c := ovpnHardCap("Attempting to establish TCP connection"); c != 35*time.Second {
		t.Fatalf("pre-push hard cap = %v, want 35s", c)
	}
	pushOnly := "PUSH_REPLY,ifconfig 10.0.0.2 10.0.0.1\n"
	if ovpnNoProgressWindow(pushOnly) != 20*time.Second || ovpnHardCap(pushOnly) != 60*time.Second {
		t.Fatal("PUSH_REPLY stage must get intermediate wait")
	}
}

func TestNetshStepsCountAsProgress(t *testing.T) {
	s1 := segOpenedNetsh
	s2 := s1 + "NETSH: C:\\Windows\\system32\\netsh.exe interface ip delete dns 65 all\n"
	s3 := s2 + "NETSH: C:\\Windows\\system32\\netsh.exe interface ip set dns 65 static 10.211.254.254 validate=no\n"
	if ovpnProgressSignature(s1) == ovpnProgressSignature(s2) ||
		ovpnProgressSignature(s2) == ovpnProgressSignature(s3) {
		t.Fatal("each NETSH step must change progress signature")
	}
	// PUSH_REQUEST 重发不算进展
	a := "Peer Connection Initiated\nSENT CONTROL [opengw.net]: 'PUSH_REQUEST' (status=1)\n"
	b := a + "SENT CONTROL [opengw.net]: 'PUSH_REQUEST' (status=1)\n"
	if ovpnProgressSignature(a) != ovpnProgressSignature(b) {
		t.Fatal("PUSH_REQUEST resend must not count as progress")
	}
}

func TestConfigDropsSlowWindowsOptionsKeepsDNS(t *testing.T) {
	node := strings.Replace(sampleOvpn, "client\n",
		"client\nblock-outside-dns\nregister-dns\nip-win32 netsh\n", 1)
	cfg, err := buildOpenVPNConfig(node, true, 18081)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(cfg, "\n") {
		switch strings.TrimSpace(line) {
		case "block-outside-dns", "register-dns", "ip-win32 netsh":
			t.Fatalf("slow option must be stripped: %q\n%s", line, cfg)
		}
	}
	if !strings.Contains(cfg, "pull-filter ignore \"block-outside-dns\"") ||
		!strings.Contains(cfg, "pull-filter ignore \"register-dns\"") {
		t.Fatalf("pushed slow options must be ignored\n%s", cfg)
	}
	// DNS 不忽略：忽略会让 DNS 直走局域网路由器泄漏
	if strings.Contains(cfg, "pull-filter ignore \"dhcp-option") {
		t.Fatalf("dhcp-option DNS must be kept\n%s", cfg)
	}
}

func TestAdapterCachePersist(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir()) // v0.4.7 缓存迁 AppData(stateDir)
	dir := t.TempDir()
	k := &Kernel{dir: dir, ensuredAdapters: map[int]bool{1: true}}
	if k.adapterCacheHit("LaobingHomeIP") {
		t.Fatal("empty cache must miss")
	}
	k.adapterCacheStore("LaobingHomeIP")
	k.adapterCacheStore("LaobingHomeIP") // 重复存不重复行
	b, _ := os.ReadFile(k.adapterCachePath())
	if strings.Count(string(b), "LaobingHomeIP") != 1 {
		t.Fatalf("cache must hold name once: %q", b)
	}
	// 新进程 (新 Kernel) 直接命中，跳过 tapctl list
	k2 := &Kernel{dir: dir}
	if !k2.adapterCacheHit("LaobingHomeIP") {
		t.Fatal("persisted cache must hit in new process")
	}
	k.adapterCacheInvalidate("LaobingHomeIP")
	if k.adapterCacheHit("LaobingHomeIP") || k.ensuredAdapters[1] {
		t.Fatal("invalidate must clear disk and memory cache")
	}
}
