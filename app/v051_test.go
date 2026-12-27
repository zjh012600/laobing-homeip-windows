package main

import (
	"os"
	"strings"
	"testing"
)

// v0.5.1：换出口/免费/分组列表折叠 + 默认显示10行框内滚动 + 记住上次状态落盘
func TestV051ListFold(t *testing.T) {
	b, _ := os.ReadFile("ui.html")
	s := string(b)
	for _, want := range []string{
		".freerows,.grprows,.exitrows{max-height:600px;overflow-y:auto",
		`id="freebox"`, `listToggle('free',this)`,
		`id="exitbox"`, `listToggle(\'exit\',this)`, `class="exitrows"`,
		"listToggle(\\'grp:'+g.id+'\\',this)",
		"let listOpen={free:true,exit:false}",
		"s.list_open", "fb.open=listOpen.free!==false",
		"JSON.stringify({ListOpen:o})",
		"默认显示10行",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ui.html 缺 %s", want)
		}
	}
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
}

func TestV051ListOpenPersist(t *testing.T) {
	st.mu.Lock()
	st.ListOpen = map[string]bool{"free": false, "exit": true, "grp:g1": false}
	snap := snapshotLocked()
	st.mu.Unlock()
	if snap.ListOpen["free"] || !snap.ListOpen["exit"] || snap.ListOpen["grp:g1"] {
		t.Errorf("snapshot ListOpen 不对: %v", snap.ListOpen)
	}
	for _, fn := range []string{"main.go", "persist.go"} {
		b, _ := os.ReadFile(fn)
		if !strings.Contains(string(b), "ListOpen") {
			t.Errorf("%s 缺 ListOpen 落盘/下发", fn)
		}
	}
	mb, _ := os.ReadFile("main.go")
	if !strings.Contains(string(mb), `"list_open": st.ListOpen`) {
		t.Error("apiStatus 应下发 list_open")
	}
}

func TestV051QuicProbeAndSpeedButton(t *testing.T) {
	pkt := quicVnProbePacket()
	if len(pkt) != 1200 || pkt[0] != 0xC0 || pkt[1] != 0x12 {
		t.Errorf("QUIC VN探测包不对 len=%d", len(pkt))
	}
	if !isQuicVersionNegotiation([]byte{0xC0, 0, 0, 0, 0, 8, 1}) {
		t.Error("VN回包判定不对")
	}
	if isQuicVersionNegotiation(pkt) {
		t.Error("探测包不该判成VN回包")
	}
	b, _ := os.ReadFile("ui.html")
	for _, want := range []string{"一键测速（真连接）", "speedAll", "All:true",
		"❌ 不通（真连接没通）", "真连接验证", "latCache"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("ui.html 缺 %s", want)
		}
	}
	eb, _ := os.ReadFile("exit.go")
	if !strings.Contains(string(eb), "udpServerLatency(p.Server, p.Port)") {
		t.Error("UDP节点应主显到服务器延时")
	}
}
