package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v0.4.1：阶段大字常驻 + 转发器日志必显。
// 真机 v0.4.0：10:40 usque 连上、10:42:49 openvpn 直连节点，
// 20 行日志尾巴把 WARP 段转发器成败全截没了，分不清阶段。
func TestStagefSetsStageAndLine(t *testing.T) {
	if !jobStart("free", 5*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		stagef("【阶段1/2·WARP前置 第%d/5台】试连中", 2)
		stagef("【阶段2/2·直连回退 第%d/5台】直连中", 1)
		return map[string]any{"ok": false}
	}) {
		t.Fatal("启动失败")
	}
	waitJobDone(t)
	job.mu.Lock()
	defer job.mu.Unlock()
	// v0.6.20-beta：任务失败收尾阶段大字改「没连上」，阶段行留在 lines
	if !strings.Contains(job.stage, "没连上") {
		t.Fatalf("失败阶段大字不对: %q", job.stage)
	}
	joined := strings.Join(job.lines, "\n")
	if !strings.Contains(joined, "阶段1/2·WARP前置") || !strings.Contains(joined, "阶段2/2·直连回退") {
		t.Fatalf("进度行缺阶段: %v", job.lines)
	}
}

func TestForwarderLinesSurviveLongLog(t *testing.T) {
	dir := t.TempDir()
	k := &Kernel{dir: dir}
	var b strings.Builder
	b.WriteString("===== 阶段1/2·WARP前置 第1/5台 JP 219.100.37.31 =====\n")
	b.WriteString("10:40:25 [转发器] 经WARP连 219.100.37.31:443 失败: WARP连节点被拒 rep=5\n")
	// 后面刷 500 行直连阶段日志：旧版 20 行尾巴下转发器行必消失
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&b, "10:42:%02d Attempting to establish TCP connection with [AF_INET]219.100.37.31:443\n", i%60)
	}
	if err := os.WriteFile(filepath.Join(dir, "openvpn.log"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	fwd := k.forwarderLines(60)
	if !strings.Contains(fwd, "被拒 rep=5") {
		t.Fatalf("转发器失败行被截断: %q", fwd)
	}
	if tail := k.logTailN("openvpn", 400); !strings.Contains(tail, "Attempting") {
		t.Fatalf("400 行尾巴应含直连行")
	}
	// 无记录时明说，不给空字符串让人猜
	k2 := &Kernel{dir: t.TempDir()}
	if got := k2.forwarderLines(60); !strings.Contains(got, "暂无转发器记录") {
		t.Fatalf("无记录应明说: %q", got)
	}
}

func TestFwdNoteCarriesLastForwarderRecord(t *testing.T) {
	seg := "Attempting to establish TCP connection with [AF_INET]127.0.0.1:18081\n" +
		"10:40:25 [转发器] 经WARP连 219.100.37.31:443 失败: WARP连节点无回复: i/o timeout\n"
	if note := fwdNote(true, seg); !strings.Contains(note, "无回复") {
		t.Fatalf("失败原因应带转发器记录: %q", note)
	}
	if note := fwdNote(true, "Attempting ... 127.0.0.1:18081\n"); !strings.Contains(note, "转发器无记录") {
		t.Fatalf("无记录应明说: %q", note)
	}
	if note := fwdNote(false, seg); note != "" {
		t.Fatalf("直连阶段不该带转发器注: %q", note)
	}
}

func TestUIHasStageAndForwarderPane(t *testing.T) {
	for _, want := range []string{"progstage", "fwdwrap", "fwdlog", "forwarder_log", "renderProgressLogs", "p.stage"} {
		if !strings.Contains(uiHTML, want) {
			t.Fatalf("ui.html 缺 %s", want)
		}
	}
}
