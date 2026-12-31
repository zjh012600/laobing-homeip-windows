package main

// v0.6.20-beta (2026-12-30 真机截图)：顶部「还没连上」，进度区还挂
// 上次「✅ 已连上…出口 x」，删光配置也照样显示。断开只清顶部状态、
// 从不清 job.stage/lines/result。修复：断开/改设置断开/托盘断开立即
// clearProgress；删组/删节点/切页清残留成功文案；连接失败阶段明说
// 没连上；前端无进度行时隐藏进度卡。

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestClearProgressAfterDisconnect(t *testing.T) {
	if !jobStart("server", 5*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		stagef("✅ 已连上：云上老兵-Hysteria2-直连极速 出口 158.180.81.58（系统代理模式）")
		return map[string]any{"ok": true}
	}) {
		t.Fatal("启动失败")
	}
	waitJobDone(t)
	job.clearProgress() // apiDisconnect 路径
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.stage != "" || len(job.lines) != 0 || job.result != nil || job.mode != "" || job.running {
		t.Fatalf("断开后进度区没清干净: stage=%q lines=%v result=%v mode=%q running=%v",
			job.stage, job.lines, job.result, job.mode, job.running)
	}
}

func TestClearStaleSuccessOnly(t *testing.T) {
	// 残留成功文案清掉（删组/删节点/切页路径）
	job.mu.Lock()
	job.running, job.mode = false, "server"
	job.stage = "✅ 已连上：x 出口 1.2.3.4"
	job.lines = []string{"✅ 已连上：x 出口 1.2.3.4"}
	job.mu.Unlock()
	job.clearStaleSuccessProgress()
	job.mu.Lock()
	if job.stage != "" || len(job.lines) != 0 {
		job.mu.Unlock()
		t.Fatalf("残留成功文案没清: stage=%q lines=%v", job.stage, job.lines)
	}
	// 失败日志保留供反馈，不误删
	job.stage = "❌ 没连上，看下面日志定位"
	job.lines = []string{"❌ 候选节点都试完了没通"}
	job.mu.Unlock()
	job.clearStaleSuccessProgress()
	job.mu.Lock()
	defer job.mu.Unlock()
	if !strings.Contains(job.stage, "没连上") || len(job.lines) != 1 {
		t.Fatalf("失败日志被误删: stage=%q lines=%v", job.stage, job.lines)
	}
	job.stage, job.lines, job.mode = "", nil, ""
}

func TestFailedJobStageSaysNotConnected(t *testing.T) {
	if !jobStart("server", 5*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		stagef("【服务器】试连 osaka · 云上老兵-VMess WS-家宽 …")
		return map[string]any{"ok": false, "error": "没通"}
	}) {
		t.Fatal("启动失败")
	}
	waitJobDone(t)
	job.mu.Lock()
	defer job.mu.Unlock()
	if !strings.Contains(job.stage, "没连上") {
		t.Fatalf("连接失败阶段大字应明说没连上: %q", job.stage)
	}
	job.stage, job.lines, job.result, job.mode = "", nil, nil, ""
}

func TestDisconnectClearsProgressWiring(t *testing.T) {
	if version != "0.6.20" {
		t.Fatalf("version=%s want 0.6.20", version)
	}
	// 前端无进度行隐藏进度卡，断开后不留空卡/旧文案
	if !strings.Contains(uiHTML, "else document.getElementById('progcard').style.display='none'") {
		t.Fatal("ui.html 缺无进度行隐藏进度卡")
	}
}
