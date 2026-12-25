package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func waitJobDone(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !jobRunning() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("任务没结束")
}

func TestJobProgressAndResult(t *testing.T) {
	if !jobStart("free", 5*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		logf("第一步")
		logf("试第 %d 台", 1)
		return map[string]any{"ok": true}
	}) {
		t.Fatal("启动失败")
	}
	waitJobDone(t)
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.result["ok"] != true || len(job.lines) != 2 ||
		!strings.Contains(job.lines[1], "试第 1 台") {
		t.Fatalf("结果/进度不对: %v %v", job.result, job.lines)
	}
}

func TestJobCancel(t *testing.T) {
	started := make(chan struct{})
	if !jobStart("free", 30*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		close(started)
		<-ctx.Done() // 模拟卡在某一步等
		return map[string]any{"ok": false, "error": "已取消或超时"}
	}) {
		t.Fatal("启动失败")
	}
	<-started
	if jobStart("free", time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		return map[string]any{"ok": true}
	}) {
		t.Fatal("重复启动应被拒")
	}
	if !jobCancel() {
		t.Fatal("取消应成功")
	}
	waitJobDone(t)
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.result["cancelled"] != true {
		t.Fatalf("应标 cancelled: %v", job.result)
	}
}

func TestJobTimeout(t *testing.T) {
	if !jobStart("free", 100*time.Millisecond, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		<-ctx.Done() // 模拟无限等
		return map[string]any{"ok": false, "error": "已取消或超时"}
	}) {
		t.Fatal("启动失败")
	}
	waitJobDone(t)
	job.mu.Lock()
	defer job.mu.Unlock()
	errText, _ := job.result["error"].(string)
	if !strings.Contains(errText, "超时") {
		t.Fatalf("应报超时: %v", job.result)
	}
}

func TestJobSupersedeIsolation(t *testing.T) {
	// 免费任务在跑时切服务器连接：旧任务先取消退出，新任务才启动，
	// 旧任务的日志/结果不能串进新任务 (v0.3.9 真机 UI 混乱)
	started := make(chan struct{})
	if !jobStart("free", 30*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		logf("免费旧进度")
		close(started)
		<-ctx.Done()
		logf("免费旧任务收尾行")
		return map[string]any{"ok": false, "error": "旧结果"}
	}) {
		t.Fatal("启动失败")
	}
	<-started
	jobSupersede("server", 5*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		logf("服务器新进度")
		return map[string]any{"ok": true}
	})
	waitJobDone(t)
	job.mu.Lock()
	defer job.mu.Unlock()
	if job.mode != "server" || job.result["ok"] != true {
		t.Fatalf("新任务状态被旧任务污染: mode=%s result=%v", job.mode, job.result)
	}
	for _, l := range job.lines {
		if strings.Contains(l, "免费旧") {
			t.Fatalf("旧任务日志串台: %v", job.lines)
		}
	}
}

func TestJobCancelIfMode(t *testing.T) {
	started := make(chan struct{})
	if !jobStart("free", 30*time.Second, func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
		close(started)
		<-ctx.Done()
		return map[string]any{"ok": false}
	}) {
		t.Fatal("启动失败")
	}
	<-started
	if jobCancelIfMode("free") {
		t.Fatal("同模式切页不应取消")
	}
	if !jobCancelIfMode("server") {
		t.Fatal("切到服务器页应取消免费任务")
	}
	waitJobDone(t)
}
