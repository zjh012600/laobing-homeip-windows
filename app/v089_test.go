package main

import (
	"os"
	"strings"
	"testing"
)

// 2026-12-30 17:13 用户定标：切换浪费合计 ≤10 秒。真机 28 秒
// 浪费拆解：断开恢复串行约5秒、Init 后加路由约6秒、验出口
// 写代理约5秒。修：清理/恢复转后台、路由合并一次 PowerShell、
// settle 缩短、代理恢复与写入 proxyMu 串行防写错。
func TestV089SwitchWasteParallel(t *testing.T) {
	kern, _ := os.ReadFile("kernel.go")
	ks := string(kern)
	i := strings.Index(ks, "func (k *Kernel) StopForFreeSwitch()")
	j := strings.Index(ks[i:], "func (k *Kernel) waitSwitchCleanup")
	seg := ks[i : i+j]
	for _, want := range []string{"switchCleanup = done", "go func() {", "k.cleanupNetwork()", "setSystemProxy(false)"} {
		if !strings.Contains(seg, want) {
			t.Fatalf("StopForFreeSwitch 应异步清理含 %q", want)
		}
	}
	if !strings.Contains(seg, "wg.Wait()") || strings.Index(seg, "wg.Wait()") > strings.Index(seg, "switchCleanup = done") {
		t.Fatal("停进程并行后清理转后台的接线丢失")
	}
	win, _ := os.ReadFile("wintun_windows.go")
	ws := string(win)
	if !strings.Contains(ws, "k.waitSwitchCleanup(ctx)") {
		t.Fatal("加新路由前应等切换清理落完")
	}
	if strings.Count(ws, "New-NetRoute") != 1 || strings.Contains(ws, "\"route\", \"add\"") {
		t.Fatal("路由应合并一次 PowerShell（删+加+回读），不许三连")
	}
	proxy, _ := os.ReadFile("proxy.go")
	if !strings.Contains(string(proxy), "proxyMu.Lock()") {
		t.Fatal("setSystemProxy 应 proxyMu 串行化恢复与写入")
	}
	main, _ := os.ReadFile("main.go")
	if !strings.Contains(string(main), "kernel.waitSwitchCleanup(ctx)") {
		t.Fatal("全局模式试连前应等切换清理")
	}
}
