package main

import (
	"os/exec"
	"strings"
	"testing"
)

// v0.6.5 回归 (2026-12-26 外部反馈小兵，Windows v0.6.4 免费连接全失败)：
// 三线并行准备时清残留 PowerShell 枚举慢，把刚启动探活已通的 usque
// 当残留杀掉，转发器连本地 WARP 口全被拒绝、10 台白试。
// 修复：清残留脚本排除本程序在管 PID；WARP 阶段每台开试前查存活。

func TestV065Version(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want >=0.6.5", version)
	}
}

func TestV065ResidualScriptExcludesManaged(t *testing.T) {
	s := residualCleanupScript(`C:\app\kernels`, []int{1234, 5678})
	if !strings.Contains(s, "$_.ProcessId -notin @(1234,5678)") {
		t.Errorf("脚本未排除在管 PID: %s", s)
	}
	if !strings.Contains(s, `'usque.exe'`) || !strings.Contains(s, `StartsWith('C:\app\kernels'`) {
		t.Errorf("脚本丢了目录/进程名限定: %s", s)
	}
	// 无在管进程时不带排除子句，行为与旧版一致
	s2 := residualCleanupScript(`C:\app\kernels`, nil)
	if strings.Contains(s2, "-notin") {
		t.Errorf("无排除时不应带 -notin: %s", s2)
	}
	// 目录单引号转义防脚本注入/截断
	s3 := residualCleanupScript(`C:\a'b\kernels`, []int{1})
	if !strings.Contains(s3, `C:\a''b\kernels`) {
		t.Errorf("单引号未转义: %s", s3)
	}
}

func TestV065ManagedPIDs(t *testing.T) {
	k := &Kernel{procs: map[string]*exec.Cmd{}, done: map[string]chan struct{}{}}
	if got := k.managedPIDs(); len(got) != 0 {
		t.Errorf("空登记应返回空，got %v", got)
	}
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skipf("起不了测试进程: %v", err)
	}
	defer cmd.Process.Kill()
	k.procs["usque"] = cmd
	k.procs["nilcmd"] = nil
	got := k.managedPIDs()
	if len(got) != 1 || got[0] != cmd.Process.Pid {
		t.Errorf("managedPIDs=%v want [%d]", got, cmd.Process.Pid)
	}
}
