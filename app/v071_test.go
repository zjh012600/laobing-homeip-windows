package main

import (
	"strings"
	"testing"
)

// v0.6.11 回归 (2026-12-27 真机)：v0.6.8 系统代理连着杀主进程，
// 孤儿 mihomo 占 7890/9090；v0.6.10 服务器连接新内核 bind 双失败，
// 程序靠孤儿验活报已连上，假连接。修复：清理认跨版本目录、
// 按端口属主定位、StartMihomo 前端口闸门、启动后扫 bind error
// 并核属主、启动拿到 UI 端口后清一次。

func TestV071Version(t *testing.T) {
	if compareVersions(version, "0.6.12") < 0 {
		t.Errorf("version=%s want >=0.6.12", version)
	}
}

func TestV071IsOurKernelCrossDir(t *testing.T) {
	cur := `D:\download\laobing-homeip-windows-v0.6.11\kernels`
	cases := []struct {
		name, path string
		want       bool
	}{
		// 真机孤儿：旧版目录
		{"mihomo.exe", `D:\download\laobing-homeip-windows-v0.6.8\kernels\mihomo.exe`, true},
		{"mihomo.exe", cur + `\mihomo.exe`, true},
		{"openvpn.exe", `C:\Users\a\laobing-homeip-windows\kernels\openvpn.exe`, true},
		{"usque.exe", `E:\tools\kernels\usque.exe`, true},
		{"MIHOMO.EXE", `D:/download/laobing-homeip-windows-v0.6.8/kernels/mihomo.exe`, true},
		// 用户其它软件同名进程：路径不符不动
		{"mihomo.exe", `C:\Program Files\Clash\mihomo.exe`, false},
		{"openvpn.exe", `C:\Program Files\OpenVPN\bin\openvpn.exe`, false},
		{"clash.exe", `D:\download\laobing-homeip-windows-v0.6.8\kernels\clash.exe`, false},
		{"mihomo.exe", "", false},
	}
	for _, c := range cases {
		if got := isOurKernelProcess(c.name, c.path, cur); got != c.want {
			t.Errorf("isOurKernelProcess(%q,%q)=%v want %v", c.name, c.path, got, c.want)
		}
	}
}

func TestV071ClassifyPortOwner(t *testing.T) {
	cur := `D:\download\laobing-homeip-windows-v0.6.11\kernels`
	orphan := portOwner{Port: 7890, PID: 100, Name: "mihomo.exe", AgeSec: 600,
		Path: `D:\download\laobing-homeip-windows-v0.6.8\kernels\mihomo.exe`}
	if got := classifyPortOwner(orphan, cur, nil); got != ownerOrphan {
		t.Errorf("旧版孤儿应可清，got %v", got)
	}
	young := orphan
	young.AgeSec = 5
	if got := classifyPortOwner(young, cur, nil); got != ownerYoung {
		t.Errorf("刚启动应等闸门，got %v", got)
	}
	unknownAge := orphan
	unknownAge.AgeSec = -1
	if got := classifyPortOwner(unknownAge, cur, nil); got != ownerYoung {
		t.Errorf("启动时间查不到应按刚启动不杀，got %v", got)
	}
	if got := classifyPortOwner(orphan, cur, map[int]bool{100: true}); got != ownerManaged {
		t.Errorf("在管 PID 应排除，got %v", got)
	}
	foreign := portOwner{Port: 7890, PID: 200, Name: "mihomo.exe", AgeSec: 600,
		Path: `C:\Program Files\Clash\mihomo.exe`}
	if got := classifyPortOwner(foreign, cur, nil); got != ownerForeign {
		t.Errorf("用户其它软件不应动，got %v", got)
	}
}

func TestV071ParsePortOwners(t *testing.T) {
	out := "7890\t100\tmihomo.exe\t600\tD:\\download\\laobing-homeip-windows-v0.6.8\\kernels\\mihomo.exe\r\n" +
		"9090\t100\tmihomo.exe\t600\tD:\\download\\laobing-homeip-windows-v0.6.8\\kernels\\mihomo.exe\r\n" +
		"7890\t200\tclash.exe\t60\tC:\\Clash\\clash.exe\n" +
		"garbage line\n"
	owners := parsePortOwners(out)
	if len(owners) != 2 {
		t.Fatalf("同 PID 应合并，got %+v", owners)
	}
	if owners[0].PID != 100 || owners[0].AgeSec != 600 ||
		!strings.Contains(owners[0].Path, "v0.6.8") {
		t.Errorf("孤儿解析不对: %+v", owners[0])
	}
	if owners[1].Name != "clash.exe" {
		t.Errorf("第二条解析不对: %+v", owners[1])
	}
}

func TestV071PortOwnerScript(t *testing.T) {
	s := portOwnerScript([]int{7890, 9090})
	for _, want := range []string{"Get-NetTCPConnection", "7890,9090",
		"Get-CimInstance Win32_Process", "CreationDate", "ExecutablePath"} {
		if !strings.Contains(s, want) {
			t.Errorf("端口属主脚本缺 %q: %s", want, s)
		}
	}
	k := killOrphanScript(100, "mihomo.exe")
	if !strings.Contains(k, "ProcessId=100") || !strings.Contains(k, "$p.Name -eq 'mihomo.exe'") ||
		!strings.Contains(k, "Stop-Process -Id 100") {
		t.Errorf("杀孤儿脚本应复核进程名: %s", k)
	}
}

func TestV071ResidualScriptCrossDir(t *testing.T) {
	s := residualCleanupScript(`D:\download\laobing-homeip-windows-v0.6.11\kernels`, []int{7})
	for _, want := range []string{
		`StartsWith('D:\download\laobing-homeip-windows-v0.6.11\kernels'`,
		`-match 'laobing-homeip-windows[^\\]*\\kernels\\'`,
		"$_.CreationDate -lt (Get-Date).AddSeconds(-15)",
		"$_.ProcessId -notin @(7)",
		"'openvpn.exe','mihomo.exe','usque.exe'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("清残留脚本缺 %q: %s", want, s)
		}
	}
}

func TestV071DescribeResidualLine(t *testing.T) {
	cur := `D:\download\laobing-homeip-windows-v0.6.11\kernels`
	old := describeResidualLine(
		"mihomo.exe\t100\t"+`D:\download\laobing-homeip-windows-v0.6.8\kernels\mihomo.exe`, cur)
	if !strings.Contains(old, "旧版目录残留内核 mihomo.exe") || !strings.Contains(old, "v0.6.8") {
		t.Errorf("旧版残留应明说: %q", old)
	}
	now := describeResidualLine("mihomo.exe\t101\t"+cur+`\mihomo.exe`, cur)
	if strings.Contains(now, "旧版") || !strings.Contains(now, "清理残留内核 mihomo.exe") {
		t.Errorf("当前版残留文案不对: %q", now)
	}
}

func TestV071MihomoBindError(t *testing.T) {
	real := "time=\"2026-12-27T23:31:42+08:00\" level=error msg=\"External controller listen error: listen tcp 127.0.0.1:9090: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted.\"\n" +
		"time=\"2026-12-27T23:31:42+08:00\" level=error msg=\"Start Mixed(http+socks) server error: listen tcp 127.0.0.1:7890: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted.\""
	if !mihomoBindError(real) {
		t.Error("真机 bind 日志应判失败")
	}
	ok := "level=info msg=\"Mixed(http+socks) proxy listening at: 127.0.0.1:7890\"\n" +
		"level=info msg=\"RESTful API listening at: 127.0.0.1:9090\""
	if mihomoBindError(ok) {
		t.Error("正常监听日志不应误判")
	}
	other := "level=error msg=\"listen tcp 127.0.0.1:18089: bind: address already in use\""
	if mihomoBindError(other) {
		t.Error("非 7890/9090 的 bind 不归 mihomo 闸门判")
	}
}
