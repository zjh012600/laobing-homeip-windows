//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

// checkTunAdapter 网卡存在且 Up、有接管路由、且系统实际选路
// (Find-NetRoute 到 1.1.1.1) 真走这块网卡，才算接管整机流量。
// v0.5.9：旧版只查路由存在，真机 curl 出口仍本机——路由在但
// metric 输给物理网卡/别的 VPN 时流量照样绕过，必须查实际选路。
func checkTunAdapter(name string) error {
	ps := fmt.Sprintf(`$a=Get-NetAdapter -Name '%s' -ErrorAction SilentlyContinue; `+
		`if(-not $a){'MISSING';exit}; if($a.Status -ne 'Up'){'DOWN:'+$a.Status;exit}; `+
		`$r=Get-NetRoute -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | `+
		`Where-Object {$_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1','0.0.0.0/0')}; `+
		`if(-not $r){'NOROUTE';exit}; `+
		`$f=Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue | Select-Object -First 1; `+
		`if($f -and $f.InterfaceIndex -eq $a.ifIndex){'OK'}else{'BYPASS:'+$(if($f){$f.InterfaceAlias}else{'none'})}`, name)
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
	hideWindow(cmd)
	out, err := cmd.Output()
	res := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Errorf("查虚拟网卡失败: %v", err)
	}
	switch {
	case res == "OK":
		return nil
	case res == "MISSING":
		return fmt.Errorf("虚拟网卡 %s 不存在（mihomo 没建起来，多半非管理员或 wintun 被占）", name)
	case strings.HasPrefix(res, "DOWN:"):
		return fmt.Errorf("虚拟网卡 %s 状态 %s，没启用", name, strings.TrimPrefix(res, "DOWN:"))
	case res == "NOROUTE":
		return fmt.Errorf("虚拟网卡 %s 已启用但没有接管路由（auto-route 没生效）", name)
	case strings.HasPrefix(res, "BYPASS:"):
		return fmt.Errorf("虚拟网卡 %s 路由在，但系统实际选路走的是 %s 网卡，流量绕过了虚拟网卡（多半别的 VPN/网卡 metric 更优先，关掉别的 VPN 后重连）", name, strings.TrimPrefix(res, "BYPASS:"))
	default:
		return fmt.Errorf("虚拟网卡状态回读异常: %q", res)
	}
}

var (
	shell32          = syscall.NewLazyDLL("shell32.dll")
	procShellExecute = shell32.NewProc("ShellExecuteW")
)

// relaunchElevated 以管理员身份重启自己，弹 UAC 确认 (v0.5.6)。
// 勾虚拟网卡时调用；用户在 UAC 点否返回错误，前端明说手动右键。
func relaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString("--elevated")
	dir, _ := syscall.UTF16PtrFromString(dirOf(exe))
	r, _, callErr := procShellExecute.Call(0,
		uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)), uintptr(unsafe.Pointer(dir)), 1) // SW_SHOWNORMAL
	if r <= 32 {
		return fmt.Errorf("UAC 未确认或启动失败 (code %d: %v)", r, callErr)
	}
	return nil
}

func dirOf(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i > 0 {
		return p[:i]
	}
	return ""
}
