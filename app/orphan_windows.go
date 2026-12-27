//go:build windows

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

func runPowerShell(ctx context.Context, script string, timeout time.Duration) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// queryPortOwners 查 7890/9090 监听属主 (Get-NetTCPConnection +
// Get-CimInstance，Win10 自带)。
func queryPortOwners(ctx context.Context) ([]portOwner, error) {
	out, err := runPowerShell(ctx, portOwnerScript([]int{mihomoProxyPort, mihomoControlPort}), 20*time.Second)
	if err != nil {
		return nil, fmt.Errorf("查端口属主失败：%v %s", err, strings.TrimSpace(out))
	}
	return parsePortOwners(out), nil
}

// killOrphanProcess 杀已判定为自家孤儿的进程，脚本内复核进程名。
func killOrphanProcess(ctx context.Context, o portOwner) error {
	if !kernelExeNames[strings.ToLower(o.Name)] {
		return fmt.Errorf("%s 不是内核进程名，拒绝杀", o.Name)
	}
	out, err := runPowerShell(ctx, killOrphanScript(o.PID, o.Name), 20*time.Second)
	if err != nil {
		return fmt.Errorf("%v %s", err, strings.TrimSpace(out))
	}
	if !strings.Contains(out, "killed") {
		return fmt.Errorf("进程已变化或已退出，未杀（%s）", strings.TrimSpace(out))
	}
	return nil
}
