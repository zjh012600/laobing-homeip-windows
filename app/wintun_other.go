//go:build !windows

package main

import "context"

// 非 Windows 桌面测试桩：专用适配器逻辑只在 Windows 真机跑
func (k *Kernel) ensureDedicatedAdapter(ctx context.Context, n int) (string, error) {
	return dedicatedAdapterName(n), nil
}

func (k *Kernel) cleanupResidualKernels() []string { return nil }

func (k *Kernel) cleanupNetwork() string { return "路由已清(非Windows跳过)" }

func (k *Kernel) addTunnelDefaultRoute(ctx context.Context, adapter, peer string) error {
	return nil // 非 Windows 桌面测试桩
}
