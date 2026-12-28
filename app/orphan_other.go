//go:build !windows

package main

import "context"

// 非 Windows 桌面桩：端口属主查询只在 Windows 真机跑，
// 桌面测试靠 orphan.go 纯函数覆盖判定逻辑。
func queryPortOwners(ctx context.Context) ([]portOwner, error) {
	return nil, nil
}

func queryPortOwnersFor(ctx context.Context, ports []int) ([]portOwner, error) {
	return nil, nil
}

func killOrphanProcess(ctx context.Context, o portOwner) error {
	return nil
}
