package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// 虚拟网卡生效回读 (v0.5.6)：勾选/配置写了 tun.enable 不等于生效。
// mihomo TUN 建网卡失败时 mixed-port 7890 照样通，旧版只验 7890 出口
// 就报已连接，用户问「勾了真起作用吗」答不上。连接后三重回读：
// ① mihomo API /configs 的 tun.enable+device ② 网卡存在且 Up
// ③ 该网卡上有路由（auto-route 接管）。任一不成立判没生效。
const mihomoTunDevice = "LaobingHomeIP-Mihomo"

type tunConfigReadback struct {
	Tun struct {
		Enable bool   `json:"enable"`
		Device string `json:"device"`
	} `json:"tun"`
}

func parseTunReadback(body []byte) error {
	var c tunConfigReadback
	if err := json.Unmarshal(body, &c); err != nil {
		return fmt.Errorf("mihomo 配置回读解析失败: %v", err)
	}
	if !c.Tun.Enable {
		return fmt.Errorf("mihomo 回读 tun.enable=false（虚拟网卡没启用）")
	}
	if c.Tun.Device != "" && c.Tun.Device != mihomoTunDevice {
		return fmt.Errorf("mihomo 回读网卡名 %q 不是 %q", c.Tun.Device, mihomoTunDevice)
	}
	return nil
}

// tunReadyTimeout 等网卡就绪上限 (v0.6.1)：真机 mihomo 7890 先起、
// TUN 网卡 11 秒才建好 (default interface changed 后 Tun adapter
// listening)，期间 /configs 回读 tun.enable=false。旧版只等 10 秒
// 就判死误杀。等满 45 秒再判，等待中明说进度，不静默干等。
const tunReadyTimeout = 45 * time.Second

func verifyTunEffective(ctx context.Context, logf func(string, ...any)) (string, error) {
	return verifyTunEffectiveWait(ctx, tunReadyTimeout, verifyTunOnce,
		func(elapsed time.Duration) {
			if logf != nil {
				logf("等虚拟网卡建好…已等 %d 秒（慢机器建网卡要十几秒，属正常）", int(elapsed.Seconds()))
			}
		})
}

// verifyTunEffectiveWait 轮询回读直到就绪/超时；once/progress 可注入便于桌面测。
func verifyTunEffectiveWait(ctx context.Context, timeout time.Duration,
	once func(context.Context) error, progress func(time.Duration)) (string, error) {
	start := time.Now()
	deadline := start.Add(timeout)
	var lastErr error
	nextProgress := start.Add(5 * time.Second)
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		lastErr = once(ctx)
		if lastErr == nil {
			return "虚拟网卡已生效（网卡 " + mihomoTunDevice + " 已启用、路由已接管，所有软件走当前节点）", nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		if progress != nil && !time.Now().Before(nextProgress) {
			progress(time.Since(start))
			nextProgress = time.Now().Add(5 * time.Second)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(700 * time.Millisecond):
		}
	}
	// 带上 mihomo 日志尾，方便看是权限还是网卡被占
	tail := kernel.logTail("mihomo")
	if len(tail) > 600 {
		tail = tail[len(tail)-600:]
	}
	return "", fmt.Errorf("等虚拟网卡就绪超时（等了 %d 秒还没建好）：%v；mihomo日志尾: %s",
		int(timeout.Seconds()), lastErr, strings.TrimSpace(tail))
}

func verifyTunOnce(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d/configs", kernel.currentPorts().Control), nil)
	if err != nil {
		return err
	}
	cl := &http.Client{Timeout: 3 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("mihomo 控制口回读失败: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err := parseTunReadback(body); err != nil {
		return err
	}
	return checkTunAdapter(mihomoTunDevice) // 平台实现：网卡 Up + 有路由
}
