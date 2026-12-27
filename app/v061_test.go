package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// v0.6.1 TUN 闸门误杀：真机网卡 11 秒才建好，旧版回读只等 10 秒，
// 期间 tun.enable=false 就判死。改等就绪（45 秒）再回读，超时明说；
// 全局文案任意节点可用，不只家宽。
func TestV061TunWaitReady(t *testing.T) {
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
	if tunReadyTimeout < 30*time.Second {
		t.Errorf("tunReadyTimeout=%v too short for slow adapter build", tunReadyTimeout)
	}
	// 网卡慢建：前几次回读 tun.enable=false，之后就绪 -> 不误杀
	calls := 0
	detail, err := verifyTunEffectiveWait(context.Background(), 5*time.Second,
		func(context.Context) error {
			calls++
			if calls <= 3 {
				return errors.New("mihomo 回读 tun.enable=false（虚拟网卡没启用）")
			}
			return nil
		}, nil)
	if err != nil || calls != 4 || !strings.Contains(detail, "所有软件走当前节点") {
		t.Errorf("slow adapter must pass: calls=%d detail=%q err=%v", calls, detail, err)
	}
	// 一直不就绪：等满超时才判死，错误明说等了多久
	_, err = verifyTunEffectiveWait(context.Background(), 100*time.Millisecond,
		func(context.Context) error {
			return errors.New("mihomo 回读 tun.enable=false（虚拟网卡没启用）")
		}, nil)
	if err == nil || !strings.Contains(err.Error(), "等虚拟网卡就绪超时") {
		t.Errorf("timeout must be explicit, got %v", err)
	}
	// 全局文案：任意节点，不只家宽
	for _, f := range []string{"ui.html", "main.go", "global_check.go", "tun_verify.go"} {
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), "所有软件都走家宽") {
			t.Errorf("%s still says global only for home IP", f)
		}
		if !strings.Contains(string(b), "当前节点") {
			t.Errorf("%s missing any-node global wording", f)
		}
	}
	ui, _ := os.ReadFile("ui.html")
	if !strings.Contains(string(ui), "任意节点都可全局，不只家宽") ||
		!strings.Contains(string(ui), "出口是节点 IP 就是全局生效") {
		t.Error("ui must say any node can be global")
	}
}
