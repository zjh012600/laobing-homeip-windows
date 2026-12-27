package main

import (
	"errors"
	"strings"
	"testing"
)

// v0.6.9 回归：用户真机截图黑控制台窗口常驻不消失，根因主 exe 是
// console 子系统（构建漏 -H=windowsgui，历版皆然）。本版改 GUI 子系统；
// 随之 stdout 无处可去，本地界面启动失败必须弹窗明说（showStartupError），
// 不能静默。构建命令见 BUILD.md，windowsgui 勿删。

// 版本断言随版走，见最新版 v070_test.go 的 TestV070Version。

func TestV069StartupFailMessage(t *testing.T) {
	msg := startupFailMessage(errors.New("bind: address already in use"))
	for _, want := range []string{listen, "旧版还在运行", "address already in use"} {
		if !strings.Contains(msg, want) {
			t.Errorf("启动失败文案应含 %q，got %s", want, msg)
		}
	}
}
