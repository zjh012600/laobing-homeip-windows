package main

import (
	"strings"
	"testing"
)

func TestClonePreferredVMess(t *testing.T) {
	src := Proxy{Name: "云上老兵-VMess-家宽", Type: "vmess", Server: "1.2.3.4", Port: 2086,
		UUID: "u-1", Network: "ws", Path: "/vmess", AlterID: "0", Cipher: "auto"}
	c, err := clonePreferred(src, "lb1.nishuonishuo.ccwu.cc", "cf.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "lb1.nishuonishuo.ccwu.cc" || c.Port != 2086 || c.Host != "cf.example.com" {
		t.Errorf("clone=%+v", c)
	}
	if c.UUID != "u-1" || c.Path != "/vmess" || !c.Cloned {
		t.Errorf("凭据/路径须保留: %+v", c)
	}
	y := mihomoYAML([]Proxy{c}, Options{})
	if !strings.Contains(y, "lb1.nishuonishuo.ccwu.cc") || !strings.Contains(y, "Host: \"cf.example.com\"") {
		t.Errorf("yaml 缺入口/Host:\n%s", y)
	}
}

func TestClonePreferredHTTPUpgrade(t *testing.T) {
	src := Proxy{Name: "云上老兵-HTTPUpgrade-直连极速", Type: "vless", Server: "1.2.3.4", Port: 2087,
		UUID: "u-2", Network: "httpupgrade", HttpUpgrade: true, Path: "/hu"}
	c, err := clonePreferred(src, "lb3.nishuonishuo.ccwu.cc", "cf.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 2087 || c.Host != "cf.example.com" || c.UUID != "u-2" {
		t.Errorf("clone=%+v", c)
	}
	y := mihomoYAML([]Proxy{c}, Options{})
	if !strings.Contains(y, "v2ray-http-upgrade: true") || !strings.Contains(y, "Host: \"cf.example.com\"") {
		t.Errorf("yaml 缺 httpupgrade/Host:\n%s", y)
	}
}

func TestClonePreferredRejects(t *testing.T) {
	for _, p := range []Proxy{
		{Type: "hysteria2"}, {Type: "vless", Network: "tcp"},
		{Type: "vmess", Network: "tcp"}, {Type: "anytls"},
	} {
		if canClonePreferred(p) {
			t.Errorf("%+v 不应可克隆", p)
		}
	}
	src := Proxy{Type: "vmess", Network: "ws"}
	if _, err := clonePreferred(src, "not a host", "cf.example.com"); err == nil {
		t.Error("坏入口应报错")
	}
	if _, err := clonePreferred(src, "lb1.nishuonishuo.ccwu.cc", ""); err == nil {
		t.Error("空 Host 应报错")
	}
}

// 克隆入口点击没反应回归 (2026-12-28 真机)：内联 onclick 作用域里
// 元素自有属性遮蔽全局函数，处理函数名叫 cloneNode 时点下去实际
// 调用按钮的 Node.cloneNode 方法，静默无事还冒泡到行连接。入口
// 函数名必须避开 DOM 自有属性名，且按钮与定义同名对齐。
func TestCloneEntryHandlerNotShadowed(t *testing.T) {
	if strings.Contains(uiHTML, `onclick="cloneNode(`) ||
		strings.Contains(uiHTML, "function cloneNode(") {
		t.Error("克隆入口函数名不得叫 cloneNode（被元素 Node.cloneNode 遮蔽）")
	}
	if !strings.Contains(uiHTML, `onclick="openClonePreferred(event,`) ||
		!strings.Contains(uiHTML, "function openClonePreferred(") {
		t.Error("克隆按钮 onclick 与 openClonePreferred 定义须同名对齐")
	}
	if !strings.Contains(uiHTML, `id="clonemodal"`) {
		t.Error("克隆弹窗元素缺失")
	}
}
