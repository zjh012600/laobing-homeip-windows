package main

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// v0.5.2：测速流式回填 + 整圈文案防慢误会 + 延时排序 + 配对/导入移设置页
func TestV052StreamEmit(t *testing.T) {
	proxies := []Proxy{
		{Name: "a", Type: "vless", Server: "127.0.0.1", Port: 1},
		{Name: "b", Type: "vmess", Server: "127.0.0.1", Port: 2},
		{Name: "c", Type: "hysteria2", Server: "127.0.0.1", Port: 3},
	}
	var mu sync.Mutex
	got := map[string]latencyResult{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	measureLatencyStream(ctx, proxies, func(name string, r latencyResult) {
		mu.Lock()
		got[name] = r
		mu.Unlock()
	})
	if len(got) != 3 {
		t.Errorf("流式 emit 应逐个回调 3 个，got %d", len(got))
	}
}

func TestV052UI(t *testing.T) {
	b, _ := os.ReadFile("ui.html")
	s := string(b)
	for _, want := range []string{
		"Stream:true", "getReader()", "通一个显示一个",
		"真连接验证", "含出口绕到谷歌，不是日常延时", "latmain",
		"按延时排序", "测完自动按延时排序", "sortByLatency", "latRank", "不通的沉底",
		"saveListOpen('autosort'",
		"配对/导入/更新", "去「服务器 / 导入」页点节点连接",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ui.html 缺 %s", want)
		}
	}
	if strings.Contains(s, "真连接整圈") {
		t.Error("整圈文案应已改名真连接验证，防慢误会")
	}
	// 配对/导入在设置页内、服务器页只留节点/测速/换出口
	setIdx := strings.Index(s, `id="set"`)
	pairIdx := strings.Index(s, "自己的服务器配对")
	impIdx := strings.Index(s, "导入链接")
	srvIdx := strings.Index(s, `id="server"`)
	speedIdx := strings.Index(s, `id="speedbtn"`)
	if !(srvIdx < speedIdx && speedIdx < setIdx && setIdx < pairIdx && pairIdx < impIdx) {
		t.Errorf("页面顺序不对 srv=%d speed=%d set=%d pair=%d imp=%d", srvIdx, speedIdx, setIdx, pairIdx, impIdx)
	}
	mb, _ := os.ReadFile("main.go")
	for _, want := range []string{"text/event-stream", "measureLatencyStream", `"finished": true`} {
		if !strings.Contains(string(mb), want) {
			t.Errorf("main.go 缺 SSE %s", want)
		}
	}
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
}
