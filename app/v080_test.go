package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// v0.6.17 检查更新走代理 (2026-12-29 老王反馈)：代理开着仍报
// 「检查更新失败」——裸 http.Client 不认 Windows 系统代理。
// 修：已连接本地口 → 系统代理 → 直连依次试。

func TestV080Version(t *testing.T) {
	if version != "0.6.19" {
		t.Errorf("version=%s want 0.6.19", version)
	}
}

func TestV080ParseSystemProxy(t *testing.T) {
	cases := []struct{ in, want string }{
		{"127.0.0.1:7890", "http://127.0.0.1:7890"},
		{" http=1.2.3.4:8080;https=1.2.3.4:8443 ", "http://1.2.3.4:8443"},
		{"http=1.2.3.4:8080;socks=1.2.3.4:1080", "http://1.2.3.4:8080"},
		{"socks=1.2.3.4:1080", "socks5://1.2.3.4:1080"},
		{"https://proxy.example.com:443", "https://proxy.example.com:443"},
		{"", ""},
		{"没端口", ""},
		{"127.0.0.1:99999", ""},
		{"ftp=1.2.3.4:21", ""},
	}
	for _, c := range cases {
		got := parseSystemProxy(c.in)
		gotStr := ""
		if got != nil {
			gotStr = got.String()
		}
		if gotStr != c.want {
			t.Errorf("parseSystemProxy(%q)=%q want %q", c.in, gotStr, c.want)
		}
	}
}

// 代理那条路真被用上：目标地址不可达，代理服务器直接回最新版
// JSON（模拟经代理拿到 GitHub 响应），应成功而不是直连报错。
func TestV080FetchLatestViaProxy(t *testing.T) {
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "api.github.com" {
			t.Errorf("经代理的请求应带目标 host，got %s", r.URL)
		}
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://example.com/rel","assets":[{"name":"x.zip","browser_download_url":"https://example.com/x.zip"}]}`))
	}))
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)

	old := updateLatestURL
	// 用 http 目标：https 经代理走 CONNECT 隧道，假代理回不了
	// 明文 JSON；Transport 的 ProxyURL 路径两者同一条。
	updateLatestURL = "http://api.github.com/repos/zjh012600/laobing-homeip-windows/releases/latest"
	defer func() { updateLatestURL = old }()

	info, status, err := fetchLatestRelease([]*url.URL{proxyURL})
	if err != nil || status != 200 || info.Tag != "v9.9.9" {
		t.Errorf("经代理查更新失败: info=%+v status=%d err=%v", info, status, err)
	}
}

// 第一条路死了（代理口没人听）自动换直连，不硬失败。
func TestV080FetchLatestFallsBackToDirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"tag_name":"v9.9.8","html_url":"https://example.com/rel","assets":[]}`))
	}))
	defer srv.Close()

	old := updateLatestURL
	updateLatestURL = srv.URL
	defer func() { updateLatestURL = old }()

	dead, _ := url.Parse("http://127.0.0.1:1")
	info, status, err := fetchLatestRelease([]*url.URL{dead, nil})
	if err != nil || status != 200 || info.Tag != "v9.9.8" {
		t.Errorf("代理死后应直连兜底: info=%+v status=%d err=%v", info, status, err)
	}
}

// 候选顺序：未连接时至少有直连兜底且不重复；已连接时第一条是
// 自家本地代理口。
func TestV080UpdateProxyCandidates(t *testing.T) {
	st.mu.Lock()
	oldConnected := st.Connected
	st.Connected = false
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		st.Connected = oldConnected
		st.mu.Unlock()
	}()

	cands := updateProxyCandidates()
	if len(cands) == 0 || cands[len(cands)-1] != nil {
		t.Errorf("候选最后一条应是直连兜底: %v", cands)
	}
	seen := map[string]bool{}
	for _, c := range cands {
		key := "direct"
		if c != nil {
			key = c.String()
		}
		if seen[key] {
			t.Errorf("候选重复: %v", cands)
		}
		seen[key] = true
	}

	st.mu.Lock()
	st.Connected = true
	st.mu.Unlock()
	cands = updateProxyCandidates()
	if len(cands) == 0 || cands[0] == nil || cands[0].Hostname() != "127.0.0.1" {
		t.Errorf("已连接时第一条应是本地代理口: %v", cands)
	}
}
