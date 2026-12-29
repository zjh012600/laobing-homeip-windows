package main

// 检查更新 (v0.6.8，用户截图实证)：旧版 apiUpdate 查的是安卓仓库
// laobing-homeip-app 的 latest，且只返回版本号、UI 只显示文字，
// 没有下载入口——「检查更新无法更新」。修：查 Windows 仓库，
// 返回 tag + release 页 + zip 附件下载链接，UI 有新版给下载按钮。

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// updateLatestURL 是检查更新查的仓库（Windows 版自己的仓库，
// 不是安卓 laobing-homeip-app）。变量便于测试指向本地服务器。
var updateLatestURL = "https://api.github.com/repos/zjh012600/laobing-homeip-windows/releases/latest"

type releaseInfo struct {
	Tag         string
	ReleaseURL  string
	DownloadURL string // assets 里 .zip 附件的下载链接
}

// parseRelease 解析 GitHub latest release JSON，挑 zip 附件下载链接。
func parseRelease(b []byte) (releaseInfo, error) {
	var rel struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
		Assets  []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &rel); err != nil {
		return releaseInfo{}, err
	}
	if rel.TagName == "" {
		return releaseInfo{}, fmt.Errorf("release 里没有版本号")
	}
	info := releaseInfo{Tag: rel.TagName, ReleaseURL: rel.HTMLURL}
	for _, a := range rel.Assets {
		if strings.HasSuffix(strings.ToLower(a.Name), ".zip") && a.URL != "" {
			info.DownloadURL = a.URL
			break
		}
	}
	return info, nil
}

// compareVersions 比较版本号（带不带 v 前缀都行）：
// a>b 返回 1，a<b 返回 -1，相等 0。逐段按数字比，v0.6.10 > v0.6.9。
func compareVersions(a, b string) int {
	pa := versionParts(a)
	pb := versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}

func versionParts(v string) []int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "v"))
	if v == "" {
		return nil
	}
	var parts []int
	for _, seg := range strings.Split(v, ".") {
		// 段尾可能带 -beta 之类后缀，只取数字前缀
		end := 0
		for end < len(seg) && seg[end] >= '0' && seg[end] <= '9' {
			end++
		}
		n, _ := strconv.Atoi(seg[:end])
		parts = append(parts, n)
	}
	return parts
}

// 检查更新走代理 (v0.6.17，2026-12-29 老王反馈)：旧版裸
// http.Client 只认环境变量代理，不认 Windows 系统代理——代理
// 明明开着（自家已连接或用户自己的 Clash），它仍直连 GitHub，
// 国内直连不通就报「检查更新失败」，用户卡在旧版升不上去。
// 修：依次试 已连接的本地代理口 → 系统代理 → 直连，一条通就用。

// proxyURLFor 把 WinINet 的单个代理地址转成 url：plain host:port
// 按 http 代理，socks= 段按 socks5；已带 scheme 的原样解析。
// 地址不合法返回 nil（该路跳过，不拿坏地址去试）。
func proxyURLFor(kind, addr string) *url.URL {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" {
			return nil
		}
		return u
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	scheme := "http"
	if kind == "socks" {
		scheme = "socks5"
	}
	return &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, portStr)}
}

// parseSystemProxy 解析注册表 ProxyServer：可能是单个
// "127.0.0.1:7890"，也可能是分协议
// "http=1.2.3.4:8080;https=1.2.3.4:8443;socks=1.2.3.4:1080"。
// 查更新是 https，优先 https 段，其次 http 段，再 socks 段。
func parseSystemProxy(server string) *url.URL {
	s := strings.TrimSpace(server)
	if s == "" {
		return nil
	}
	if !strings.Contains(s, "=") {
		return proxyURLFor("http", s)
	}
	parts := map[string]string{}
	for _, seg := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(seg, "=")
		if ok {
			parts[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	for _, kind := range []string{"https", "http", "socks"} {
		if u := proxyURLFor(kind, parts[kind]); u != nil {
			return u
		}
	}
	return nil
}

// updateProxyCandidates 检查更新的出站候选（nil = 直连/环境变量）：
// 已连接时先走自家本地代理口（出口已通）；系统代理开着再试它
// （用户自己的 Clash 等）；最后直连兜底。重复地址只试一次。
func updateProxyCandidates() []*url.URL {
	var out []*url.URL
	seen := map[string]bool{}
	add := func(u *url.URL) {
		key := "direct"
		if u != nil {
			key = u.String()
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, u)
		}
	}
	st.mu.Lock()
	connected := st.Connected
	st.mu.Unlock()
	if connected {
		add(&url.URL{Scheme: "http",
			Host: fmt.Sprintf("127.0.0.1:%d", kernel.currentPorts().Proxy)})
	}
	if runtime.GOOS == "windows" {
		if s, err := (regProxyStore{}).read(); err == nil && s.Enable {
			if u := parseSystemProxy(s.Server); u != nil {
				add(u)
			}
		}
	}
	add(nil)
	return out
}

// fetchLatestRelease 按候选顺序查最新版：某条路网络错误、非 200
// 或解析不了就换下一条，全失败返回最后的 HTTP 状态/错误。
func fetchLatestRelease(candidates []*url.URL) (releaseInfo, int, error) {
	var lastStatus int
	var lastErr error
	for _, cand := range candidates {
		tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
		if cand != nil {
			tr.Proxy = http.ProxyURL(cand)
		}
		client := &http.Client{Timeout: 8 * time.Second, Transport: tr}
		req, err := http.NewRequest("GET", updateLatestURL, nil)
		if err != nil {
			return releaseInfo{}, 0, err
		}
		req.Header.Set("User-Agent", "laobing-homeip-windows/"+version)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastStatus = resp.StatusCode
			continue
		}
		if readErr != nil {
			lastErr = readErr
			continue
		}
		info, err := parseRelease(body)
		if err != nil {
			lastErr = err
			continue
		}
		return info, http.StatusOK, nil
	}
	return releaseInfo{}, lastStatus, lastErr
}

func apiUpdate(w http.ResponseWriter, r *http.Request) {
	info, status, err := fetchLatestRelease(updateProxyCandidates())
	if err != nil || status != http.StatusOK {
		msg := "检查更新失败（代理和直连都没打开 GitHub），稍后再试；也可以用浏览器打开下载页手动更新"
		if status != 0 && err == nil {
			msg = fmt.Sprintf("检查更新失败（GitHub 返回 %d），稍后再试", status)
		}
		jsonOut(w, map[string]any{"ok": false, "current": version, "error": msg})
		return
	}
	jsonOut(w, map[string]any{
		"ok":           true,
		"latest":       info.Tag,
		"current":      version,
		"has_update":   compareVersions(info.Tag, version) > 0,
		"release_url":  info.ReleaseURL,
		"download_url": info.DownloadURL,
	})
}
