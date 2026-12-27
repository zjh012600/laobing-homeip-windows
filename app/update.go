package main

// 检查更新 (v0.6.8，用户截图实证)：旧版 apiUpdate 查的是安卓仓库
// laobing-homeip-app 的 latest，且只返回版本号、UI 只显示文字，
// 没有下载入口——「检查更新无法更新」。修：查 Windows 仓库，
// 返回 tag + release 页 + zip 附件下载链接，UI 有新版给下载按钮。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

func apiUpdate(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(updateLatestURL)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "current": version,
			"error": "检查更新失败（网络不通或 GitHub 打不开），稍后再试"})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		jsonOut(w, map[string]any{"ok": false, "current": version,
			"error": fmt.Sprintf("检查更新失败（GitHub 返回 %d），稍后再试", resp.StatusCode)})
		return
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "current": version,
			"error": "检查更新失败（没读到最新版信息），稍后再试"})
		return
	}
	info, err := parseRelease(body)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "current": version,
			"error": "检查更新失败（没读到最新版信息），稍后再试"})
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
