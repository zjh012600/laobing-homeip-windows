package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v0.6.8 回归：
// 1) 检查更新查错仓库（安卓 laobing-homeip-app）且无下载入口，用户截图实证；
// 2) 评论区反馈系统代理残留：杀进程/崩溃后 ProxyEnable=1+7890 残留上不了网，
//    且开代理覆盖用户原值、关时不恢复。

// 版本断言随版走，见最新版 v070_test.go 的 TestV070Version。

func TestV068UpdateRepoIsWindows(t *testing.T) {
	if !strings.Contains(updateLatestURL, "zjh012600/laobing-homeip-windows/releases/latest") {
		t.Errorf("检查更新应查 Windows 仓库，got %s", updateLatestURL)
	}
	if strings.Contains(updateLatestURL, "laobing-homeip-app") {
		t.Errorf("检查更新不能查安卓仓库 laobing-homeip-app")
	}
}

func TestV068ParseReleasePicksZip(t *testing.T) {
	body := []byte(`{"tag_name":"v0.6.9","html_url":"https://github.com/zjh012600/laobing-homeip-windows/releases/tag/v0.6.9","assets":[
		{"name":"notes.txt","browser_download_url":"https://example.com/notes.txt"},
		{"name":"laobing-homeip-windows-v0.6.9.zip","browser_download_url":"https://github.com/zjh012600/laobing-homeip-windows/releases/download/v0.6.9/laobing-homeip-windows-v0.6.9.zip"}]}`)
	info, err := parseRelease(body)
	if err != nil {
		t.Fatal(err)
	}
	if info.Tag != "v0.6.9" || !strings.HasSuffix(info.DownloadURL, "v0.6.9.zip") ||
		!strings.Contains(info.ReleaseURL, "/releases/tag/v0.6.9") {
		t.Errorf("解析不对: %+v", info)
	}
	if _, err := parseRelease([]byte(`{"assets":[]}`)); err == nil {
		t.Errorf("无 tag 应报错")
	}
}

func TestV068CompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.6.10", "v0.6.9", 1},
		{"v0.6.9", "v0.6.10", -1},
		{"v0.6.8", "0.6.8", 0},
		{"v0.7.0", "v0.6.99", 1},
		{"v1.0.0", "v0.9.9", 1},
		{"0.6.8", "0.6.8", 0},
		{"v0.6", "v0.6.0", 0},
		{"v0.6.1", "v0.6", 1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestV068APIUpdateReturnsDownload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://example.com/rel","assets":[{"name":"x.zip","browser_download_url":"https://example.com/x.zip"}]}`))
	}))
	defer srv.Close()
	old := updateLatestURL
	updateLatestURL = srv.URL
	defer func() { updateLatestURL = old }()
	rec := httptest.NewRecorder()
	apiUpdate(rec, httptest.NewRequest("GET", "/api/update", nil))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["has_update"] != true ||
		out["download_url"] != "https://example.com/x.zip" ||
		out["release_url"] != "https://example.com/rel" ||
		out["latest"] != "v9.9.9" || out["current"] != version {
		t.Errorf("apiUpdate 返回不对: %v", out)
	}
}

func TestV068UIUpdateHasDownloadButton(t *testing.T) {
	for _, want := range []string{"下载新版", "已是最新版", "download_url", "has_update", `target="_blank"`} {
		if !strings.Contains(uiHTML, want) {
			t.Errorf("UI 检查更新缺 %s", want)
		}
	}
}

// ---- 系统代理保存/恢复/自愈 ----

type fakeProxyStore struct{ cur proxySettings }

func (f *fakeProxyStore) read() (proxySettings, error) { return f.cur, nil }
func (f *fakeProxyStore) write(s proxySettings) error  { f.cur = s; return nil }

func TestV068ProxySaveAndRestoreOriginal(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	orig := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true,
		Override: "localhost;*.lan", HasOverride: true}
	store := &fakeProxyStore{cur: orig}
	if err := enableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	if !store.cur.isOurs() {
		t.Fatalf("开代理后应指向自家 7890: %+v", store.cur)
	}
	saved, ok := loadProxyBackup(backup)
	if !ok || saved != orig {
		t.Fatalf("原值应落盘保存: ok=%v saved=%+v", ok, saved)
	}
	if err := disableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	if store.cur != orig {
		t.Errorf("关代理应恢复原值: got %+v want %+v", store.cur, orig)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Errorf("恢复后备份应删除")
	}
}

func TestV068ProxyRestoreOriginallyOff(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	// 原本没开代理、注册表里也没有 Server/Override 值
	store := &fakeProxyStore{cur: proxySettings{Enable: false}}
	if err := enableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	if err := disableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	if store.cur.Enable || store.cur.HasServer || store.cur.HasOverride {
		t.Errorf("原本没开应恢复成没开且不留 7890/<local>: %+v", store.cur)
	}
}

func TestV068ProxyEnableTwiceKeepsOriginalBackup(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	orig := proxySettings{Enable: false, Server: "10.0.0.2:1080", HasServer: true}
	store := &fakeProxyStore{cur: orig}
	enableSystemProxyWith(store, backup)
	enableSystemProxyWith(store, backup) // 重复开不能拿自家 7890 覆盖原值
	saved, ok := loadProxyBackup(backup)
	if !ok || saved != orig {
		t.Errorf("重复开后备份仍应是真原值: %+v", saved)
	}
}

func TestV068HealResidualAfterKill(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	orig := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true,
		Override: "<local>", HasOverride: true}
	store := &fakeProxyStore{cur: orig}
	enableSystemProxyWith(store, backup)
	// 模拟杀进程：不走 disable，下次启动自愈
	healed, msg := healResidualProxyWith(store, backup, false)
	if !healed || msg == "" {
		t.Fatalf("残留应被自愈 healed=%v msg=%q", healed, msg)
	}
	if store.cur != orig {
		t.Errorf("自愈应恢复原值: got %+v want %+v", store.cur, orig)
	}
}

func TestV068HealResidualNoBackupCloses(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	store := &fakeProxyStore{cur: proxySettings{Enable: true,
		Server: ourProxyServer, HasServer: true, Override: "<local>", HasOverride: true}}
	healed, msg := healResidualProxyWith(store, backup, false)
	if !healed || msg == "" {
		t.Fatalf("无备份残留应自愈 healed=%v msg=%q", healed, msg)
	}
	if store.cur.Enable {
		t.Errorf("无备份应直接关 ProxyEnable: %+v", store.cur)
	}
}

func TestV068HealLeavesUserProxyAndConnectedAlone(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	user := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true}
	store := &fakeProxyStore{cur: user}
	if healed, _ := healResidualProxyWith(store, backup, false); healed || store.cur != user {
		t.Errorf("用户自己的代理不能动: healed=%v cur=%+v", healed, store.cur)
	}
	ours := proxySettings{Enable: true, Server: ourProxyServer, HasServer: true}
	store.cur = ours
	if healed, _ := healResidualProxyWith(store, backup, true); healed || store.cur != ours {
		t.Errorf("已连接时不能清代理: healed=%v cur=%+v", healed, store.cur)
	}
}

func TestV068DisableWithoutBackupLeavesUserProxy(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	user := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true}
	store := &fakeProxyStore{cur: user}
	if err := disableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	if store.cur != user {
		t.Errorf("无备份且是用户代理时关代理不能覆盖: %+v", store.cur)
	}
}

func TestV068ParseRegQuery(t *testing.T) {
	out := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n" +
		"    ProxyEnable    REG_DWORD    0x1\r\n" +
		"    ProxyServer    REG_SZ    127.0.0.1:7890\r\n" +
		"    ProxyOverride    REG_SZ    localhost;*.lan <local>\r\n"
	if v, ok := parseRegQueryValue(out, "ProxyEnable"); !ok || v != "0x1" {
		t.Errorf("ProxyEnable 解析: %q %v", v, ok)
	}
	if v, ok := parseRegQueryValue(out, "ProxyServer"); !ok || v != "127.0.0.1:7890" {
		t.Errorf("ProxyServer 解析: %q %v", v, ok)
	}
	if v, ok := parseRegQueryValue(out, "ProxyOverride"); !ok || v != "localhost;*.lan <local>" {
		t.Errorf("ProxyOverride 带空格应整段取: %q %v", v, ok)
	}
	if _, ok := parseRegQueryValue(out, "AutoConfigURL"); ok {
		t.Errorf("不存在的值不应解析出")
	}
}
