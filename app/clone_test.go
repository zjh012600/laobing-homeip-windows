package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	if !strings.Contains(uiHTML, `onclick="event.stopPropagation();openClonePreferred(event,`) ||
		!strings.Contains(uiHTML, "function openClonePreferred(") {
		t.Error("克隆按钮 onclick 与 openClonePreferred 定义须同名对齐")
	}
	if !strings.Contains(uiHTML, `id="clonemodal"`) {
		t.Error("克隆弹窗元素缺失")
	}
}

// ---- v0.6.14 记住橙云域名 + 一键生成 lb1–lb8 + 写回面板 ----

func TestV0614Version(t *testing.T) {
	if version != "0.6.18" {
		t.Errorf("version=%s want 0.6.18", version)
	}
	if compareVersions(version, "0.6.14") <= 0 {
		t.Errorf("version=%s 应大于 0.6.14", version)
	}
}

// 克隆弹窗入口预选 (2026-12-28 真机 bug)：点 lb3 节点弹窗显示 lb1。
// 预选必须跟源节点走，行数据下发 CloneAddr/CloneCustom，弹窗照设。
func TestClonePreselect(t *testing.T) {
	cases := []struct {
		name       string
		src        Proxy
		wantAddr   string
		wantCustom string
	}{
		{"lb3源选lb3", Proxy{Server: "lb3.nishuonishuo.ccwu.cc", Cloned: true},
			"lb3.nishuonishuo.ccwu.cc", ""},
		{"lb8源选lb8", Proxy{Server: "LB8.NISHUONISHUO.CCWU.CC", Cloned: true},
			"lb8.nishuonishuo.ccwu.cc", ""},
		{"直连IP源默认lb1", Proxy{Server: "1.2.3.4"},
			"lb1.nishuonishuo.ccwu.cc", ""},
		{"直连域名源默认lb1", Proxy{Server: "srv.example.com"},
			"lb1.nishuonishuo.ccwu.cc", ""},
		{"手填源选手填带回原地址", Proxy{Server: "my.entry.example.com", Cloned: true},
			"", "my.entry.example.com"},
		{"空地址默认lb1", Proxy{Cloned: true},
			"lb1.nishuonishuo.ccwu.cc", ""},
	}
	for _, c := range cases {
		addr, custom := clonePreselect(c.src)
		if addr != c.wantAddr || custom != c.wantCustom {
			t.Errorf("%s: clonePreselect=%q/%q want %q/%q",
				c.name, addr, custom, c.wantAddr, c.wantCustom)
		}
		// 行数据须把预选下发前端（弹窗只照设，不自己猜）
		row := nodeRowOf("panel", c.src)
		if row.CloneAddr != c.wantAddr || row.CloneCustom != c.wantCustom {
			t.Errorf("%s: row 预选=%q/%q want %q/%q",
				c.name, row.CloneAddr, row.CloneCustom, c.wantAddr, c.wantCustom)
		}
	}
	// 弹窗打开时必须把预选设回下拉与手填框（重建下拉不设值就是原 bug）
	for _, want := range []string{"sel.value=(r.CloneAddr", "custom.value=r.CloneCustom"} {
		if !strings.Contains(uiHTML, want) {
			t.Errorf("ui 缺预选回设 %q", want)
		}
	}
}

// 单条克隆去重：已有入口不重复生成；一键生成从 lb3 源出发也不重出 lb3。
func TestCloneSingleDuplicateSkipped(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	st = &State{GroupFilter: "all", Servers: []SavedServer{cloneTestGroup("import", "")}}
	out := callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽",
		"Address": "lb3.nishuonishuo.ccwu.cc", "Domain": "cf.example.com"})
	if out["ok"] != true || out["added"].(float64) != 1 || len(st.Servers[0].Proxies) != 2 {
		t.Fatalf("首次克隆 lb3 应新增 1 条: %v", out)
	}
	// 点 lb3 节点（预选 lb3）直接保存：不生成重复条
	out = callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽 · 优选 lb3",
		"Address": "lb3.nishuonishuo.ccwu.cc", "Domain": "cf.example.com"})
	if out["ok"] != true || out["duplicate"] != true || out["added"].(float64) != 0 ||
		len(st.Servers[0].Proxies) != 2 {
		t.Fatalf("重复入口应跳过不新增: %v proxies=%d", out, len(st.Servers[0].Proxies))
	}
	// 直连源再克隆同一 lb3 也跳过；换 lb4 照常新增
	out = callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽",
		"Address": "lb3.nishuonishuo.ccwu.cc", "Domain": "cf.example.com"})
	if out["duplicate"] != true || len(st.Servers[0].Proxies) != 2 {
		t.Fatalf("同入口二次克隆应跳过: %v", out)
	}
	out = callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽",
		"Address": "lb4.nishuonishuo.ccwu.cc", "Domain": "cf.example.com"})
	if out["ok"] != true || out["added"].(float64) != 1 || len(st.Servers[0].Proxies) != 3 {
		t.Fatalf("换入口应照常新增: %v", out)
	}
	if !strings.Contains(uiHTML, "没有重复生成") {
		t.Error("ui 缺重复跳过提示")
	}
	// 一键生成从 lb3 源出发：lb3 已有跳过，只补其余 7 条
	src := st.Servers[0].Proxies[1]
	added, skipped, err := generatePreferredClones(st.Servers[0].Proxies, src, "cf.example.com")
	if err != nil || skipped != 2 {
		t.Fatalf("一键生成 skipped=%d err=%v want 2（lb3/lb4 已有）", skipped, err)
	}
	for _, c := range added {
		if c.Server == "lb3.nishuonishuo.ccwu.cc" || c.Server == "lb4.nishuonishuo.ccwu.cc" {
			t.Errorf("一键生成重复出了已有入口 %s", c.Server)
		}
	}
}

func TestPrefillCFDomainPriority(t *testing.T) {
	// 源节点自带（面板预填）优先于本组记住的
	if got := prefillCFDomain("cf.panel.example", "cf.local.example"); got != "cf.panel.example" {
		t.Errorf("面板预填应优先，got %s", got)
	}
	if got := prefillCFDomain("", "cf.local.example"); got != "cf.local.example" {
		t.Errorf("无面板预填用记住的，got %s", got)
	}
	if got := prefillCFDomain("", ""); got != "" {
		t.Errorf("都没有应为空，got %s", got)
	}
	if got := normalizeCFDomain(" https://CF.Example.com:8443/path "); got != "cf.example.com" {
		t.Errorf("normalize=%s", got)
	}
	if maskCFDomain("cf.example.com") != "c***.com" {
		t.Errorf("mask=%s", maskCFDomain("cf.example.com"))
	}
}

func TestGeneratePreferredClonesDedup(t *testing.T) {
	src := Proxy{Name: "VMess家宽", Type: "vmess", Server: "1.2.3.4", Port: 2086,
		UUID: "u-1", Network: "ws", Path: "/vmess"}
	existing := []Proxy{
		src,
		{Name: "VMess家宽 · 优选 lb1", Type: "vmess", Server: "lb1.nishuonishuo.ccwu.cc", Port: 2086, Cloned: true},
		{Name: "改过名的", Type: "vmess", Server: "lb2.nishuonishuo.ccwu.cc", Port: 2086, Cloned: true},
		// 另一协议占了 lb3（端口不同）不该挡 VMess 的 lb3
		{Name: "HU · 优选 lb3", Type: "vless", Server: "lb3.nishuonishuo.ccwu.cc", Port: 2087, Cloned: true},
	}
	added, skipped, err := generatePreferredClones(existing, src, "cf.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 6 || skipped != 2 {
		t.Fatalf("added=%d skipped=%d want 6/2", len(added), skipped)
	}
	for _, c := range added {
		if c.Host != "cf.example.com" || !c.Cloned || c.Port != 2086 || c.UUID != "u-1" {
			t.Errorf("生成节点不对: %+v", c)
		}
	}
	// 再生成一遍：八条全已有，零新增
	added2, skipped2, err := generatePreferredClones(append(existing, added...), src, "cf.example.com")
	if err != nil || len(added2) != 0 || skipped2 != 8 {
		t.Fatalf("重复生成 added=%d skipped=%d err=%v want 0/8", len(added2), skipped2, err)
	}
	// 域名为空不生成
	if _, _, err := generatePreferredClones(existing, src, ""); err == nil {
		t.Error("空域名应报错，不生成空域名节点")
	}
	if _, _, err := generatePreferredClones(existing, src, "不是域名"); err == nil {
		t.Error("坏域名应报错")
	}
}

func callCloneAPI(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/clone-node", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	apiCloneNode(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是 JSON: %s", rec.Body.String())
	}
	return out
}

func cloneTestGroup(kind, subURL string) SavedServer {
	return SavedServer{ID: "gclone", Name: "测试组", Kind: kind, SubURL: subURL,
		Proxies: []Proxy{{Name: "VMess家宽", Type: "vmess", Server: "1.2.3.4", Port: 2086,
			UUID: "u-1", Network: "ws", Path: "/vmess"}}}
}

func TestCloneRemembersDomainPersistRefresh(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	st = &State{Tab: "server", GroupFilter: "all",
		Servers: []SavedServer{cloneTestGroup("import", "https://sub.example.com/sub?x=1")}}
	out := callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽",
		"Address": "lb1.nishuonishuo.ccwu.cc", "Domain": "cf.example.com"})
	if out["ok"] != true || out["sync_pending"] != false {
		t.Fatalf("导入组克隆应成功且不写回: %v", out)
	}
	if st.Servers[0].CFDomain != "cf.example.com" {
		t.Fatalf("域名没记住: %+v", st.Servers[0])
	}
	// 重启恢复（加密落盘）后还在，下发前端预填
	st = &State{Tab: "free"}
	loadState()
	if len(st.Servers) != 1 || st.Servers[0].CFDomain != "cf.example.com" {
		t.Fatalf("重启后域名丢了: %+v", st.Servers)
	}
	st.mu.Lock()
	payload := groupsPayload()
	st.mu.Unlock()
	if payload[0]["cf_domain"] != "cf.example.com" {
		t.Fatalf("groupsPayload 没下发记住的域名: %v", payload[0])
	}
	// 更新订阅后还在
	if _, _, ok := refreshGroupInPlace("gclone", importResult{Kind: "import",
		Domain: "sub.example.com", Stored: "https://sub.example.com/sub?x=1",
		Proxies: []Proxy{{Name: "VMess家宽", Type: "vmess", Network: "ws"}}}); !ok {
		t.Fatal("refreshGroupInPlace 失败")
	}
	if st.Servers[0].CFDomain != "cf.example.com" {
		t.Fatal("更新订阅把记住的域名冲掉了")
	}
	// 改域名更新记忆
	out = callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽",
		"Address": "lb2.nishuonishuo.ccwu.cc", "Domain": "cf2.example.com"})
	if out["ok"] != true || st.Servers[0].CFDomain != "cf2.example.com" {
		t.Fatalf("改域名没更新记忆: %v / %s", out, st.Servers[0].CFDomain)
	}
}

func TestCloneEmptyDomainRejected(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	st = &State{GroupFilter: "all", Servers: []SavedServer{cloneTestGroup("import", "")}}
	out := callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽", "All": true, "Domain": ""})
	if out["ok"] != false || len(st.Servers[0].Proxies) != 1 || st.Servers[0].CFDomain != "" {
		t.Fatalf("空域名一键生成应拒绝且不落节点: %v proxies=%d", out, len(st.Servers[0].Proxies))
	}
	if !strings.Contains(out["error"].(string), "先填你的橙云域名") {
		t.Errorf("提示应大白话: %v", out["error"])
	}
}

func TestWriteBackCFDomainSuccess(t *testing.T) {
	var gotPath, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		b := make([]byte, 256)
		n, _ := r.Body.Read(b)
		gotBody = string(b[:n])
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	g := cloneTestGroup("panel", srv.URL+"/s/testtoken1234567")
	attempted, err := writeBackCFDomain(g, "cf.example.com")
	if !attempted || err != nil {
		t.Fatalf("写回 attempted=%v err=%v", attempted, err)
	}
	if gotPath != "/app/testtoken1234567/cf-domain" || !strings.Contains(gotBody, `"domain":"cf.example.com"`) {
		t.Fatalf("请求不对 path=%s body=%s", gotPath, gotBody)
	}
	// 触发条件：面板组新填才写回，源节点自带（面板已预填）不回写，导入组不写回
	if !shouldWriteBackCFDomain(g, "cf.example.com", "") {
		t.Error("面板组新填应写回")
	}
	if shouldWriteBackCFDomain(g, "cf.example.com", "cf.example.com") {
		t.Error("与面板预填相同不应回写")
	}
	if shouldWriteBackCFDomain(cloneTestGroup("import", srv.URL+"/s/testtoken1234567"), "cf.example.com", "") {
		t.Error("导入组不应写回")
	}
}

func TestWriteBackCFDomainFailure(t *testing.T) {
	for _, code := range []int{400, 404, 429, 500} {
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.WriteHeader(code)
			w.Write([]byte(`{"ok":false}`))
		}))
		g := cloneTestGroup("panel", srv.URL+"/s/testtoken1234567")
		attempted, err := writeBackCFDomain(g, "cf.example.com")
		srv.Close()
		if !attempted || err == nil {
			t.Errorf("HTTP %d 应报失败 attempted=%v err=%v", code, attempted, err)
		}
		if hits != 1 {
			t.Errorf("HTTP %d 请求了 %d 次，状态码错误不许重试重复发", code, hits)
		}
	}
	// 200 但 ok:false 也算失败
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":false}`))
	}))
	defer srv.Close()
	if _, err := writeBackCFDomain(cloneTestGroup("panel", srv.URL+"/s/testtoken1234567"), "cf.example.com"); err == nil {
		t.Error("ok:false 应报失败")
	}
}

func TestThirdPartyGroupNoWriteBack(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	g := cloneTestGroup("import", srv.URL+"/s/testtoken1234567")
	attempted, err := writeBackCFDomain(g, "cf.example.com")
	if attempted || err != nil || hits != 0 {
		t.Fatalf("导入组不许写回 attempted=%v err=%v hits=%d", attempted, err, hits)
	}
	if startCFDomainSync(g, "cf.example.com") {
		t.Fatal("导入组不许启动写回")
	}
}

func waitCFNotice(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req := httptest.NewRequest("GET", "/api/cf-domain-sync", nil)
		rec := httptest.NewRecorder()
		apiCFDomainSync(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		if n, _ := out["notice"].(string); n != "" {
			return n
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("等不到写回结果通知")
	return ""
}

func TestCloneAsyncSyncNoticeBothWays(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	// 成功路：一键生成 8 条 + 异步写回成功通知
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	job.mu.Lock()
	savedLines := job.lines
	job.lines = nil
	job.mu.Unlock()
	defer func() { // 不污染其它测试的进度日志断言
		job.mu.Lock()
		job.lines = savedLines
		job.mu.Unlock()
	}()
	st = &State{GroupFilter: "all", Servers: []SavedServer{cloneTestGroup("panel", srv.URL+"/s/testtoken1234567")}}
	out := callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽",
		"All": true, "Domain": "cf.example.com"})
	if out["ok"] != true || out["added"].(float64) != 8 || out["sync_pending"] != true {
		t.Fatalf("一键生成+写回启动不对: %v", out)
	}
	if n := waitCFNotice(t); !strings.Contains(n, "已同步到面板，其它设备不用再填") {
		t.Fatalf("成功通知不对: %s", n)
	}
	// 失败路：面板 500，克隆照常成功，通知明说已记住本机
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer bad.Close()
	st = &State{GroupFilter: "all", Servers: []SavedServer{cloneTestGroup("panel", bad.URL+"/s/testtoken1234567")}}
	out = callCloneAPI(t, map[string]any{"GroupID": "gclone", "Name": "VMess家宽",
		"Address": "lb1.nishuonishuo.ccwu.cc", "Domain": "cf.example.com"})
	if out["ok"] != true || len(st.Servers[0].Proxies) != 2 || st.Servers[0].CFDomain != "cf.example.com" {
		t.Fatalf("写回失败不许挡克隆: %v", out)
	}
	if n := waitCFNotice(t); !strings.Contains(n, "已记住本机，写回面板失败") {
		t.Fatalf("失败通知不对: %s", n)
	}
	// 日志里域名打码，不留明文全量
	job.mu.Lock()
	lines := strings.Join(job.lines, "\n")
	job.mu.Unlock()
	if strings.Contains(lines, "cf.example.com") || !strings.Contains(lines, "c***.com") {
		t.Fatalf("日志域名应打码:\n%s", lines)
	}
}

func TestCloneUILanguage(t *testing.T) {
	for _, want := range []string{
		"你的橙云域名（只填一次，之后自动记住）",
		"一键生成优选（lb1–lb8）",
		"先填你的橙云域名",
		"r.CFDomain||g.cf_domain",
		"pollCFDomainSync",
	} {
		if !strings.Contains(uiHTML, want) {
			t.Errorf("ui 缺 %q", want)
		}
	}
	for _, bad := range []string{"Host", "SNI", "令牌"} {
		if strings.Contains(uiHTML, bad) {
			t.Errorf("界面不许出现 %q", bad)
		}
	}
}
