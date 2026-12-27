package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v0.6.10 回归：用户指出连接日志看不出浏览器代理设置写入/恢复没有。
// 旧版 setSystemProxy 返回值被调用处丢弃、开/关/恢复无回读无日志，
// 出口验活直连 7890 不经系统代理，通了也不证明浏览器代理已写。
// 本版全路径日志回读：写前原值/保存/写入回读/恢复回读/启动自愈带回读，
// 核对失败明说警告不报假通。

func TestV070Version(t *testing.T) {
	if compareVersions(version, "0.6.10") < 0 {
		t.Errorf("version=%s want >=0.6.10", version)
	}
}

type logCollector struct{ lines []string }

func (c *logCollector) logf(format string, args ...any) {
	c.lines = append(c.lines, fmt.Sprintf(format, args...))
}
func (c *logCollector) joined() string { return strings.Join(c.lines, "\n") }
func (c *logCollector) mustContain(t *testing.T, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(c.joined(), w) {
			t.Errorf("日志应含 %q，got:\n%s", w, c.joined())
		}
	}
}

// writeNoopProxyStore 模拟 reg 写失败被吞：write 报成功但值没变。
type writeNoopProxyStore struct{ cur proxySettings }

func (f *writeNoopProxyStore) read() (proxySettings, error) { return f.cur, nil }
func (f *writeNoopProxyStore) write(proxySettings) error    { return nil }

func TestV070EnableLogsOriginalSaveAndReadback(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	orig := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true,
		Override: "localhost;*.lan", HasOverride: true}
	store := &fakeProxyStore{cur: orig}
	logs := &logCollector{}
	if err := enableSystemProxyWithLog(store, backup, logs.logf); err != nil {
		t.Fatal(err)
	}
	logs.mustContain(t,
		"【浏览器代理】开之前：开着，地址 10.0.0.2:1080",
		"已保存你原来的代理设置（开着，地址 10.0.0.2:1080），断开时恢复",
		"✅【浏览器代理】已写入并回读确认：开着，地址 127.0.0.1:7890，浏览器走当前节点",
	)
}

func TestV070EnableOriginallyOffLogsDirect(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	store := &fakeProxyStore{cur: proxySettings{Enable: false}}
	logs := &logCollector{}
	if err := enableSystemProxyWithLog(store, backup, logs.logf); err != nil {
		t.Fatal(err)
	}
	logs.mustContain(t,
		"【浏览器代理】开之前：没开（直连）",
		"已保存你原来的代理设置（没开（直连）），断开时恢复",
		"已写入并回读确认",
	)
}

func TestV070EnableReadbackMismatchWarns(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	orig := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true}
	store := &writeNoopProxyStore{cur: orig}
	logs := &logCollector{}
	err := enableSystemProxyWithLog(store, backup, logs.logf)
	if err == nil {
		t.Fatal("回读对不上应报错显形，不能报假通")
	}
	logs.mustContain(t,
		"⚠️【浏览器代理】写入后回读对不上：现在是 开着，地址 10.0.0.2:1080，不是开着 127.0.0.1:7890",
		"浏览器可能没走当前节点",
	)
	if strings.Contains(logs.joined(), "✅【浏览器代理】已写入") {
		t.Errorf("回读失败不能报已写入:\n%s", logs.joined())
	}
	// 原值仍应已保存，断开/自愈还能恢复
	if saved, ok := loadProxyBackup(backup); !ok || saved != orig {
		t.Errorf("原值应已落盘: ok=%v saved=%+v", ok, saved)
	}
}

func TestV070DisableLogsRestoreAndReadback(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	orig := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true,
		Override: "<local>", HasOverride: true}
	store := &fakeProxyStore{cur: orig}
	if err := enableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	logs := &logCollector{}
	if err := disableSystemProxyWithLog(store, backup, logs.logf); err != nil {
		t.Fatal(err)
	}
	logs.mustContain(t,
		"断开恢复：把浏览器代理恢复成你原来的设置（开着，地址 10.0.0.2:1080）",
		"✅【浏览器代理】已恢复你原来的代理设置（开着，地址 10.0.0.2:1080），回读确认一致",
	)
	if store.cur != orig {
		t.Errorf("应恢复原值: %+v", store.cur)
	}
}

func TestV070DisableRestoreOriginallyOffLogsDirect(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	store := &fakeProxyStore{cur: proxySettings{Enable: false}}
	if err := enableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	logs := &logCollector{}
	if err := disableSystemProxyWithLog(store, backup, logs.logf); err != nil {
		t.Fatal(err)
	}
	logs.mustContain(t, "已关掉，现在是直连，回读确认一致")
}

func TestV070DisableReadbackMismatchWarns(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	orig := proxySettings{Enable: false}
	if err := saveProxyBackup(backup, orig); err != nil {
		t.Fatal(err)
	}
	// 当前残留指着自家 7890，但写不进去（reg 失败被吞）
	store := &writeNoopProxyStore{cur: proxySettings{Enable: true,
		Server: ourProxyServer, HasServer: true}}
	logs := &logCollector{}
	if err := disableSystemProxyWithLog(store, backup, logs.logf); err == nil {
		t.Fatal("恢复回读对不上应报错显形")
	}
	logs.mustContain(t, "⚠️【浏览器代理】恢复后回读对不上", "浏览器可能上不了网")
}

func TestV070DisableLeavesUserProxyAndSaysSo(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	user := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true}
	store := &fakeProxyStore{cur: user}
	logs := &logCollector{}
	if err := disableSystemProxyWithLog(store, backup, logs.logf); err != nil {
		t.Fatal(err)
	}
	logs.mustContain(t, "现在是你自己的代理设置（开着，地址 10.0.0.2:1080），不是本程序写的，没动它")
	if store.cur != user {
		t.Errorf("用户代理不能动: %+v", store.cur)
	}
}

func TestV070DisableAlreadyOffSilent(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	store := &fakeProxyStore{cur: proxySettings{Enable: false}}
	logs := &logCollector{}
	if err := disableSystemProxyWithLog(store, backup, logs.logf); err != nil {
		t.Fatal(err)
	}
	if len(logs.lines) != 0 {
		t.Errorf("已直连无备份不应刷日志（StopAll 高频调用）: %v", logs.lines)
	}
}

func TestV070HealMessageCarriesReadback(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "proxy-backup.json")
	orig := proxySettings{Enable: true, Server: "10.0.0.2:1080", HasServer: true}
	store := &fakeProxyStore{cur: orig}
	if err := enableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	healed, msg := healResidualProxyWith(store, backup, false)
	if !healed || !strings.Contains(msg, "已恢复你原来的代理设置（开着，地址 10.0.0.2:1080），回读确认一致") {
		t.Errorf("自愈说明应带恢复值+回读: healed=%v msg=%q", healed, msg)
	}

	// 写不进去时自愈说明必须警告对不上，不能报已恢复
	backup2 := filepath.Join(t.TempDir(), "proxy-backup.json")
	if err := saveProxyBackup(backup2, orig); err != nil {
		t.Fatal(err)
	}
	noop := &writeNoopProxyStore{cur: proxySettings{Enable: true,
		Server: ourProxyServer, HasServer: true}}
	healed, msg = healResidualProxyWith(noop, backup2, false)
	if !healed || !strings.Contains(msg, "回读对不上") || strings.Contains(msg, "回读确认一致") {
		t.Errorf("自愈回读失败应警告: healed=%v msg=%q", healed, msg)
	}
}

// 启动自愈行进 pending：未连接时日志缓冲里就有，首个连接任务
// 开始不清掉、不重复，第二个任务不再带。
func TestV070StartupNoteCarriedIntoFirstJobLog(t *testing.T) {
	old := job
	job = &connectJob{}
	defer func() { job = old }()

	job.noteStartup("🧹 清理上次残留的系统代理：已关掉，现在是直连，回读确认一致")
	job.mu.Lock()
	pre := strings.Join(job.lines, "\n")
	job.mu.Unlock()
	if !strings.Contains(pre, "清理上次残留的系统代理") {
		t.Fatalf("未连接时日志缓冲应已有自愈行: %q", pre)
	}

	runJob := func(gen int64) string {
		job.mu.Lock()
		job.gen = gen
		job.mu.Unlock()
		jobLaunchGen(gen, "server", time.Minute,
			func(ctx context.Context, logf, stagef func(string, ...any)) map[string]any {
				logf("连接中…")
				return map[string]any{"ok": true}
			})
		job.mu.Lock()
		done := job.done
		job.mu.Unlock()
		<-done
		// 等结果落盘 (done 关闭后 goroutine 还要写 result)
		for i := 0; i < 100; i++ {
			job.mu.Lock()
			finished := job.result != nil && !job.running
			lines := strings.Join(job.lines, "\n")
			job.mu.Unlock()
			if finished {
				return lines
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("任务没结束")
		return ""
	}

	first := runJob(1)
	if strings.Count(first, "清理上次残留的系统代理") != 1 {
		t.Errorf("首个连接日志应带自愈行且只一次:\n%s", first)
	}
	if !strings.Contains(first, "连接中…") {
		t.Errorf("首个连接日志缺连接行:\n%s", first)
	}
	second := runJob(2)
	if strings.Contains(second, "清理上次残留的系统代理") {
		t.Errorf("第二个连接日志不应重复带启动自愈行:\n%s", second)
	}
}
