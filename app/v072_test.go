package main

// v0.6.13 端口自动避让回归 (2026-12-28 观众 @yumingtai6142
// 「7890端口有冲突」)：7890 是 Clash 默认口，异物占口自动顺延
// 备选不杀异物；自家孤儿清完仍用 7890；避让口残留代理可自愈，
// 无备份的避让口按用户自有代理不动。

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV072PickPortForeignOccupied(t *testing.T) {
	// 7890/9090 被 Clash 占 → 顺延 17890/19090
	if got := pickPort(proxyPortCandidates, 7890, map[int]bool{7890: true}, nil); got != 17890 {
		t.Errorf("7890 被占应选 17890，got %d", got)
	}
	if got := pickPort(controlPortCandidates, 9090, map[int]bool{9090: true}, nil); got != 19090 {
		t.Errorf("9090 被占应选 19090，got %d", got)
	}
	// 备选也被占继续顺延
	if got := pickPort(proxyPortCandidates, 7890,
		map[int]bool{7890: true, 17890: true, 17891: true}, nil); got != 17892 {
		t.Errorf("应顺延到 17892，got %d", got)
	}
	// 全占返回 0 明说失败，不硬抢
	all := map[int]bool{}
	for _, p := range proxyPortCandidates {
		all[p] = true
	}
	if got := pickPort(proxyPortCandidates, 7890, all, nil); got != 0 {
		t.Errorf("全占应返回 0，got %d", got)
	}
}

func TestV072PickPortOrphanClearedKeeps7890(t *testing.T) {
	// 自家孤儿清完 7890 空闲 → 仍用首选口，不无故避让
	if got := pickPort(proxyPortCandidates, 7890, map[int]bool{}, nil); got != 7890 {
		t.Errorf("7890 空闲应仍用 7890，got %d", got)
	}
	// sticky 避让口空闲 → 候选切换重连保持同一实际口不跳
	if got := pickPort(proxyPortCandidates, 17890, map[int]bool{}, nil); got != 17890 {
		t.Errorf("sticky 17890 空闲应保持，got %d", got)
	}
	// bind 竞态重试排除本轮口 → 换下一个备选
	if got := pickPort(proxyPortCandidates, 17890, map[int]bool{},
		map[int]bool{17890: true}); got != 7890 {
		t.Errorf("排除 17890 后应回空闲的 7890，got %d", got)
	}
	if got := pickPort(proxyPortCandidates, 7890, map[int]bool{7890: true},
		map[int]bool{17890: true}); got != 17891 {
		t.Errorf("7890 被占且排除 17890 应选 17891，got %d", got)
	}
}

func TestV072AvoidLogLine(t *testing.T) {
	clash := &portOwner{Port: 7890, PID: 200, Name: "clash.exe",
		Path: `C:\Clash\clash.exe`}
	line := avoidPortLogLine("代理口", 7890, clash, 17890)
	for _, want := range []string{"7890", "clash.exe", "17890", "不用关它", "没动它"} {
		if !strings.Contains(line, want) {
			t.Errorf("避让日志缺 %q：%s", want, line)
		}
	}
	if line := avoidPortLogLine("控制口", 9090, nil, 19090); !strings.Contains(line, "19090") {
		t.Errorf("无属主避让日志应报备选口：%s", line)
	}
}

func TestV072RewriteMihomoPorts(t *testing.T) {
	yaml := mihomoYAML(nil, Options{})
	out := rewriteMihomoPorts(yaml, mihomoPorts{Proxy: 17890, Control: 19090})
	if !strings.Contains(out, "mixed-port: 17890") ||
		!strings.Contains(out, "external-controller: 127.0.0.1:19090") {
		t.Errorf("配置端口没改成实际口：\n%s", out)
	}
	if strings.Contains(out, "mixed-port: 7890") || strings.Contains(out, "127.0.0.1:9090") {
		t.Errorf("配置残留写死首选口：\n%s", out)
	}
	free := rewriteMihomoPorts(freeSysProxyYAML("LaobingHomeIP", true),
		mihomoPorts{Proxy: 17891, Control: 19091})
	if !strings.Contains(free, "mixed-port: 17891") ||
		!strings.Contains(free, "external-controller: 127.0.0.1:19091") {
		t.Errorf("免费系统代理配置端口没改：\n%s", free)
	}
}

func TestV072BindErrorForAvoidPorts(t *testing.T) {
	seg := `level=error msg="Start Mixed(http+socks) server error: listen tcp 127.0.0.1:17890: bind: Only one usage"`
	if !mihomoBindErrorFor(seg, mihomoPorts{Proxy: 17890, Control: 19090}) {
		t.Error("避让口 bind 失败应识别")
	}
	if mihomoBindErrorFor(seg, mihomoPorts{Proxy: 7890, Control: 9090}) {
		t.Error("非本轮端口的 bind 不归本轮闸门判")
	}
	ok := `level=info msg="Mixed(http+socks) proxy listening at: 127.0.0.1:17890"`
	if mihomoBindErrorFor(ok, mihomoPorts{Proxy: 17890, Control: 19090}) {
		t.Error("正常监听日志不许误判 bind")
	}
}

func TestV072ResidualProxyAvoidPort(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	orig := proxySettings{Enable: false, Server: "127.0.0.1:10808", HasServer: true}

	// 杀进程残留：代理指避让口 + 有备份 → 自愈恢复原设置
	store := &fakeProxyStore{cur: proxySettings{
		Enable: true, Server: "127.0.0.1:17890", HasServer: true}}
	if err := saveProxyBackup(backup, orig); err != nil {
		t.Fatal(err)
	}
	healed, msg := healResidualProxyWith(store, backup, false)
	if !healed || store.cur.Enable || store.cur.Server != "127.0.0.1:10808" {
		t.Errorf("避让口残留应自愈恢复原值：healed=%v cur=%+v msg=%s", healed, store.cur, msg)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("自愈后备份应清掉")
	}

	// 无备份的避让口 = 用户自己的代理，不误清
	store2 := &fakeProxyStore{cur: proxySettings{
		Enable: true, Server: "127.0.0.1:17890", HasServer: true}}
	if healed, _ := healResidualProxyWith(store2, backup, false); healed ||
		!store2.cur.Enable || store2.cur.Server != "127.0.0.1:17890" {
		t.Errorf("无备份避让口不许误清：healed=%v cur=%+v", healed, store2.cur)
	}
	// 断开路径同理不动用户自有避让口代理
	if err := disableSystemProxyWith(store2, backup); err != nil ||
		!store2.cur.Enable {
		t.Errorf("断开不许动用户自有代理：err=%v cur=%+v", err, store2.cur)
	}
}

func TestV072EnableProxyWritesAvoidPort(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "proxy-backup.json")
	// 用户原代理恰好指 17890（无备份）：按原值保存，断开恢复它
	store := &fakeProxyStore{cur: proxySettings{
		Enable: true, Server: "127.0.0.1:17890", HasServer: true}}
	var lines []string
	logf := func(format string, args ...any) {
		lines = append(lines, format)
		_ = args
	}
	if err := enableSystemProxyWithPortLog(store, backup, 17891, logf); err != nil {
		t.Fatal(err)
	}
	if store.cur.Server != "127.0.0.1:17891" || !store.cur.Enable {
		t.Errorf("系统代理应写实际避让口 17891：%+v", store.cur)
	}
	if err := disableSystemProxyWith(store, backup); err != nil {
		t.Fatal(err)
	}
	if store.cur.Server != "127.0.0.1:17890" || !store.cur.Enable {
		t.Errorf("断开应恢复用户原代理 17890：%+v", store.cur)
	}

	// 重复开（当前已是自家避让口残留+有备份）不覆盖真原值
	store3 := &fakeProxyStore{cur: proxySettings{
		Enable: true, Server: "127.0.0.1:17890", HasServer: true}}
	if err := saveProxyBackup(backup, proxySettings{Enable: false}); err != nil {
		t.Fatal(err)
	}
	if err := enableSystemProxyWithPortLog(store3, backup, 17890, nil); err != nil {
		t.Fatal(err)
	}
	if err := disableSystemProxyWith(store3, backup); err != nil {
		t.Fatal(err)
	}
	if store3.cur.Enable {
		t.Errorf("重复开后断开应恢复原本没开：%+v", store3.cur)
	}
}

func TestV072IsOurResidual(t *testing.T) {
	cases := []struct {
		server    string
		hasBackup bool
		want      bool
	}{
		{"127.0.0.1:7890", false, true}, // 旧版遗留口径
		{"127.0.0.1:7890", true, true},
		{"127.0.0.1:17890", true, true},   // 避让残留有备份
		{"127.0.0.1:17890", false, false}, // 用户自有不误清
		{"127.0.0.1:10808", true, false},  // 非候选口
		{"10.0.0.2:7890", true, false},    // 非本地
	}
	for _, c := range cases {
		s := proxySettings{Enable: true, Server: c.server, HasServer: true}
		if got := s.isOurResidual(c.hasBackup); got != c.want {
			t.Errorf("isOurResidual(%s, backup=%v)=%v want %v",
				c.server, c.hasBackup, got, c.want)
		}
	}
}

// 桌面冒烟：真占 7890/9090（模拟 Clash）跑选口闸门，应避让且
// 日志明说；释放后 sticky 保持避让口不跳。
func TestV072ChoosePortsSmokeForeignOccupied(t *testing.T) {
	var lns []net.Listener
	for _, p := range []int{7890, 9090} {
		if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			lns = append(lns, ln)
			defer ln.Close()
		}
	}
	kk := &Kernel{dir: t.TempDir()}
	var lines []string
	logf := func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	ports, err := kk.chooseMihomoPorts(context.Background(), logf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ports.Proxy == 7890 || ports.Control == 9090 {
		t.Errorf("7890/9090 被占应避让，got %+v", ports)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "自动改用") {
		t.Errorf("避让应明说日志，got %s", joined)
	}
	kk.setCurrentPorts(ports)
	again, err := kk.chooseMihomoPorts(context.Background(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again != ports {
		t.Errorf("重选应保持 sticky 端口不跳：%+v vs %+v", again, ports)
	}
}

// 避让日志去重 (2026-12-28 真机)：启动闸门与连接闸门同文各报
// 一次刷屏。同一次运行同文只报一次，实际端口/占口者变了仍报。
func TestV072AvoidLogDedupe(t *testing.T) {
	k := &Kernel{}
	clash := &portOwner{Port: 7890, PID: 200, Name: "verge-mihomo.exe",
		Path: `C:\Program Files\Clash Verge\verge-mihomo.exe`}
	line := avoidPortLogLine("代理口", 7890, clash, 17890)
	if !k.shouldReportAvoid(line) {
		t.Fatal("首次避让应报")
	}
	if k.shouldReportAvoid(line) {
		t.Error("同文第二次不应再报（启动/连接重复）")
	}
	if !k.shouldReportAvoid(avoidPortLogLine("代理口", 7890, clash, 17891)) {
		t.Error("实际端口变了应再报")
	}
	other := &portOwner{Port: 7890, PID: 300, Name: "other.exe", Path: `C:\other.exe`}
	if !k.shouldReportAvoid(avoidPortLogLine("代理口", 7890, other, 17890)) {
		t.Error("占口者变了应再报")
	}
	if !k.shouldReportAvoid(avoidPortLogLine("控制口", 9090, nil, 19090)) {
		t.Error("控制口避让是另一行，应报")
	}
}
