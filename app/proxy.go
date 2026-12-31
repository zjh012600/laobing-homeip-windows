package main

// 系统代理保存/恢复/残留自愈 (v0.6.8，评论区反馈)：
// 旧版 setSystemProxy(true) 直接覆盖用户原有代理，关时一律写
// ProxyEnable=0 + ProxyServer=127.0.0.1:7890，不恢复原值；
// 直接杀进程/崩溃/关机重启/只关浏览器窗口以为退出了，
// ProxyEnable=1 + 127.0.0.1:7890 残留，7890 没人听浏览器上不了网。
// 修：开代理前把用户原值落盘（状态目录，进程被杀下次启动还能恢复），
// 关代理恢复原值；启动时发现自家 7890 残留且未连接，自动恢复/关闭。

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

const ourProxyServer = "127.0.0.1:7890"
const proxyRegKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// proxySettings 是 HKCU Internet Settings 里三个代理值的快照。
// HasServer/HasOverride 区分「值不存在」和「值为空串」，恢复时
// 原来不存在的要删掉，不留我们写的 7890/<local>。
type proxySettings struct {
	Enable      bool
	Server      string
	HasServer   bool
	Override    string
	HasOverride bool
}

func (s proxySettings) isOurs() bool {
	return s.Enable && strings.TrimSpace(s.Server) == ourProxyServer
}

// isOurResidual 当前代理是不是本程序残留 (端口避让版)：指着首选
// 7890 或任一避让备选口，且有本程序保存的原值备份——开代理时
// 必先落盘备份，残留必有备份。避让口无备份按用户自己的代理
// 处理不动它（用户原代理恰好指本地备选口时不误清）；7890 无
// 备份是旧版遗留口径，仍认残留直接关。
func (s proxySettings) isOurResidual(hasBackup bool) bool {
	if !s.Enable {
		return false
	}
	port, ok := parseLocalProxyPort(s.Server)
	if !ok || !isOurProxyPort(port) {
		return false
	}
	return hasBackup || port == mihomoProxyPort
}

// proxyStore 抽象注册表读写，测试用假实现覆盖保存/恢复/自愈逻辑。
type proxyStore interface {
	read() (proxySettings, error)
	write(proxySettings) error
}

type regProxyStore struct{}

func regQueryValue(name string) (string, bool) {
	c := exec.Command("reg", "query", proxyRegKey, "/v", name)
	hideWindow(c)
	out, err := c.Output()
	if err != nil {
		return "", false
	}
	return parseRegQueryValue(string(out), name)
}

// parseRegQueryValue 解析 `reg query ... /v ProxyServer` 输出：
//
//	ProxyServer    REG_SZ    127.0.0.1:7890
func parseRegQueryValue(out, name string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == name && strings.HasPrefix(f[1], "REG_") {
			// 值本身可能带空格（ProxyOverride 常见），取类型之后整段
			idx := strings.Index(line, f[1])
			return strings.TrimSpace(line[idx+len(f[1]):]), true
		}
	}
	return "", false
}

func (regProxyStore) read() (proxySettings, error) {
	var s proxySettings
	if v, ok := regQueryValue("ProxyEnable"); ok {
		n, _ := strconv.ParseInt(strings.TrimSpace(v), 0, 64)
		s.Enable = n != 0
	}
	s.Server, s.HasServer = regQueryValue("ProxyServer")
	s.Override, s.HasOverride = regQueryValue("ProxyOverride")
	return s, nil
}

func regRun(args ...string) {
	c := exec.Command("reg", args...)
	hideWindow(c)
	c.Run()
}

func (regProxyStore) write(s proxySettings) error {
	en := "0"
	if s.Enable {
		en = "1"
	}
	regRun("add", proxyRegKey, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", en, "/f")
	if s.HasServer {
		regRun("add", proxyRegKey, "/v", "ProxyServer", "/t", "REG_SZ", "/d", s.Server, "/f")
	} else {
		regRun("delete", proxyRegKey, "/v", "ProxyServer", "/f")
	}
	if s.HasOverride {
		regRun("add", proxyRegKey, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", s.Override, "/f")
	} else {
		regRun("delete", proxyRegKey, "/v", "ProxyOverride", "/f")
	}
	refreshWinINet()
	return nil
}

func refreshWinINet() {
	c := exec.Command("rundll32", "wininet.dll,InternetSetOption")
	hideWindow(c)
	c.Run()
}

func proxyBackupPath() string {
	return filepath.Join(stateDir(), "proxy-backup.json")
}

func saveProxyBackup(path string, s proxySettings) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func loadProxyBackup(path string) (proxySettings, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return proxySettings{}, false
	}
	var s proxySettings
	if json.Unmarshal(b, &s) != nil {
		return proxySettings{}, false
	}
	return s, true
}

// proxyLogger 连接步骤日志函数 (logf 同签名)；nil 时静默 (旧调用/测试)。
type proxyLogger func(string, ...any)

func (l proxyLogger) emit(format string, args ...any) {
	if l != nil {
		l(format, args...)
	}
}

// describeProxy 大白话描述当前浏览器代理设置，日志里给用户看恢复对不对。
func describeProxy(s proxySettings) string {
	server := strings.TrimSpace(s.Server)
	if s.Enable {
		if server == "" {
			return "开着，但没填地址"
		}
		return "开着，地址 " + server
	}
	if s.HasServer && server != "" {
		return "没开（直连，留着旧地址 " + server + " 没启用）"
	}
	return "没开（直连）"
}

// proxyMatches 回读核对：开关与地址都与目标一致才算写成功。
// reg 写失败被 regRun 吞掉，回读是唯一能发现写没写进去的闸门。
func proxyMatches(got, want proxySettings) bool {
	if got.Enable != want.Enable {
		return false
	}
	if want.HasServer {
		return got.HasServer && strings.TrimSpace(got.Server) == strings.TrimSpace(want.Server)
	}
	return !got.HasServer || strings.TrimSpace(got.Server) == ""
}

func readbackProxy(store proxyStore, want proxySettings) (proxySettings, bool) {
	got, err := store.read()
	if err != nil {
		return got, false
	}
	return got, proxyMatches(got, want)
}

// enableSystemProxyWith 开系统代理前先保存用户原值落盘。
// 当前已经是自家 7890（上次残留或重复开）且已有备份时，
// 绝不拿自家值覆盖备份里的真原值。
func enableSystemProxyWith(store proxyStore, backupPath string) error {
	return enableSystemProxyWithLog(store, backupPath, nil)
}

// enableSystemProxyWithLog 同上，另把写前原值/保存/回读核对写进
// 连接步骤日志 (v0.6.10，用户指出日志看不出浏览器代理写没写)。
func enableSystemProxyWithLog(store proxyStore, backupPath string, logf proxyLogger) error {
	return enableSystemProxyWithPortLog(store, backupPath, mihomoProxyPort, logf)
}

// enableSystemProxyWithPortLog 同上，写入实际端口 (避让后非 7890)。
func enableSystemProxyWithPortLog(store proxyStore, backupPath string, port int, logf proxyLogger) error {
	ourServer := fmt.Sprintf("127.0.0.1:%d", port)
	cur, err := store.read()
	if err != nil {
		logf.emit("⚠️【浏览器代理】读不到现在的代理设置，没敢乱写：%v", err)
		return err
	}
	logf.emit("【浏览器代理】开之前：%s", describeProxy(cur))
	_, hasBackup := loadProxyBackup(backupPath)
	if cur.isOurResidual(hasBackup) {
		if orig, ok := loadProxyBackup(backupPath); ok {
			logf.emit("【浏览器代理】你原来的代理设置（%s）之前已保存，断开时恢复，不覆盖", describeProxy(orig))
		} else {
			// 无备份的自家残留：原值无从知道，按「原本没开代理」记，
			// 关/自愈时直接关 ProxyEnable，不把 7890 当原值恢复。
			_ = saveProxyBackup(backupPath, proxySettings{Enable: false})
			logf.emit("【浏览器代理】发现上次残留还指着本程序，原来的设置无从知道，按原本没开代理记，断开时关掉走直连")
		}
	} else {
		if err := saveProxyBackup(backupPath, cur); err != nil {
			logf.emit("⚠️【浏览器代理】保存你原来的代理设置失败，没敢覆盖：%v", err)
			return err
		}
		logf.emit("【浏览器代理】已保存你原来的代理设置（%s），断开时恢复", describeProxy(cur))
	}
	want := proxySettings{
		Enable: true, Server: ourServer, HasServer: true,
		Override: "<local>", HasOverride: true,
	}
	if err := store.write(want); err != nil {
		logf.emit("⚠️【浏览器代理】写入失败，浏览器可能没走当前节点：%v", err)
		return err
	}
	got, ok := readbackProxy(store, want)
	if !ok {
		logf.emit("⚠️【浏览器代理】写入后回读对不上：现在是 %s，不是开着 %s，浏览器可能没走当前节点。点问题反馈发日志，或到 Windows 设置→网络和Internet→代理手动检查",
			describeProxy(got), ourServer)
		return fmt.Errorf("系统代理写入后回读对不上：%s", describeProxy(got))
	}
	logf.emit("✅【浏览器代理】已写入并回读确认：%s，浏览器走当前节点", describeProxy(got))
	return nil
}

// disableSystemProxyWith 关代理 = 恢复开之前的原值（有备份时）；
// 无备份且当前是自家残留只关 ProxyEnable、不再写 7890；
// 当前是用户自己的代理（连接中途改过）不动它。
func disableSystemProxyWith(store proxyStore, backupPath string) error {
	return disableSystemProxyWithLog(store, backupPath, nil)
}

// disableSystemProxyWithLog 同上，另把恢复目标/回读核对写进日志
// (v0.6.10)：恢复完用户能从日志确认浏览器代理回到了什么状态。
func disableSystemProxyWithLog(store proxyStore, backupPath string, logf proxyLogger) error {
	if orig, ok := loadProxyBackup(backupPath); ok {
		logf.emit("【浏览器代理】断开恢复：把浏览器代理恢复成你原来的设置（%s）…", describeProxy(orig))
		if err := store.write(orig); err != nil {
			logf.emit("⚠️【浏览器代理】恢复写入失败：%v", err)
			return err
		}
		os.Remove(backupPath)
		got, match := readbackProxy(store, orig)
		if !match {
			logf.emit("⚠️【浏览器代理】恢复后回读对不上：现在是 %s，不是你原来的 %s，浏览器可能上不了网。点问题反馈发日志，或到 Windows 设置→网络和Internet→代理手动检查",
				describeProxy(got), describeProxy(orig))
			return fmt.Errorf("系统代理恢复后回读对不上：%s", describeProxy(got))
		}
		if orig.Enable {
			logf.emit("✅【浏览器代理】已恢复你原来的代理设置（%s），回读确认一致", describeProxy(got))
		} else {
			logf.emit("✅【浏览器代理】已恢复你原来的代理设置（%s），已关掉，现在是直连，回读确认一致", describeProxy(got))
		}
		return nil
	}
	cur, err := store.read()
	if err != nil {
		return err
	}
	if cur.isOurResidual(false) {
		want := cur
		want.Enable = false
		logf.emit("【浏览器代理】断开恢复：没有保存的原设置，把指着本程序的代理关掉走直连…")
		if err := store.write(want); err != nil {
			logf.emit("⚠️【浏览器代理】关代理写入失败：%v", err)
			return err
		}
		got, match := readbackProxy(store, want)
		if !match {
			logf.emit("⚠️【浏览器代理】关掉后回读对不上：现在是 %s，浏览器可能上不了网。点问题反馈发日志，或到 Windows 设置→网络和Internet→代理手动关掉",
				describeProxy(got))
			return fmt.Errorf("系统代理关掉后回读对不上：%s", describeProxy(got))
		}
		logf.emit("✅【浏览器代理】已关掉，现在是直连，回读确认一致")
		return nil
	}
	if cur.Enable {
		// 用户自己的代理：明说没动，免得用户以为被我们改了/恢复了
		logf.emit("【浏览器代理】现在是你自己的代理设置（%s），不是本程序写的，没动它", describeProxy(cur))
	}
	// 没开代理又无备份 = 已经是直连，什么都不用做，不刷日志
	return nil
}

// healResidualProxyWith 启动自愈：未连接却发现系统代理开着且指向
// 自家 7890 = 上次杀进程/崩溃/关机残留，恢复保存的原值，
// 无保存记录直接关 ProxyEnable。返回是否清了残留和大白话说明
// (说明带回读结果，v0.6.10)。
func healResidualProxyWith(store proxyStore, backupPath string, connected bool) (bool, string) {
	if connected {
		return false, ""
	}
	cur, err := store.read()
	if err != nil {
		return false, ""
	}
	_, hasBackup := loadProxyBackup(backupPath)
	if !cur.isOurResidual(hasBackup) {
		// 代理不是自家残留（避让口无备份=用户自己的，不动）；
		// 若还留着旧备份说明上次已恢复完，清掉防误恢复
		if hasBackup {
			os.Remove(backupPath)
		}
		return false, ""
	}
	if orig, ok := loadProxyBackup(backupPath); ok {
		if err := store.write(orig); err != nil {
			return false, ""
		}
		os.Remove(backupPath)
		got, match := readbackProxy(store, orig)
		if !match {
			return true, fmt.Sprintf("⚠️ 清理上次残留的系统代理后回读对不上：现在是 %s，不是你原来的 %s，浏览器可能上不了网。点问题反馈发日志，或到 Windows 设置→网络和Internet→代理手动检查",
				describeProxy(got), describeProxy(orig))
		}
		if orig.Enable {
			return true, fmt.Sprintf("🧹 清理上次残留的系统代理：已恢复你原来的代理设置（%s），回读确认一致", describeProxy(got))
		}
		return true, "🧹 清理上次残留的系统代理：上次没正常退出导致浏览器代理还指着本程序，已关掉，现在是直连，回读确认一致"
	}
	want := cur
	want.Enable = false
	if err := store.write(want); err != nil {
		return false, ""
	}
	got, match := readbackProxy(store, want)
	if !match {
		return true, fmt.Sprintf("⚠️ 清理上次残留的系统代理后回读对不上：现在是 %s，浏览器可能上不了网。点问题反馈发日志，或到 Windows 设置→网络和Internet→代理手动关掉",
			describeProxy(got))
	}
	return true, "🧹 清理上次残留的系统代理：上次没正常退出导致浏览器代理还指着本程序，已关掉，现在是直连，回读确认一致"
}

// setSystemProxy 系统代理开关（HKCU Internet Settings + 通知刷新）。
// 开：先保存用户原值落盘再写自家 7890；关：恢复原值。
// v0.6.10：全路径日志回读进连接步骤日志。调用处有 logf 就传，
// 没传（如 kernel.StopAll 内部关代理）用当前任务的日志通道，
// 保证用户复制日志能看到浏览器代理写没写/恢复没恢复。
var proxyMu sync.Mutex // 恢复与写入串行化：切换异步恢复不与新写入竞态写错

func setSystemProxy(enable bool, logfs ...proxyLogger) string {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if runtime.GOOS != "windows" {
		return "非Windows跳过系统代理"
	}
	var logf proxyLogger
	if len(logfs) > 0 && logfs[0] != nil {
		logf = logfs[0]
	} else {
		logf = job.currentLogf()
	}
	if enable {
		if err := enableSystemProxyWithPortLog(regProxyStore{}, proxyBackupPath(), kernel.currentPorts().Proxy, logf); err != nil {
			return "⚠️ 系统代理写入未确认：" + err.Error()
		}
		return "系统代理已开（浏览器走当前节点）"
	}
	if err := disableSystemProxyWithLog(regProxyStore{}, proxyBackupPath(), logf); err != nil {
		return "⚠️ 系统代理恢复未确认：" + err.Error()
	}
	return "系统代理已关"
}

// healResidualProxy 启动时清上次残留（main 里 loadState 后调用）。
// 清理行存 pending startup notes (v0.6.10)：立刻进日志缓冲，
// 首个连接任务开始时再带上，复制日志必能看到，不靠时序碰运气。
func healResidualProxy() {
	if runtime.GOOS != "windows" {
		return
	}
	st.mu.Lock()
	connected := st.Connected
	st.mu.Unlock()
	if healed, msg := healResidualProxyWith(regProxyStore{}, proxyBackupPath(), connected); healed {
		fmt.Println(msg)
		job.noteStartup(msg)
	}
}
