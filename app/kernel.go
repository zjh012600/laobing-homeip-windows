package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Kernel struct {
	mu              sync.Mutex // procs/done/exitErr/warpPort 并发保护 (取消连接会并发杀内核)
	dir             string
	procs           map[string]*exec.Cmd
	done            map[string]chan struct{} // 子进程退出信号，死了立刻判，不等超时
	exitErr         map[string]error         // 子进程退出原因/退出码 (日志空时靠它定位，如缺 DLL)
	warpPort        int                      // usque socks 动态端口 (v0.3.5 防残留占用固定口)
	warpVerified    bool                     // usque 已探活 warp=on，切换时可复用不重探
	logOffset       map[string]int64         // 本次启动在日志文件中的起始偏移 (判活只看本次段)
	fwdLn           net.Listener             // WARP 本地转发器监听 (v0.4.0，见 startForwarder)
	fwdPort         int                      // 转发器动态端口，openvpn remote 改指这里
	fwdGen          int64                    // 转发器代次：迟到日志标明是上一台的，不串台误判
	fwdLogs         []string                 // 转发器日志内存副本：文件被子进程占用写不进时也必显
	ensuredAdapters map[int]bool             // 已确认建好的专用网卡序号，复用不重跑 tapctl (v0.4.4)
	tunLocal        string                   // 免费隧道本端 IP (PUSH_REPLY ifconfig 解析)
	tunPeer         string                   // 免费隧道对端/网关 IP (系统代理模式加路由用 v0.6.4)
	extraPIDs       map[int]bool             // 短命子进程 (usque register) PID，清残留同样排除 (v0.6.6)
	cleanupMu       sync.Mutex               // 清残留脚本串行化：并行枚举快照互踩会误判 (v0.6.11)
	gateMu          sync.Mutex               // 端口闸门串行化：启动清理与连接闸门不竞态 (v0.6.11)
	proxyPort       int                      // mihomo 实际 mixed 口 (避让后非 7890，0=未选)
	controlPort     int                      // mihomo 实际控制口 (避让后非 9090，0=未选)
	avoidReported   map[string]bool          // 本次运行已报过的避让日志行，启动/连接同文只报一次
	switchCleanup   chan struct{}            // 免费切换异步清路由/恢复代理完成信号，加新路由前等它
}

// freePort 找一个空闲本地端口 (绑 0 让系统分配)，残留进程占了旧口也不撞
func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 10808
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func NewKernel() *Kernel {
	exe, _ := os.Executable()
	dir := filepath.Join(filepath.Dir(exe), "kernels")
	os.MkdirAll(dir, 0o755)
	return &Kernel{dir: dir, procs: map[string]*exec.Cmd{}, done: map[string]chan struct{}{},
		exitErr: map[string]error{}, logOffset: map[string]int64{}}
}

func (k *Kernel) path(name string) string {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(k.dir, name)
}

func (k *Kernel) Available() map[string]bool {
	out := map[string]bool{}
	for _, n := range []string{"mihomo", "usque", "openvpn"} {
		_, err := os.Stat(k.path(n))
		out[n] = err == nil
	}
	return out
}

func (k *Kernel) start(name string, args ...string) error {
	return k.startBinary(name, name, args...)
}

// startBinary 以 name 登记进程、用 binary 可执行文件 (测速内核与正式内核同文件不同名)
func (k *Kernel) startBinary(name, binary string, args ...string) error {
	// 只停旧进程本体，绝不能连转发器一起停 (v0.4.2 根因)：StartOpenVPN
	// 先起转发器再 start("openvpn")，旧版这里 k.stop("openvpn") 把刚起的
	// 转发器监听关掉，openvpn Attempting 本地转发口后无人 accept、无记录。
	k.stopProcess(name)
	cmd := exec.Command(k.path(binary), args...)
	cmd.Dir = k.dir
	if name == "usque" {
		cmd.Dir = stateDir()
		os.MkdirAll(cmd.Dir, 0o700)
	}
	hideWindow(cmd)
	// 日志追加不截断 (v0.3.9)：同一任务换台/换阶段的日志都要留着，
	// 旧版每次启动截断，WARP 阶段失败原因被直连阶段日志覆盖，
	// 真机只看到直连尾巴、误判 socks 没生效。判活靠 logOffset 只看本次段。
	logPath := filepath.Join(k.dir, name+".log")
	if fi, err := os.Stat(logPath); err == nil {
		k.mu.Lock()
		k.logOffset[name] = fi.Size()
		k.mu.Unlock()
	} else {
		k.mu.Lock()
		k.logOffset[name] = 0
		k.mu.Unlock()
	}
	if logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		fmt.Fprintf(logf, "--- %s 启动 %s ---\n", time.Now().Format("15:04:05"), name)
		cmd.Stdout, cmd.Stderr = logf, logf
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	ch := make(chan struct{})
	k.mu.Lock()
	k.procs[name] = cmd
	k.done[name] = ch
	delete(k.exitErr, name)
	k.mu.Unlock()
	go func() {
		err := cmd.Wait()
		k.mu.Lock()
		k.exitErr[name] = err
		k.mu.Unlock()
		close(ch)
	}()
	return nil
}

// running 进程是否在管且未退出。注意 stopProcess 会删 done 记录，
// 停过的进程 exited() 返回 false——判 WARP 还活着必须用 running，
// 否则恢复阶段拿已停的本地口试连全被拒绝 (2026-12-30 切换真机)。
func (k *Kernel) running(name string) bool {
	k.mu.Lock()
	_, ok := k.procs[name]
	k.mu.Unlock()
	return ok && !k.exited(name)
}

func (k *Kernel) exited(name string) bool {
	k.mu.Lock()
	ch, ok := k.done[name]
	k.mu.Unlock()
	if ok {
		select {
		case <-ch:
			return true
		default:
		}
	}
	return false
}

// managedPIDs 本程序当前登记在管的子进程 PID 快照。清残留时必须排除：
// 免费连接三线并行 (拉清单/WARP/清残留+网卡)，清残留的 PowerShell
// 枚举慢数秒，会把刚启动探活已通的 usque 当残留杀掉 (2026-12-26
// 外部反馈小兵 v0.6.4：探活 warp=on 后本地口全被拒绝，10 台白试)。
func (k *Kernel) managedPIDs() []int {
	k.mu.Lock()
	defer k.mu.Unlock()
	pids := make([]int, 0, len(k.procs))
	for _, c := range k.procs {
		if c != nil && c.Process != nil {
			pids = append(pids, c.Process.Pid)
		}
	}
	for pid := range k.extraPIDs {
		pids = append(pids, pid)
	}
	return pids
}

// residualCleanupScript 清残留内核的 PowerShell 脚本 (纯函数，桌面可测)。
// 只杀启动超过15秒的 openvpn/mihomo/usque，排除在管 PID；路径认当前
// kernels 目录，也认跨版本目录 laobing-homeip-windows*\kernels\
// (v0.6.11：旧版目录孤儿占 7890/9090，只匹配当前目录漏杀假连接)。
// 15秒闸门防并行竞态：注册中的 usque.exe 不在 procs 登记里，PID 快照
// 赶不上时靠启动时间兜底 (2026-12-26 反馈 16:51/11:33 注册被误杀)。
// 输出每行 tab 分隔：进程名 PID 路径，供日志明说清了哪个残留。
func residualCleanupScript(dir string, excludePIDs []int) string {
	esc := strings.ReplaceAll(dir, "'", "''")
	exclude := ""
	if len(excludePIDs) > 0 {
		parts := make([]string, len(excludePIDs))
		for i, p := range excludePIDs {
			parts[i] = strconv.Itoa(p)
		}
		exclude = " -and $_.ProcessId -notin @(" + strings.Join(parts, ",") + ")"
	}
	return fmt.Sprintf(
		"Get-CimInstance Win32_Process | Where-Object { $_.CreationDate -lt (Get-Date).AddSeconds(-15) -and $_.ExecutablePath -and "+
			"($_.ExecutablePath.StartsWith('%s', 'OrdinalIgnoreCase') -or "+
			"$_.ExecutablePath -match 'laobing-homeip-windows[^\\\\]*\\\\kernels\\\\') -and "+
			"$_.Name -in 'openvpn.exe','mihomo.exe','usque.exe'%s } | "+
			"ForEach-Object { Write-Output ($_.Name + \"`t\" + $_.ProcessId + \"`t\" + $_.ExecutablePath); "+
			"Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }", esc, exclude)
}

// describeResidualLine 把清理脚本一行输出 (名/PID/路径) 说成人话：
// 旧版目录的残留明说，免得用户以为清的是当前版。
func describeResidualLine(line, currentDir string) string {
	f := strings.SplitN(strings.TrimSpace(line), "\t", 3)
	if len(f) < 3 {
		return "清理残留内核进程：" + strings.TrimSpace(line)
	}
	name, path := strings.TrimSpace(f[0]), strings.TrimSpace(f[2])
	if d := normalizeWinPath(currentDir); d != "" &&
		!strings.HasPrefix(normalizeWinPath(path), d) {
		return fmt.Sprintf("清理旧版目录残留内核 %s（%s，上次没退干净）", name, path)
	}
	return fmt.Sprintf("清理残留内核 %s（上次没退干净）", name)
}

func (k *Kernel) stop(name string) {
	if name == "openvpn" {
		k.stopForwarder() // 隧道数据面走转发器，停 openvpn 必须连转发器一起停
	}
	k.stopProcess(name)
}

// stopProcess 只停进程本体不碰转发器 (startBinary 内部换进程用)
func (k *Kernel) stopProcess(name string) {
	k.mu.Lock()
	if name == "usque" {
		k.warpVerified = false
	}
	c, ok := k.procs[name]
	ch := k.done[name]
	delete(k.procs, name)
	delete(k.done, name)
	k.mu.Unlock()
	if ok && c.Process != nil {
		killProcessTree(c) // 连子进程一起杀，退出不留残留占端口
		if ch != nil {
			<-ch
		}
	}
}

func (k *Kernel) logTail(name string) string { return k.logTailN(name, 6) }

// readLogBytes 读日志文件尾部最多 512KB (轮询 0.7 秒一次，防日志长大后整读)
func (k *Kernel) readLogBytes(name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(k.dir, name+".log"))
	if err == nil && len(b) > 512<<10 {
		b = b[len(b)-512<<10:]
	}
	return b, err
}

// logTailN 内核日志最后 n 行 (进度页实时可见)
func (k *Kernel) logTailN(name string, n int) string {
	b, err := k.readLogBytes(name)
	if err != nil || len(strings.TrimSpace(string(b))) == 0 {
		// 日志空多半进程加载期就退了 (缺 DLL 等)，把退出码带出来
		k.mu.Lock()
		e := k.exitErr[name]
		k.mu.Unlock()
		if e != nil {
			return "进程退出：" + e.Error()
		}
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// forwarderLines 单独抽全部转发器行 (最后 max 行)：WARP 段到底通没通
// 靠它判读，绝不能被 openvpn 日志尾巴截断 (v0.4.0 真机 20 行尾巴把
// WARP 段 5 台的转发器成败全截没了，只剩直连阶段尾巴)。
// 一行都没有也明说，区分「还没试到」和「openvpn 没连转发口」。
func (k *Kernel) forwarderLines(max int) string {
	k.mu.Lock()
	mem := append([]string(nil), k.fwdLogs...)
	k.mu.Unlock()
	if len(mem) > 0 {
		if len(mem) > max {
			mem = mem[len(mem)-max:]
		}
		return strings.Join(mem, "\n")
	}
	b, err := k.readLogBytes("openvpn")
	if err != nil {
		return "（暂无转发器记录：还没进入 WARP 试节点）"
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, "[转发器]") {
			out = append(out, strings.TrimSpace(l))
		}
	}
	if len(out) == 0 {
		return "（暂无转发器记录：还没进入 WARP 试节点，或 openvpn 还没连本地转发口）"
	}
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return strings.Join(out, "\n")
}

// lastForwarderLine 本次启动日志段里最后一条转发器记录 (失败原因带出)
func lastForwarderLine(segment string) string {
	last := ""
	for _, l := range strings.Split(segment, "\n") {
		if strings.Contains(l, "[转发器]") {
			last = strings.TrimSpace(l)
		}
	}
	return last
}

// resetLogs 新连接任务开始时清三家内核日志：上一模式的日志不串台。
// 任务内换台/换阶段靠追加保留 (见 start)，只在任务边界清。
func (k *Kernel) resetLogs() {
	k.mu.Lock()
	k.fwdLogs = nil
	k.mu.Unlock()
	for _, name := range []string{"openvpn", "usque", "mihomo"} {
		os.WriteFile(filepath.Join(k.dir, name+".log"), nil, 0o600)
		k.mu.Lock()
		k.logOffset[name] = 0
		delete(k.exitErr, name)
		k.mu.Unlock()
	}
}

// logSegment 本次启动以来新增的日志段 (追加日志下判活不能看全文件，
// 上一台的 Initialization Sequence Completed 会误判这一台已通)
func (k *Kernel) logSegment(name string) string {
	b, err := os.ReadFile(filepath.Join(k.dir, name+".log"))
	if err != nil {
		return ""
	}
	k.mu.Lock()
	off := k.logOffset[name]
	k.mu.Unlock()
	if off < 0 || off > int64(len(b)) {
		off = 0
	}
	return string(b[off:])
}

// WarpPort 当前 usque socks 动态端口 (进度日志明说经哪个口连)
func (k *Kernel) WarpPort() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.warpPort
}

func waitPortCtx(ctx context.Context, port int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			c.Close()
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

// registerWarp 首次使用注册 WARP 设备 (免邮箱，与安卓版同法: register -n + stdin y)
// v0.3.1 桌面版从没注册过，usque socks 无账号起不来，是免费直连不通的主因之一。
func (k *Kernel) registerWarp(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, k.path("usque"), "register", "-n", "laobing-homeip")
	cmd.Dir = stateDir() // 设备密钥存 AppData，不依赖解压目录可写
	os.MkdirAll(cmd.Dir, 0o700)
	hideWindow(cmd)
	cmd.Stdin = strings.NewReader("y\n")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Start()
	if err == nil {
		k.mu.Lock()
		if k.extraPIDs == nil {
			k.extraPIDs = map[int]bool{}
		}
		k.extraPIDs[cmd.Process.Pid] = true
		k.mu.Unlock()
		err = cmd.Wait()
		k.mu.Lock()
		delete(k.extraPIDs, cmd.Process.Pid)
		k.mu.Unlock()
	}
	out := buf.Bytes()
	if _, serr := os.Stat(filepath.Join(stateDir(), "config.json")); serr != nil {
		tail := string(out)
		if len(tail) > 300 {
			tail = tail[len(tail)-300:]
		}
		return fmt.Errorf("WARP设备注册失败：%v %s", err, tail)
	}
	return nil
}

// StartWarp 与安卓已通口径对齐：注册设备 -> MASQUE-H2 (TCP443, engage SNI)
// -> 经 socks 探活 trace warp=on 才算通 (只看端口监听会假就绪)。
// 旧设备探活全败时注销重注册一次 (安卓 v0.5.1 教训)。
func (k *Kernel) StartWarp(ctx context.Context, logf func(string, ...any)) error {
	if k.warpReusable() {
		// 切换复用：WARP 已探活通且进程活着，不重启不重探全套
		logf("WARP 前置复用已通的（本地口 %d），不重启", k.WarpPort())
		return nil
	}
	if _, err := os.Stat(k.path("usque")); err != nil {
		return fmt.Errorf("usque 内核未就位")
	}
	cfg := filepath.Join(stateDir(), "config.json")
	_, cfgErr := os.Stat(cfg)
	reused := cfgErr == nil
	if !reused {
		logf("第一次用，先免邮箱注册 WARP 设备（最多等40秒）…")
		if err := k.registerWarp(ctx); err != nil {
			return err
		}
	}
	err := k.startWarpSocks(ctx, logf)
	if err == nil {
		return nil
	}
	if !reused {
		return err
	}
	// 旧设备密钥/钉扎可能过期：删配置重注册再试一次 (时间不够就别重试，防无限等)
	if ctx.Err() != nil {
		return err
	}
	logf("旧 WARP 设备探活不通，注销重注册再试一次…")
	k.stop("usque")
	os.Remove(cfg)
	if rerr := k.registerWarp(ctx); rerr != nil {
		return rerr
	}
	return k.startWarpSocks(ctx, logf)
}

func (k *Kernel) startWarpSocks(ctx context.Context, logf func(string, ...any)) error {
	// --http2: 默认 H3/QUIC 在很多网络被限，安卓实测 H2 engage SNI 通
	// --no-tunnel-ipv6 + IPv4 DNS: 防双栈探活误杀 (安卓 v0.5.3)
	k.stop("usque")
	k.mu.Lock()
	k.warpPort = freePort() // 动态端口: 上次残留 usque 占着 10808 也不撞 (v0.3.4 真机)
	warpPort := k.warpPort
	k.mu.Unlock()
	logf("启动 WARP 前置（MASQUE-H2），等它连上 Cloudflare…")
	if err := k.start("usque", "socks", "-b", "127.0.0.1", "-p", strconv.Itoa(warpPort),
		"--http2", "--sni-address", "engage.cloudflareclient.com",
		"--no-tunnel-ipv6", "--always-reconnect", "-k", "10s",
		"-d", "9.9.9.9", "-d", "149.112.112.112"); err != nil {
		return err
	}
	if !waitPortCtx(ctx, warpPort, 10*time.Second) {
		// 动态口还起不来多半进程已退 (bind 冲突日志在 logTail 里)
		return fmt.Errorf("WARP前置没起来：%s", k.logTail("usque"))
	}
	// 探活：经 socks 回读 trace，warp=on/plus 才算真通
	logf("WARP 本地口已开，探活出口是不是真 warp=on（最多15秒）…")
	deadline := time.Now().Add(15 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			k.stop("usque")
			return ctx.Err()
		}
		if k.exited("usque") {
			return fmt.Errorf("WARP前置进程退出：%s", k.logTail("usque"))
		}
		trace, err := probeViaSocks(warpPort)
		if err == nil && (trace["warp"] == "on" || trace["warp"] == "plus") {
			k.mu.Lock()
			k.warpVerified = true
			k.mu.Unlock()
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("warp=%s", trace["warp"])
		}
		select {
		case <-ctx.Done():
			k.stop("usque")
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	k.stop("usque")
	return fmt.Errorf("WARP前置探活不通：%v；日志：%s", lastErr, k.logTail("usque"))
}

// StartMihomo 起 mihomo 前先过端口闸门 (v0.6.11)：清跨目录残留、
// 确认端口释放、属主 PID 闸门防假连接。v0.6.13 端口避让：
// 首选口被 Clash 等异物占时自动改用备选口（见 ports.go），选口后
// bind 竞态失败换下一个备选重试一次并明说，不靠别人的端口验活。
func (k *Kernel) StartMihomo(ctx context.Context, yaml string, logf func(string, ...any)) error {
	if _, err := os.Stat(k.path("mihomo")); err != nil {
		return fmt.Errorf("mihomo 内核未就位")
	}
	k.stopProcess("mihomo") // 上一候选的在管 mihomo 先停，闸门只面对残留/异物
	exclude := map[int]bool{}
	for attempt := 0; attempt < 2; attempt++ {
		ports, err := k.chooseMihomoPorts(ctx, logf, exclude)
		if err != nil {
			return err
		}
		cfg := filepath.Join(k.dir, "config.yaml")
		if err := os.WriteFile(cfg, []byte(rewriteMihomoPorts(yaml, ports)), 0o600); err != nil {
			return err
		}
		if err := k.start("mihomo", "-d", k.dir, "-f", cfg); err != nil {
			return err
		}
		k.mu.Lock()
		ourPID := 0
		if c := k.procs["mihomo"]; c != nil && c.Process != nil {
			ourPID = c.Process.Pid
		}
		k.mu.Unlock()

		bindFailed := false
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) && !bindFailed {
			if ctx.Err() != nil {
				k.stopProcess("mihomo")
				return ctx.Err()
			}
			if mihomoBindErrorFor(k.logSegment("mihomo"), ports) {
				bindFailed = true
				break
			}
			if k.exited("mihomo") {
				return fmt.Errorf("mihomo 没起来（虚拟网卡模式需右键以管理员运行）：%s", k.logTail("mihomo"))
			}
			if portDialable(ports.Proxy) {
				owners, qerr := queryPortOwnersFor(ctx, []int{ports.Proxy})
				if qerr == nil && len(owners) > 0 {
					ours := false
					for _, o := range owners {
						if o.PID == ourPID {
							ours = true
						}
					}
					if !ours {
						k.stopProcess("mihomo")
						return fmt.Errorf("%d 端口在听的不是刚启动的内核（是 %s），已停下不报假通",
							ports.Proxy, describeOwner(owners[0]))
					}
					// 属主确认是自家新进程，再扫一遍 bind (控制口可能晚一步报)
					time.Sleep(400 * time.Millisecond)
					if mihomoBindErrorFor(k.logSegment("mihomo"), ports) {
						bindFailed = true
						break
					}
					k.setCurrentPorts(ports)
					return nil
				}
				// 属主查不到：等日志落定扫 bind，无 bind 才放行
				time.Sleep(600 * time.Millisecond)
				if mihomoBindErrorFor(k.logSegment("mihomo"), ports) {
					bindFailed = true
					break
				}
				if !k.exited("mihomo") {
					k.setCurrentPorts(ports)
					return nil
				}
			}
			select {
			case <-ctx.Done():
				k.stopProcess("mihomo")
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
		}
		k.stopProcess("mihomo")
		if bindFailed {
			if attempt == 0 {
				// 选口与启动之间被别的程序抢了口：排除本轮两口换备选重试
				exclude[ports.Proxy] = true
				exclude[ports.Control] = true
				if logf != nil {
					logf("⚠️ 刚选的 %d/%d 端口启动时被别的程序抢了（bind 失败），换备选端口重试一次，不靠别人的端口验活",
						ports.Proxy, ports.Control)
				}
				continue
			}
			return fmt.Errorf("mihomo 端口被占没起来（%d/%d bind 失败，换备选重试仍被抢），已停下不靠别人的端口验活：%s",
				ports.Proxy, ports.Control, k.logTail("mihomo"))
		}
		return fmt.Errorf("mihomo 没起来（虚拟网卡模式需右键以管理员运行）：%s", k.logTail("mihomo"))
	}
	return fmt.Errorf("mihomo 没起来：%s", k.logTail("mihomo"))
}

// buildOpenVPNConfig 生成免费节点配置。
//
// v0.4.0 起 WARP 阶段不用 openvpn 的 socks-proxy，改安卓已证的本地
// 转发器法：remote 改指 127.0.0.1 转发口，转发器经 usque socks 连节点。
// 原因 (v0.3.9 真机 + 桌面同版本 2.6.12 实测)：socks-proxy 写顶部/尾部/
// 命令行在 Linux 版都生效 (Attempting 显示 127.0.0.1 代理口、socks 收到
// CONNECT)，但 Windows 真机 WARP 阶段日志仍直连节点 IP，且 openvpn 的
// socks CONNECT 用域名形式 (atyp=3 装 IP 字符串)，失败原因在日志里看不见。
// 转发器法把这一段收回自己手里：CONNECT 用 IP 形式、成败逐条打进
// openvpn 日志，Attempting 显示 127.0.0.1 转发口即证明没直连。
// 节点自带的 socks/http-proxy 与我们要覆盖的重试/MTU/proto 先剥掉防冲突；
// 已移除的 socks-proxy-retry 不再写 (只刷 DEPRECATED 警告，混淆判读)。
func buildOpenVPNConfig(ovpnConfig string, warpFront bool, fwdPort int) (string, error) {
	return buildOpenVPNConfigMode(ovpnConfig, warpFront, fwdPort, false, true)
}

// buildOpenVPNConfigMode global=true 全局 (def1 整机走隧道);
// global=false 系统代理模式 (v0.6.3，用户定版免费不要默认全局):
// 隧道只建网卡不接管路由，流量由 mihomo 系统代理口经
// interface-name 绑这块网卡出去，不读系统代理的软件走本机宽带。
func buildOpenVPNConfigMode(ovpnConfig string, warpFront bool, fwdPort int, dnsPreset, global bool) (string, error) {
	return buildOpenVPNConfigDNSMode(ovpnConfig, warpFront, fwdPort, dnsPreset, global)
}

// dnsPreset=true 表示专用网卡 DNS 已预置 8.8.8.8/1.1.1.1 (v0.4.7)，
// 节点推送的 dhcp-option DNS/WINS 可忽略，省 NETSH 删/设/加 DNS
// 三步约 7 秒；未预置时不忽略，宁慢勿 DNS 泄漏/无 DNS。
func buildOpenVPNConfigDNS(ovpnConfig string, warpFront bool, fwdPort int, dnsPreset bool) (string, error) {
	return buildOpenVPNConfigDNSMode(ovpnConfig, warpFront, fwdPort, dnsPreset, true)
}

func buildOpenVPNConfigDNSMode(ovpnConfig string, warpFront bool, fwdPort int, dnsPreset, global bool) (string, error) {
	if warpFront && (fwdPort <= 0 || fwdPort > 65535) {
		return "", fmt.Errorf("WARP转发口未就绪（%d），不启动免费节点", fwdPort)
	}
	strip := map[string]bool{
		"socks-proxy": true, "socks-proxy-retry": true, "http-proxy": true,
		"http-proxy-option": true, "http-proxy-retry": true,
		"auth-nocache": true, "connect-retry": true, "connect-retry-max": true,
		"resolv-retry": true, "tun-mtu": true, "mssfix": true,
		// 网卡选择归我们管 (专用适配器 --dev-node)，节点自带的不留；
		// auth-retry 由我们写 none，认证失败立刻判死换台不原地重试
		"dev-node": true, "windows-driver": true, "auth-retry": true,
		// block-outside-dns 要装 WFP 过滤、register-dns 要 flush/register，
		// 在慢机器上各拖十几秒且与连通无关，一律关 (v0.4.5)；ip-win32
		// 归默认 (wintun 无 iserv 时走 netsh，节点自带不留)
		"block-outside-dns": true, "register-dns": true, "ip-win32": true,
		// redirect-gateway 归我们手动 def1 (v0.4.6)：服务端推的
		// redirect-gateway def1 会让 openvpn 给 remote 加经物理网关的
		// 主机路由保活，WARP 阶段 remote 是 127.0.0.1 本地转发口，
		// 这条 route ADD 127.0.0.1 via 网关 把回环打坏，Initialization
		// 后立刻 WSAECONNABORTED 刷屏重启 (v0.4.5 真机)。节点自带的
		// redirect-gateway 一并剥掉，推送的靠 pull-filter 忽略
		"redirect-gateway": true,
		// 节点自带裸 auth-user-pass (无凭据，要交互输入) 剥掉，
		// 凭据由我们内联写 vpn/vpn (VPNGate 通用口令，安卓同口径)
		"auth-user-pass": true,
		// proto 由我们统一写：节点写 proto tcp / tcp-client / udp 都不留
		"proto": true,
		// 加密/认证对齐安卓极简口径 (v0.6.20-beta 韩国台)：安卓
		// 只取节点 ca/cert/key，cipher/data-ciphers/auth 一律强制
		// AES-128-CBC/SHA1，节点自带指令全丢。Windows 旧版保留
		// 节点指令，个别台指令组合与 openvpn 2.6 冲突即连不上
		// 而安卓能连。comp-lzo/ping 同理统一由我们写
		"cipher": true, "data-ciphers": true, "data-ciphers-fallback": true,
		"auth": true, "comp-lzo": true, "compress": true,
		"ping": true, "ping-restart": true, "ping-exit": true,
		"verb": true, "nobind": true, "persist-key": true, "persist-tun": true,
	}
	var body []string
	inInline := false
	remoteSeen := false
	remoteHost := ""
	for _, line := range strings.Split(strings.ReplaceAll(ovpnConfig, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "<") && !strings.HasPrefix(t, "</") {
			inInline = true
		}
		if !inInline && t != "" && !strings.HasPrefix(t, "#") && !strings.HasPrefix(t, ";") {
			if f := strings.Fields(t); len(f) > 0 && strip[f[0]] {
				continue
			} else if len(f) >= 2 && f[0] == "route" && isLoopbackRouteDest(f[1]) {
				// 节点自带指向回环的路由同样会打坏本地转发，剥掉 (v0.4.6)
				continue
			} else if len(f) >= 2 && f[0] == "remote" {
				remoteSeen = true
				if remoteHost == "" {
					remoteHost = f[1]
				}
				if warpFront {
					// remote 改指本地转发器，节点地址由转发器经 WARP 连；
					// 第4参数协议覆盖一并去掉，口径只认 proto tcp-client
					line = fmt.Sprintf("remote 127.0.0.1 %d", fwdPort)
				} else if len(f) > 3 {
					line = strings.Join(f[:3], " ")
				}
			}
		}
		body = append(body, line)
		if strings.HasPrefix(t, "</") {
			inInline = false
		}
	}
	if warpFront && !remoteSeen {
		return "", fmt.Errorf("节点配置没有 remote，无法经 WARP 转发")
	}
	// 覆盖节点配置的无限重试 (resolv-retry infinite)：死节点快速判死换台。
	// connect-retry-max 2：转发器连不上时 openvpn 内部最多重试一轮，
	// 不无限重启把 20 秒判死窗口耗在同一台上。
	var head strings.Builder
	head.WriteString("proto tcp-client\ncipher AES-128-CBC\ndata-ciphers AES-128-CBC\nauth SHA1\nping 3\nping-restart 45\nauth-nocache\nauth-retry none\nconnect-retry 2 1\nconnect-retry-max 2\nresolv-retry 0\n")
	// 服务端推送的 block-outside-dns/register-dns 同样忽略 (慢且非必需)。
	head.WriteString("pull-filter ignore \"block-outside-dns\"\npull-filter ignore \"register-dns\"\n")
	if dnsPreset {
		// 网卡 DNS 已预置 (连接前并行预备阶段 netsh 设好并落标记)，
		// 忽略推送的 DNS/WINS，openvpn 不再跑删/设/加 DNS 三步
		// NETSH (真机约 7 秒)；查询经隧道到预置 DNS，不泄漏 (v0.4.7)
		head.WriteString("pull-filter ignore \"dhcp-option DNS\"\npull-filter ignore \"dhcp-option WINS\"\n")
	}
	// 路由不延迟：默认 route-delay 为 DHCP 场景留 5 秒，wintun+netsh
	// 设址后立刻加路由即可
	head.WriteString("route-delay 0\n")
	// 忽略服务端推送的 redirect-gateway，改手动 def1 两条 /1 路由
	// (v0.4.6)：效果同 redirect-gateway def1 整机走隧道，但 openvpn
	// 不再自动给 remote 加主机路由——WARP 阶段 remote 是 127.0.0.1
	// 转发口，那条经物理网关的 127.0.0.1 路由会打坏回环、隧道
	// Initialization 后立刻 WSAECONNABORTED。转发器/usque 的本地
	// 回环流量不进 TUN；usque 到 CF 端点靠下面 net_gateway 排除
	head.WriteString("pull-filter ignore \"redirect-gateway\"\n")
	if global {
		head.WriteString("route 0.0.0.0 128.0.0.0 vpn_gateway\n")
		head.WriteString("route 128.0.0.0 128.0.0.0 vpn_gateway\n")
	} else {
		// 系统代理模式：不拉节点推送的任何路由、不加 def1，
		// 整机默认路由不动 (v0.6.3)
		head.WriteString("route-nopull\n")
	}
	// VPNGate 通用账号密码 vpn/vpn 内联写入 (v0.4.4)：旧版只留节点
	// 裸 auth-user-pass，隐藏窗口无处输凭据，节点直接 AUTH_FAILED；
	// 安卓 OvpnService 一直是 setUsername/Password("vpn") 才通的
	head.WriteString("<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>\n")
	if warpFront {
		// 安卓链式口径: tun-mtu 1200/mssfix 1160 (H2 connect-ip 净荷面更窄)
		head.WriteString("tun-mtu 1200\nmssfix 1160\n")
		// WARP 端点走原网关，防 OpenVPN 全局路由把 usque 自己的连接
		// 绕进隧道形成环路 (安卓靠排除自家包名，Windows 靠路由排除)
		if global {
			head.WriteString("route 162.159.192.0 255.255.252.0 net_gateway\n")
			head.WriteString("route 188.114.96.0 255.255.254.0 net_gateway\n")
		}
	} else {
		head.WriteString("tun-mtu 1400\nmssfix 1360\n")
		// 直连阶段 remote 是节点公网 IP：手动 def1 不再自动加 remote
		// 主机路由，必须自己加经原网关的 /32，否则连节点的流量进
		// 隧道形成环路。remote 是域名时 openvpn 解析后无从预加，
		// 靠节点配置多为 IP (VPNGate 清单即 IP)
		if global {
			if ip := net.ParseIP(remoteHost); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
				head.WriteString(fmt.Sprintf("route %s 255.255.255.255 net_gateway\n", remoteHost))
			}
		}
	}
	return head.String() + strings.Join(body, "\n"), nil
}

// parseTunnelIfconfig 从 openvpn 日志段解析隧道本端/对端 IP。
// PUSH_REPLY 形态: ifconfig 10.239.85.169 10.239.85.170 (本端 对端)。
// 系统代理模式 (v0.6.4) 要拿对端当隧道网关加高 metric 默认路由:
// route-nopull 后网卡只有 /30 直连路由，mihomo interface-name 绑
// 网卡拨公网 IP 时该网卡上无路由可选，CONNECT 被关 (真机 EOF)。
func parseTunnelIfconfig(segment string) (string, string) {
	local, peer := "", ""
	for _, line := range strings.Split(segment, "\n") {
		if i := strings.Index(line, "ifconfig "); i >= 0 {
			f := strings.FieldsFunc(line[i+len("ifconfig "):], func(r rune) bool {
				return r == ' ' || r == ',' || r == '\t'
			})
			if len(f) >= 2 && net.ParseIP(f[0]) != nil && net.ParseIP(f[1]) != nil {
				local, peer = f[0], f[1] // 取最后一次 PUSH_REPLY
			}
		}
	}
	return local, peer
}

// TunnelPeer 免费隧道对端网关 IP (StartOpenVPN 成功后有效)
func (k *Kernel) TunnelPeer() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.tunPeer
}

// isLoopbackRouteDest route 目标是否回环段 (127.0.0.0/8)：这类路由
// 无论经哪个网关都会打坏 openvpn↔转发器/usque 的本地回环 (v0.4.6)
func isLoopbackRouteDest(dest string) bool {
	ip := net.ParseIP(dest)
	return ip != nil && ip.IsLoopback()
}

// ovpnRemoteTarget 取节点配置 remote 的主机:端口 (转发器要连的目标)
func ovpnRemoteTarget(ovpnConfig string) (string, int) {
	inInline := false
	for _, line := range strings.Split(strings.ReplaceAll(ovpnConfig, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "<") && !strings.HasPrefix(t, "</") {
			inInline = true
		}
		if !inInline {
			if f := strings.Fields(t); len(f) >= 2 && f[0] == "remote" {
				port := 443
				if len(f) >= 3 {
					if n, err := strconv.Atoi(f[2]); err == nil {
						port = n
					}
				}
				return f[1], port
			}
		}
		if strings.HasPrefix(t, "</") {
			inInline = false
		}
	}
	return "", 0
}

// dialViaSocks5 经本地 usque socks 连目标。IP 目标用 atyp=1 形式
// (openvpn 自带 socks 用域名形式装 IP 字符串，usque/WARP 侧可能拒，
// 这是改转发器法要避开的一点)。超时 8 秒，死目标快速判死换台。
func dialViaSocks5(socksPort int, host string, port int) (net.Conn, error) {
	return dialViaSocks5Timeout(socksPort, host, port, 8*time.Second)
}

func dialViaSocks5Timeout(socksPort int, host string, port int, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort))
	if err != nil {
		return nil, fmt.Errorf("连本地WARP口失败: %w", err)
	}
	raw.SetDeadline(time.Now().Add(timeout))
	fail := func(err error) (net.Conn, error) { raw.Close(); return nil, err }
	if _, err := raw.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	buf := make([]byte, 512)
	if _, err := io.ReadFull(raw, buf[:2]); err != nil || buf[0] != 5 || buf[1] != 0 {
		return fail(fmt.Errorf("WARP socks握手失败"))
	}
	var req []byte
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append([]byte{5, 1, 0, 1}, ip.To4()...)
	} else {
		req = append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := raw.Write(req); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(raw, buf[:4]); err != nil {
		return fail(fmt.Errorf("WARP连节点无回复: %w", err))
	}
	if buf[1] != 0 {
		return fail(fmt.Errorf("WARP连节点被拒 rep=%d", buf[1]))
	}
	var skip int
	switch buf[3] {
	case 1:
		skip = 4
	case 3:
		if _, err := io.ReadFull(raw, buf[:1]); err != nil {
			return fail(err)
		}
		skip = int(buf[0])
	case 4:
		skip = 16
	}
	if _, err := io.ReadFull(raw, buf[:skip+2]); err != nil {
		return fail(err)
	}
	raw.SetDeadline(time.Time{})
	return raw, nil
}

// startForwarder 本地 TCP 转发器 (安卓 Forwarder 同法)：openvpn 连
// 127.0.0.1 转发口，转发器经 usque socks 连节点并双向透传。
// 每条连接成败打进 openvpn.log，WARP 段到底通没通一眼可见。
func (k *Kernel) startForwarder(socksPort int, host string, port int) (int, error) {
	k.stopForwarder()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	fwdPort := ln.Addr().(*net.TCPAddr).Port
	k.mu.Lock()
	k.fwdGen++
	gen := k.fwdGen
	k.fwdLn, k.fwdPort = ln, fwdPort
	k.mu.Unlock()
	// 换台后上一台的迟到拨号结果标明「上一台」，不混进这一台判读
	tag := func() string {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.fwdGen != gen {
			return "[转发器·上一台迟到]"
		}
		return "[转发器]"
	}
	k.appendLog("openvpn", fmt.Sprintf("[转发器] 已监听 127.0.0.1:%d，等 openvpn 连进来，再经 WARP 连 %s:%d", fwdPort, host, port))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // 监听已关 (停连接/换台)
			}
			k.appendLog("openvpn", fmt.Sprintf("%s 收到 openvpn 连接，正在经 WARP 连 %s:%d…", tag(), host, port))
			go func(c net.Conn) {
				defer c.Close()
				up, err := dialViaSocks5(socksPort, host, port)
				if err != nil {
					k.appendLog("openvpn", fmt.Sprintf("%s 经WARP连 %s:%d 失败: %v", tag(), host, port, err))
					return
				}
				defer up.Close()
				k.appendLog("openvpn", fmt.Sprintf("%s 经WARP连 %s:%d 成功，透传中", tag(), host, port))
				done := make(chan struct{}, 2)
				go func() { io.Copy(up, c); done <- struct{}{} }()
				go func() { io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return fwdPort, nil
}

func (k *Kernel) stopForwarder() {
	k.mu.Lock()
	ln := k.fwdLn
	k.fwdLn, k.fwdPort = nil, 0
	k.fwdGen++ // 在途拨号的迟到日志从此标「上一台」
	k.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
}

// appendLog 往内核日志文件追加一行 (转发器日志与 openvpn 同屏判读)
func (k *Kernel) appendLog(name, line string) {
	if strings.Contains(line, "[转发器]") {
		k.mu.Lock()
		k.fwdLogs = append(k.fwdLogs, time.Now().Format("15:04:05")+" "+line)
		if len(k.fwdLogs) > 200 {
			k.fwdLogs = k.fwdLogs[len(k.fwdLogs)-200:]
		}
		k.mu.Unlock()
	}
	if f, err := os.OpenFile(filepath.Join(k.dir, name+".log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		fmt.Fprintf(f, "%s %s\n", time.Now().Format("15:04:05"), line)
		f.Close()
	}
}

// 免费直连：OpenVPN 客户端连 VPNGate 节点（TCP，经 WARP socks 前置可选），
// 本地开 socks 10809 给 mihomo 当出口。需管理员（wintun）。
// label 阶段标签 (如「阶段1/2·WARP前置 第2/5台 JP 1.2.3.4」) 写进日志
// 分隔行：翻日志时每台属于哪个阶段一目了然，直连阶段的 Attempting
// 直连节点 IP 不再被误读成 WARP 阶段没生效 (v0.4.0 真机)。
// StartOpenVPN 返回实际用的专用网卡名 (系统代理模式 mihomo
// interface-name 要绑它)。global=false 不接管整机路由。
func (k *Kernel) StartOpenVPN(ctx context.Context, ovpnConfig string, warpFront, global, patient bool, label string) (string, error) {
	if _, err := os.Stat(k.path("openvpn")); err != nil {
		return "", fmt.Errorf("openvpn 内核未就位")
	}
	// 依赖 DLL 预检：文件名必须连字符 (libssl-3-x64.dll)，下划线版加载即退出且日志为空 (v0.3.5 真机)
	for _, dll := range []string{"libssl-3-x64.dll", "libcrypto-3-x64.dll", "libpkcs11-helper-1.dll", "wintun.dll"} {
		if _, err := os.Stat(filepath.Join(k.dir, dll)); err != nil {
			return "", fmt.Errorf("openvpn 缺少 %s，请重新解压完整包", dll)
		}
	}
	cfg := filepath.Join(k.dir, "free.ovpn")
	// WARP 阶段先起本地转发器，remote 改指转发口 (v0.4.0 转发器法)；
	// 转发器随 openvpn 一起停 (stop 钩子)，连上后数据面也走它不能提前关
	nodeHost, nodePort := ovpnRemoteTarget(ovpnConfig)
	fwdPort := 0
	if warpFront {
		k.mu.Lock()
		wp := k.warpPort
		k.mu.Unlock()
		if wp <= 0 {
			return "", fmt.Errorf("WARP前置端口未就绪，不启动免费节点")
		}
		if nodeHost == "" {
			return "", fmt.Errorf("节点配置没有 remote，无法经 WARP 转发")
		}
		fp, ferr := k.startForwarder(wp, nodeHost, nodePort)
		if ferr != nil {
			return "", fmt.Errorf("本地转发器起不来: %w", ferr)
		}
		fwdPort = fp
	} else {
		k.stopForwarder()
	}
	built, err := buildOpenVPNConfigDNSMode(ovpnConfig, warpFront, fwdPort,
		k.adapterDNSPresetDone(dedicatedAdapterName(1)), global)
	if err != nil {
		return "", err
	}
	if warpFront {
		k.appendLog("openvpn", fmt.Sprintf("===== %s：openvpn 应先连本地转发口 127.0.0.1:%d，再经 WARP 连节点 %s:%d =====",
			label, fwdPort, nodeHost, nodePort))
	} else {
		k.appendLog("openvpn", fmt.Sprintf("===== %s：直连阶段，openvpn 直连节点 %s:%d 是正常的（无 WARP 前置） =====",
			label, nodeHost, nodePort))
	}
	if err := os.WriteFile(cfg, []byte(built), 0o600); err != nil {
		return "", err
	}
	// 专用 wintun 适配器 (v0.4.3)：不带 --dev-node 时 openvpn 只能捡
	// 系统现成的 wintun 网卡，被别的 VPN/mihomo TUN 占用就死在
	// open_tun (v0.4.2 真机 PUSH_REPLY 都收到了、5 台全死在这)。
	// 用 tapctl 建只归本程序的适配器并 --dev-node 指定；这块仍被
	// 占死就换下一块 (LaobingHomeIP2/3) 同台重试，不整台放弃。
	rebuilt := map[int]bool{}
	for adapterTry := 1; ; {
		err := k.startOpenVPNOnce(ctx, cfg, warpFront, patient, nodeHost, fwdPort, adapterTry)
		if err == nil {
			local, peer := parseTunnelIfconfig(k.logSegment("openvpn"))
			k.mu.Lock()
			k.tunLocal, k.tunPeer = local, peer
			k.mu.Unlock()
			return dedicatedAdapterName(adapterTry), nil
		}
		seg := k.logSegment("openvpn")
		// v0.6.2 自愈：网卡 not found = 缓存命中但网卡已没，清缓存
		// 重建同一块、同台重试一次，不换台不换块
		if isAdapterNotFoundError(seg) && !rebuilt[adapterTry] && ctx.Err() == nil && !k.tapctlMissing() {
			rebuilt[adapterTry] = true
			k.adapterCacheInvalidate(dedicatedAdapterName(adapterTry))
			k.appendLog("openvpn", fmt.Sprintf("[网卡] 专用网卡 %s 已不存在，清缓存重建后同台重试…",
				dedicatedAdapterName(adapterTry)))
			k.stopProcess("openvpn")
			time.Sleep(time.Second)
			continue
		}
		if adapterTry >= 3 || !isWintunInUseError(seg) || ctx.Err() != nil ||
			k.tapctlMissing() {
			return "", err
		}
		k.adapterCacheInvalidate(dedicatedAdapterName(adapterTry))
		k.appendLog("openvpn", fmt.Sprintf("[网卡] 专用网卡 %s 被占用/禁用，换 %s 同台重试…",
			dedicatedAdapterName(adapterTry), dedicatedAdapterName(adapterTry+1)))
		k.stopProcess("openvpn") // 只停进程，转发器数据面保留给重试
		time.Sleep(time.Second)
		adapterTry++
	}
}

// startOpenVPNOnce 用第 adapterTry 块专用适配器起一次 openvpn 并等隧道
func (k *Kernel) startOpenVPNOnce(ctx context.Context, cfg string, warpFront, patient bool, nodeHost string, fwdPort, adapterTry int) error {
	adapter, aerr := k.ensureDedicatedAdapter(ctx, adapterTry)
	// 全局 TUN（wintun，需管理员）：拉取节点路由，整机走当前节点出口（任意节点都可全局，不只家宽）
	args := []string{"--config", cfg, "--windows-driver", "wintun", "--disable-dco", "--verb", "3", "--mute", "20"}
	if aerr == nil && adapter != "" {
		args = append(args, "--dev-node", adapter)
		k.appendLog("openvpn", fmt.Sprintf("[网卡] 用专用虚拟网卡 %s 连这一台", adapter))
	} else {
		// 建不了专用网卡也先试旧路子 (捡系统现成的)，失败原因日志里明说
		k.appendLog("openvpn", fmt.Sprintf("[网卡] ⚠️ %v，退回系统现成网卡试", aerr))
	}
	if err := k.start("openvpn", args...); err != nil {
		return err
	}
	// 等日志出现 Initialization Sequence Completed；进程死了立刻判。
	// 只看本次启动的日志段 (追加日志，上一台的成功行不能误判这一台)
	remoteIP := nodeHost // 节点原地址，判直连绕过用 (built 里 remote 已改指转发口)
	// 进度式超时 (对齐安卓)：8 秒无新进展换台，不等满；单台硬上限 35 秒。
	// v0.4.5 真机第4台已 PUSH_REPLY+opened，NETSH 设址/删DNS/设DNS
	// 每步 10-14 秒，35 秒硬上限在设 DNS 途中把已通的隧道杀了。opened
	// 后是纯本地设网卡阶段：每条 NETSH 都算进展、无进展窗放宽 45 秒、
	// 单台上限放宽 120 秒，等它走到 Initialization。
	// 进展按阶段里程碑算，PUSH_REQUEST 重发这类原地打转不算进展。
	started := time.Now()
	lastProgress := started
	bestSig := ""
	for time.Since(started) < ovpnHardCap(k.logSegment("openvpn")) {
		if ctx.Err() != nil {
			k.stop("openvpn")
			return ctx.Err()
		}
		s := k.logSegment("openvpn")
		if warpFront && openvpnSocksBypassed(s, remoteIP, fwdPort) {
			// WARP 阶段日志却直连节点 IP = remote 没改指转发口，
			// 立刻判死并明说，不等满 20 秒、不让直连冒充链式
			k.stop("openvpn")
			return fmt.Errorf("WARP前置没生效：openvpn 仍直连节点 %s（应先连本地转发口 127.0.0.1:%d），换一台：%s",
				remoteIP, fwdPort, k.logTail("openvpn"))
		}
		if strings.Contains(s, "Initialization Sequence Completed") {
			// Initialization 不等于数据面活 (v0.4.6)：v0.4.5 真机
			// Initialization 同一秒 WSAECONNABORTED 刷屏重启。等 3 秒
			// 稳定期，段内出现 abort/reset/restarting 立刻判死换台，
			// 不把假通交给出口探活慢慢耗；稳住才回成功，上层再
			// probeDirect 回读出口 IP 双确认
			if err := k.ovpnSettleAfterInit(ctx, warpFront); err != nil {
				return err
			}
			return nil
		}
		// 致命行立刻判死，不等 8 秒无进展：AUTH_FAILED 是节点拒认证
		// (auth-retry none 已防原地重试)，快速换台；wintun 被占由
		// 上层换专用网卡同台重试，错误里明说不是节点的问题
		if strings.Contains(s, "AUTH_FAILED") {
			return fmt.Errorf("节点认证失败（AUTH_FAILED），快速换一台%s", fwdNote(warpFront, s))
		}
		if isAdapterNotFoundError(s) {
			return fmt.Errorf("专用虚拟网卡已不存在（缓存过期），清缓存重建同台重试%s", fwdNote(warpFront, s))
		}
		if isWintunInUseError(s) {
			return fmt.Errorf("虚拟网卡被占用/禁用（不是节点问题），换专用网卡重试%s", fwdNote(warpFront, s))
		}
		if strings.Contains(s, "TLS Error") ||
			strings.Contains(s, "Options error") || strings.Contains(s, "Exiting due to fatal error") {
			return fmt.Errorf("免费节点连不上，换一台%s", fwdNote(warpFront, s))
		}
		if sig := ovpnProgressSignature(s); sig != bestSig {
			bestSig, lastProgress = sig, time.Now()
		} else if w := ovpnNoProgressWindowFor(s, patient); time.Since(lastProgress) > w {
			k.stop("openvpn")
			return fmt.Errorf("%s%s", ovpnStuckReason(s, w), fwdNote(warpFront, s))
		}
		if k.exited("openvpn") {
			return fmt.Errorf("免费节点进程退出（虚拟网卡需管理员运行），换一台%s", fwdNote(warpFront, s))
		}
		select {
		case <-ctx.Done():
			k.stop("openvpn")
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	k.stop("openvpn")
	return fmt.Errorf("免费节点超时没连上，换一台%s", fwdNote(warpFront, k.logSegment("openvpn")))
}

// ovpnSettleAfterInit Initialization 后 3 秒稳定判活：只看
// Initialization 之后的新增日志，出现 WSAECONNABORTED/Connection
// reset/restarting 或进程退出即数据面已断，判死换台 (v0.4.6)
func (k *Kernel) ovpnSettleAfterInit(ctx context.Context, warpFront bool) error {
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			k.stop("openvpn")
			return ctx.Err()
		}
		s := k.logSegment("openvpn")
		if tail := ovpnAfterInit(s); ovpnDataPlaneDead(tail) {
			k.stop("openvpn")
			return fmt.Errorf("隧道起来但数据面立刻断了（Initialization 后连接被中止/重启），换一台%s",
				fwdNote(warpFront, s))
		}
		if k.exited("openvpn") {
			return fmt.Errorf("隧道起来后进程退出，换一台%s", fwdNote(warpFront, s))
		}
		select {
		case <-ctx.Done():
			k.stop("openvpn")
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return nil
}

// ovpnAfterInit 取最后一次 Initialization 之后的日志段
func ovpnAfterInit(s string) string {
	const mark = "Initialization Sequence Completed"
	if i := strings.LastIndex(s, mark); i >= 0 {
		return s[i+len(mark):]
	}
	return ""
}

func ovpnDataPlaneDead(tail string) bool {
	return strings.Contains(tail, "WSAECONNABORTED") ||
		strings.Contains(tail, "Connection reset, restarting") ||
		strings.Contains(tail, "SIGUSR1[soft,connection-reset]") ||
		// v0.4.8 真机：直连台 Initialization 后数据面死，10 秒后
		// Inactivity timeout ping-restart——这也是死讯，别等探活耗满
		strings.Contains(tail, "Inactivity timeout") ||
		strings.Contains(tail, "SIGUSR1[soft,ping-restart]")
}

// probeExitFast 数据面验活 (v0.4.8)：出口探活与 openvpn 日志死讯
// 并行。旧版只等 probeDirect 两轮 (最长约 13 秒)，init 后数据面
// 已死的台也要耗满才换；现在日志一出 ping-restart/abort 立刻判死。
func (k *Kernel) probeExitFast(ctx context.Context) (map[string]string, error) {
	type res struct {
		out map[string]string
		err error
	}
	ch := make(chan res, 1)
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		out, err := probeDirect(pctx)
		ch <- res{out, err}
	}()
	for {
		select {
		case r := <-ch:
			return r.out, r.err
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(400 * time.Millisecond):
			if tail := ovpnAfterInit(k.logSegment("openvpn")); ovpnDataPlaneDead(tail) {
				return nil, fmt.Errorf("隧道起来但数据面已断（Initialization 后 ping-restart/连接中止）")
			}
			if k.exited("openvpn") {
				return nil, fmt.Errorf("隧道起来后 openvpn 进程退出")
			}
		}
	}
}

// ovpnProgressRank 隧道建立里程碑等级 (进度式超时判据)
func ovpnProgressRank(s string) int {
	rank := 0
	for i, m := range []string{
		"Attempting to establish TCP connection",
		"[转发器] 收到 openvpn 连接",
		"[转发器] 经WARP连",
		"TCP connection established",
		"TLS: Initial packet",
		"VERIFY OK",
		"Peer Connection Initiated",
		"PUSH_REPLY",
		"wintun device [",
		"NETSH:",
		"Initialization Sequence Completed",
	} {
		if strings.Contains(s, m) && i+1 > rank {
			rank = i + 1
		}
	}
	// 转发器成功透传比单纯拨号更靠后
	if strings.Contains(s, "成功，透传中") && rank < 4 {
		rank = 4
	}
	return rank
}

// ovpnProgressSignature 进展签名：里程碑等级 + NETSH/路由条数。
// opened 后 NETSH 每步 10-14 秒且等级不变，只看等级会误判无进展，
// 每多一条 NETSH/路由行都算新进展 (v0.4.5)。
func ovpnProgressSignature(s string) string {
	return fmt.Sprintf("%d/%d/%d", ovpnProgressRank(s),
		strings.Count(s, "NETSH:"), strings.Count(s, "route addition")+
			strings.Count(s, "C:\\Windows\\system32\\route"))
}

func ovpnOpened(s string) bool {
	return strings.Contains(s, "wintun device [") && strings.Contains(s, "] opened")
}

// ovpnNoProgressWindow 无进展判死窗：opened 后本地 NETSH 每步可达
// 14 秒，放宽 45 秒；PUSH_REPLY 后等开网卡放宽 20 秒；此前 8 秒快换。
// ovpnStuckReason 无进展死因分层：TCP 都没建立=端口无回复（被拦/
// 节点没应答）；TCP 通了卡 TLS/PUSH=握手层；AUTH 另有专行判死。
func ovpnStuckReason(s string, w time.Duration) string {
	if !strings.Contains(s, "TCP connection established") {
		return fmt.Sprintf("TCP 连不上（%d秒无回复，节点端口可能被拦或没应答），换一台", int(w.Seconds()))
	}
	if !strings.Contains(s, "VERIFY OK") && !strings.Contains(s, "Peer Connection Initiated") {
		return fmt.Sprintf("TCP 通了但 TLS 握手%d秒无进展，换一台", int(w.Seconds()))
	}
	return fmt.Sprintf("免费节点%d秒无进展，换一台", int(w.Seconds()))
}

// ovpnNoProgressWindowFor 无进展判死窗：点选台直连也只给 8 秒
// (2026-12-30 16:46 真机：15 秒耐心窗两次等满白耗 32 秒，最后
// WARP 一次就通；直连殿后只试一次，TCP 无回复快速判死)。
// patient 参数保留签名兼容调用方，不再放宽。
func ovpnNoProgressWindowFor(s string, patient bool) time.Duration {
	_ = patient
	return ovpnNoProgressWindow(s)
}

func ovpnNoProgressWindow(s string) time.Duration {
	if ovpnOpened(s) {
		return 45 * time.Second
	}
	if strings.Contains(s, "PUSH_REPLY") {
		return 20 * time.Second
	}
	return 8 * time.Second
}

// ovpnHardCap 单台硬上限 (自启动起)：opened 后设址+DNS+路由全走
// netsh 慢路径，真机三步已耗约 27 秒且未完，放宽 120 秒；未 opened
// 的死节点仍 35 秒快换，不拖慢换台。
func ovpnHardCap(s string) time.Duration {
	if ovpnOpened(s) {
		return 120 * time.Second
	}
	if strings.Contains(s, "PUSH_REPLY") {
		return 60 * time.Second
	}
	return 35 * time.Second
}

// fwdNote 失败原因里带转发器最后记录：进度行里就能看到 WARP 段
// 卡在哪 (连本地口失败/被拒/无回复/根本没记录)，不靠翻内核日志尾巴。
func fwdNote(warpFront bool, segment string) string {
	if !warpFront {
		return ""
	}
	if l := lastForwarderLine(segment); l != "" {
		return "；转发器最后记录：" + l
	}
	return "；转发器无记录（openvpn 没连上本地转发口，或还没拨号）"
}

// ovpnRemoteHost 取配置里 remote 的主机 (节点 IP)，socks 生效检测用
func ovpnRemoteHost(cfg string) string {
	for _, line := range strings.Split(cfg, "\n") {
		if f := strings.Fields(strings.TrimSpace(line)); len(f) >= 2 && f[0] == "remote" {
			return f[1]
		}
	}
	return ""
}

// openvpnSocksBypassed WARP 阶段是否绕过转发器直连了节点：
// 经转发器时日志是 Attempting... [AF_INET]127.0.0.1:<fwdPort>，
// 直连则是节点 IP。出现直连行且没出现转发口行 = 没生效。
// 注意转发器自己的日志行含节点地址，不能拿它当直连证据，
// 只认 Attempting 行 (同版本 openvpn 桌面实测的日志形态)。
func openvpnSocksBypassed(segment, remoteIP string, fwdPort int) bool {
	if remoteIP == "" || fwdPort <= 0 {
		return false
	}
	viaSocks := strings.Contains(segment,
		fmt.Sprintf("Attempting to establish TCP connection with [AF_INET]127.0.0.1:%d", fwdPort))
	direct := strings.Contains(segment, "Attempting to establish TCP connection with [AF_INET]"+remoteIP+":")
	return direct && !viaSocks
}

// warpReusable WARP 已探活通且进程活着、本地口在：切换可直接
// 复用，不重启 usque、不重探活全套（对齐安卓结链保持）。
func (k *Kernel) warpReusable() bool {
	k.mu.Lock()
	verified, port := k.warpVerified, k.warpPort
	k.mu.Unlock()
	return verified && port > 0 && k.running("usque")
}

// StopForFreeSwitch 免费切换快速停旧连接：只停 openvpn/mihomo，
// 保住已通的 usque 供新台复用；跳过清残留 PowerShell 枚举
// (在管进程都登记着，残留清理是 9 秒空档主因)；清路由与恢复
// 系统代理并行跑，不串行叠加。
func (k *Kernel) StopForFreeSwitch() {
	// 停进程并行；清路由/恢复代理转后台不阻塞试连（浪费目标≤10秒）。
	// 顺序保证：addTunnelDefaultRoute 加新路由前等 switchCleanup，
	// setSystemProxy 内部 proxyMu 串行化恢复与写入，不写错。
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); k.stop("openvpn") }()
	go func() { defer wg.Done(); k.stop("mihomo") }()
	wg.Wait()
	done := make(chan struct{})
	k.mu.Lock()
	k.switchCleanup = done
	k.mu.Unlock()
	go func() {
		defer close(done)
		var w2 sync.WaitGroup
		w2.Add(2)
		go func() { defer w2.Done(); k.cleanupNetwork() }()
		go func() { defer w2.Done(); setSystemProxy(false) }()
		w2.Wait()
	}()
}

// waitSwitchCleanup 等切换异步清理完成（加新路由/全局试连前调用，
// 防迟到清理删掉新连接的路由）；无清理在跑直接返回。
func (k *Kernel) waitSwitchCleanup(ctx context.Context) {
	k.mu.Lock()
	done := k.switchCleanup
	k.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	case <-time.After(15 * time.Second):
	}
}

func (k *Kernel) StopAll() {
	k.mu.Lock()
	names := make([]string, 0, len(k.procs))
	for name := range k.procs {
		names = append(names, name)
	}
	k.mu.Unlock()
	for _, name := range names {
		k.stop(name)
	}
	k.stopForwarder()
	for _, line := range k.cleanupResidualKernels() { // usque/openvpn/mihomo 残留全清 (含跨目录占端口的)
		job.currentLogf()("🧹 %s", line)
	}
	k.cleanupNetwork()
	setSystemProxy(false)
}

func parseTrace(b []byte) (map[string]string, error) {
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if kv := strings.SplitN(strings.TrimSpace(l), "=", 2); len(kv) == 2 {
			out[kv[0]] = kv[1]
		}
	}
	if out["ip"] == "" {
		return nil, fmt.Errorf("出口回读为空")
	}
	return out, nil
}

// 经本地代理验活+出口回读：连上才算已连接。带 ctx：切页/取消时
// 立刻停，不让旧任务在验活里拖住新任务 (v0.3.9 任务隔离)。
func probeViaProxy(ctx context.Context) (map[string]string, error) {
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", kernel.currentPorts().Proxy))
	var lastErr error
	for i := 0; i < 3; i++ { // 内核刚起/路由刚切时首探易被本机中止，重试再判死
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		client := &http.Client{Timeout: 8 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
		resp, err := client.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if out, perr := parseTrace(b); perr == nil {
				return out, nil
			} else {
				lastErr = perr
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
	}
	return nil, lastErr
}

// probeDirect 全局隧道下直连回读出口 (免费连接验数据面)
// v0.4.8：单轮 6 秒→4 秒、间隔 1.2→0.8 秒，死台更快换 (配合
// probeExitFast 的日志死讯并行判死)
func probeDirect(ctx context.Context) (map[string]string, error) {
	client := &http.Client{Timeout: 4 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	var lastErr error
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
		resp, err := client.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if out, perr := parseTrace(b); perr == nil {
				return out, nil
			} else {
				lastErr = perr
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(800 * time.Millisecond):
		}
	}
	return nil, lastErr
}

// probeViaSocks 经 usque 本地 SOCKS5 回读 trace (WARP 前置探活)
func probeViaSocks(port int) (map[string]string, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	raw, err := dialer.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	// SOCKS5 无认证握手 + CONNECT www.cloudflare.com:443
	if _, err := raw.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	buf := make([]byte, 512)
	if _, err := io.ReadFull(raw, buf[:2]); err != nil || buf[0] != 5 || buf[1] != 0 {
		return nil, fmt.Errorf("socks握手失败")
	}
	host := "www.cloudflare.com"
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], 443)
	req = append(req, p[:]...)
	if _, err := raw.Write(req); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(raw, buf[:4]); err != nil || buf[1] != 0 {
		return nil, fmt.Errorf("socks连接失败 rep=%d", buf[1])
	}
	// 跳过绑定地址
	var skip int
	switch buf[3] {
	case 1:
		skip = 4
	case 3:
		if _, err := io.ReadFull(raw, buf[:1]); err != nil {
			return nil, err
		}
		skip = int(buf[0])
	case 4:
		skip = 16
	}
	if _, err := io.ReadFull(raw, buf[:skip+2]); err != nil {
		return nil, err
	}
	tlsConn := tls.Client(raw, &tls.Config{ServerName: host})
	if err := tlsConn.Handshake(); err != nil {
		return nil, err
	}
	fmt.Fprintf(tlsConn, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	b, err := io.ReadAll(tlsConn)
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(string(b), "\r\n\r\n", 2)
	if len(parts) < 2 {
		return nil, fmt.Errorf("trace响应不完整")
	}
	return parseTrace([]byte(parts[1]))
}
