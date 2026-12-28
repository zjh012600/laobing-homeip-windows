package main

// 孤儿内核占端口假连接修复 (v0.6.11)：
// 2026-12-27 真机：v0.6.8 系统代理连着时杀主进程，mihomo 子进程变孤儿
// 继续占 7890/9090；起 v0.6.10 服务器连接，新 mihomo bind 双双失败，
// 程序却靠孤儿的 7890 验活报「已连上」（同节点配置所以通），假连接。
// 根因链：服务器路径 StartMihomo 前不清残留、清理只匹配当前目录
// (跨版本目录孤儿漏杀)、waitPort 只看端口有人听不辨属主。
// 修复：清理认跨版本目录 + 按端口属主定位孤儿 + 启动前端口闸门
// (清理后确认释放、异物占口明说不启动) + 启动后扫 bind error 并
// 核 7890 属主必须是自家新进程，才许报内核起来。

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// mihomo 固定端口 (config.go mixed-port / external-controller)
const (
	mihomoProxyPort   = 7890
	mihomoControlPort = 9090
)

// residualAgeGateSec 清残留只杀启动超过这么久的进程 (v0.6.6 闸门，
// 防并行清理误杀刚启动的注册/内核进程)。
const residualAgeGateSec = 15

var kernelExeNames = map[string]bool{
	"mihomo.exe": true, "openvpn.exe": true, "usque.exe": true,
}

// portOwner 某个监听端口的属主进程 (PowerShell 查询结果)。
type portOwner struct {
	Port   int
	PID    int
	Name   string
	Path   string
	AgeSec int // -1 = 启动时间查不到，按刚启动处理不杀
}

// normalizeWinPath 路径统一成小写反斜杠，供判定比较。
func normalizeWinPath(p string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`))
}

// isOurKernelProcess 判定进程是不是本程序的内核：
// exe 名是三家内核之一，且路径在当前 kernels 目录、或含
// laobing-homeip-windows（跨版本目录，如 …-v0.6.8\kernels\）、
// 或含 \kernels\ 段。用户其它软件的同名进程路径不符则不是。
func isOurKernelProcess(name, path, currentDir string) bool {
	if !kernelExeNames[strings.ToLower(strings.TrimSpace(name))] {
		return false
	}
	p := normalizeWinPath(path)
	if p == "" {
		return false
	}
	if d := normalizeWinPath(currentDir); d != "" && strings.HasPrefix(p, d) {
		return true
	}
	return strings.Contains(p, "laobing-homeip-windows") ||
		strings.Contains(p, `\kernels\`)
}

type ownerVerdict int

const (
	ownerForeign ownerVerdict = iota // 不是自家内核，不动它
	ownerManaged                     // 本程序在管进程，不动它
	ownerYoung                       // 自家但刚启动 (<15秒)，等满闸门再清
	ownerOrphan                      // 自家孤儿，可清
)

// classifyPortOwner 端口属主判定 (纯函数)：在管 PID 优先排除，
// 自家进程再过 15 秒启动闸门 (v0.6.5/v0.6.6 误杀教训)。
func classifyPortOwner(o portOwner, currentDir string, managed map[int]bool) ownerVerdict {
	if managed[o.PID] {
		return ownerManaged
	}
	if !isOurKernelProcess(o.Name, o.Path, currentDir) {
		return ownerForeign
	}
	if o.AgeSec < residualAgeGateSec {
		return ownerYoung
	}
	return ownerOrphan
}

// describeOwner 大白话描述占口进程：名字 + 路径（路径空就只报名）。
func describeOwner(o portOwner) string {
	if strings.TrimSpace(o.Path) != "" {
		return fmt.Sprintf("%s（%s）", o.Name, o.Path)
	}
	return o.Name
}

// portOwnerScript 查 7890/9090 监听属主的 PowerShell 脚本 (纯函数)。
// 输出每行 tab 分隔：端口 PID 进程名 启动秒数 路径。
// Get-NetTCPConnection 定位属主、Get-CimInstance 取路径与启动时间，
// Win10 自带，不依赖 netstat 文本解析。
func portOwnerScript(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return "$ports=@(" + strings.Join(parts, ",") + "); " +
		"Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | " +
		"Where-Object { $_.LocalPort -in $ports } | ForEach-Object { " +
		"$port=$_.LocalPort; $pid2=$_.OwningProcess; " +
		"$p=Get-CimInstance Win32_Process -Filter (\"ProcessId=\"+$pid2) -ErrorAction SilentlyContinue; " +
		"if ($p) { $age=-1; if ($p.CreationDate) { $age=[int]((Get-Date)-$p.CreationDate).TotalSeconds }; " +
		"Write-Output ($port.ToString()+\"`t\"+$p.ProcessId+\"`t\"+$p.Name+\"`t\"+$age+\"`t\"+$p.ExecutablePath) } " +
		"else { Write-Output ($port.ToString()+\"`t\"+$pid2+\"`t\"+\"`t-1`t\") } }"
}

// parsePortOwners 解析 portOwnerScript 输出，同 PID 多端口合并一条
// (Port 取第一个，判定只看进程本身)。
func parsePortOwners(out string) []portOwner {
	var owners []portOwner
	seen := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 5)
		if len(f) < 4 {
			continue
		}
		port, err1 := strconv.Atoi(strings.TrimSpace(f[0]))
		pid, err2 := strconv.Atoi(strings.TrimSpace(f[1]))
		age, err3 := strconv.Atoi(strings.TrimSpace(f[3]))
		if err1 != nil || err2 != nil || err3 != nil || pid <= 0 {
			continue
		}
		if seen[pid] {
			continue
		}
		seen[pid] = true
		path := ""
		if len(f) == 5 {
			path = strings.TrimSpace(f[4])
		}
		owners = append(owners, portOwner{Port: port, PID: pid,
			Name: strings.TrimSpace(f[2]), AgeSec: age, Path: path})
	}
	return owners
}

// killOrphanScript 杀指定 PID 前在脚本内复核进程名仍是预期内核
// (防 PID 复用误杀)，输出 killed/skipped。
func killOrphanScript(pid int, name string) string {
	esc := strings.ReplaceAll(name, "'", "''")
	return fmt.Sprintf("$p=Get-CimInstance Win32_Process -Filter \"ProcessId=%d\" -ErrorAction SilentlyContinue; "+
		"if ($p -and $p.Name -eq '%s') { Stop-Process -Id %d -Force -ErrorAction SilentlyContinue; Write-Output 'killed' } "+
		"else { Write-Output 'skipped' }", pid, esc, pid)
}

// mihomoBindError 首选口 bind 失败判定 (旧签名保留，实际口判定见
// ports.go mihomoBindErrorFor)。
func mihomoBindError(segment string) bool {
	return mihomoBindErrorFor(segment, mihomoPorts{Proxy: mihomoProxyPort, Control: mihomoControlPort})
}

func portDialable(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

var errPortManaged = fmt.Errorf("端口已被本程序在管内核占用")

// parsePortOwnersByPort 同 parsePortOwners 但不按 PID 合并：
// 选口闸门要知道每个候选口各自的属主 (同一进程占两口也要都认)。
func parsePortOwnersByPort(out string) []portOwner {
	var owners []portOwner
	for _, line := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 5)
		if len(f) < 4 {
			continue
		}
		port, err1 := strconv.Atoi(strings.TrimSpace(f[0]))
		pid, err2 := strconv.Atoi(strings.TrimSpace(f[1]))
		age, err3 := strconv.Atoi(strings.TrimSpace(f[3]))
		if err1 != nil || err2 != nil || err3 != nil || pid <= 0 {
			continue
		}
		path := ""
		if len(f) == 5 {
			path = strings.TrimSpace(f[4])
		}
		owners = append(owners, portOwner{Port: port, PID: pid,
			Name: strings.TrimSpace(f[2]), AgeSec: age, Path: path})
	}
	return owners
}

// ensureMihomoPortsFree 启动清残留入口 (main 启动时调用)：清残留并
// 选定实际端口存 sticky，异物占首选口只避让不报错。
func (k *Kernel) ensureMihomoPortsFree(ctx context.Context, logf func(string, ...any)) error {
	ports, err := k.chooseMihomoPorts(ctx, logf, nil)
	if err != nil {
		return err
	}
	k.setCurrentPorts(ports)
	return nil
}

// chooseMihomoPorts StartMihomo 前置闸门+选口：清跨目录残留 →
// 按端口属主定位候选口占口者 → 自家孤儿杀掉等释放，异物占口
// 绝不杀、自动顺延备选口并明说。刚启动 (<15秒) 的自家进程占着
// 首选口时等满闸门再清，不与本轮刚启动的进程竞态。
// exclude 是 bind 竞态重试时要跳过的口。无残留无避让不刷日志。
func (k *Kernel) chooseMihomoPorts(ctx context.Context, logf func(string, ...any), exclude map[int]bool) (mihomoPorts, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	k.gateMu.Lock()
	defer k.gateMu.Unlock()

	for _, line := range k.cleanupResidualKernels() {
		logf("🧹 %s", line)
	}

	sticky := k.currentPorts()
	allCandidates := append(append([]int{}, proxyPortCandidates...), controlPortCandidates...)
	deadline := time.Now().Add(25 * time.Second)
	killed := false
	waitedYoung := false
	for {
		owners, qerr := queryPortOwnersFor(ctx, allCandidates)
		occupied := map[int]bool{}
		foreign := map[int]*portOwner{}
		if qerr != nil {
			// 属主查不到：退回绑口探测选口。首选口有人听又不知是谁，
			// 不靠它验活，避让到能绑上的备选口并明说查不到属主。
			for _, p := range allCandidates {
				if !portBindable(p) {
					occupied[p] = true
				}
			}
			ports := mihomoPorts{
				Proxy:   pickPort(proxyPortCandidates, sticky.Proxy, occupied, exclude),
				Control: pickPort(controlPortCandidates, sticky.Control, occupied, exclude),
			}
			if ports.Proxy == 0 || ports.Control == 0 {
				return mihomoPorts{}, fmt.Errorf("本地端口全被占且查不到是谁占的（%v），为防假连接先停下：关掉占端口的程序后重试", qerr)
			}
			if ports.Proxy != mihomoProxyPort {
				line := fmt.Sprintf("⚠️ %d 端口有程序在听但查不到是谁占的，没动它；代理口已自动改用 %d 端口", mihomoProxyPort, ports.Proxy)
				if k.shouldReportAvoid(line) {
					logf("%s", line)
				}
			}
			if ports.Control != mihomoControlPort {
				line := fmt.Sprintf("⚠️ %d 端口有程序在听但查不到是谁占的，没动它；控制口已自动改用 %d 端口", mihomoControlPort, ports.Control)
				if k.shouldReportAvoid(line) {
					logf("%s", line)
				}
			}
			return ports, nil
		}

		managed := map[int]bool{}
		for _, pid := range k.managedPIDs() {
			managed[pid] = true
		}
		killedThisRound := false
		youngBlocking := false
		for i := range owners {
			o := owners[i]
			occupied[o.Port] = true
			switch classifyPortOwner(o, k.dir, managed) {
			case ownerManaged:
				// 在管进程占的口跳过选备选，不动它
			case ownerForeign:
				oo := o
				foreign[o.Port] = &oo
			case ownerYoung:
				// 只等占着首选/sticky 口的年轻自家进程，其余口直接避让
				if o.Port == sticky.Proxy || o.Port == sticky.Control ||
					o.Port == mihomoProxyPort || o.Port == mihomoControlPort {
					youngBlocking = true
					if !waitedYoung {
						waitedYoung = true
						logf("发现刚启动不久的残留内核 %s 占着 %d 端口，等满 %d 秒防误杀再清…",
							describeOwner(o), o.Port, residualAgeGateSec)
					}
				}
			case ownerOrphan:
				if kerr := killOrphanProcess(ctx, o); kerr != nil {
					return mihomoPorts{}, fmt.Errorf("清残留内核 %s 失败：%v", describeOwner(o), kerr)
				}
				killed, killedThisRound = true, true
				logf("🧹 清掉上次没退干净的残留内核 %s（占着 %d 端口）", describeOwner(o), o.Port)
			}
		}
		if killedThisRound || youngBlocking {
			if time.Now().After(deadline) {
				return mihomoPorts{}, fmt.Errorf("残留内核占的端口等了 25 秒还没释放，先停下不报假通，稍后重试")
			}
			select {
			case <-ctx.Done():
				return mihomoPorts{}, ctx.Err()
			case <-time.After(time.Second):
			}
			continue
		}

		// 属主查询没覆盖到的占用（UDP/权限/刚被抢）用绑口探测兜底
		for _, p := range allCandidates {
			if !occupied[p] && !portBindable(p) {
				occupied[p] = true
			}
		}
		ports := mihomoPorts{
			Proxy:   pickPort(proxyPortCandidates, sticky.Proxy, occupied, exclude),
			Control: pickPort(controlPortCandidates, sticky.Control, occupied, exclude),
		}
		if ports.Proxy == 0 || ports.Control == 0 {
			return mihomoPorts{}, fmt.Errorf("本地备选端口全被占（7890/17890 段与 9090/19090 段都没空位），先停下不报假通：关掉占端口的程序后重试")
		}
		if ports.Proxy != mihomoProxyPort {
			if line := avoidPortLogLine("代理口", mihomoProxyPort, foreign[mihomoProxyPort], ports.Proxy); k.shouldReportAvoid(line) {
				logf("%s", line)
			}
		}
		if ports.Control != mihomoControlPort {
			if line := avoidPortLogLine("控制口", mihomoControlPort, foreign[mihomoControlPort], ports.Control); k.shouldReportAvoid(line) {
				logf("%s", line)
			}
		}
		if killed && ports.Proxy == mihomoProxyPort && ports.Control == mihomoControlPort {
			logf("✅ 残留清完，7890/9090 端口已释放确认")
		}
		return ports, nil
	}
}
