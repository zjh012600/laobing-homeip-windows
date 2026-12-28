package main

// 端口自动避让 (v0.6.13 内测追加，2026-12-28 观众评论
// 「7890端口有冲突」)：7890 是 Clash 默认 mixed 端口，本程序也写死
// 7890，与存量 Clash 用户必撞。旧闸门异物占口只会明说失败让用户
// 关掉它；新规矩：自家残留照旧清理（15 秒闸门/在管 PID 排除不变），
// 清完仍被异物占就绝不杀异物，自动顺延备选口，配置/系统代理/
// 验活/控制口全用实际端口，日志明说被谁占、改用哪个，不用关 Clash。
// 9090 控制口同理。选口后 bind 失败（竞态被抢）换下一个备选重试
// 一次并明说，属主 PID 闸门保留，不报假通。

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// 备选口顺延表：首选原口，被异物占顺延 17xxx/19xxx 段探测。
var (
	proxyPortCandidates   = []int{7890, 17890, 17891, 17892, 17893, 17894, 17895, 17896, 17897, 17898, 17899}
	controlPortCandidates = []int{9090, 19090, 19091, 19092, 19093, 19094, 19095, 19096, 19097, 19098, 19099}
)

type mihomoPorts struct {
	Proxy   int
	Control int
}

// candidateOrder 候选顺序：上次实际用的口排最前（候选节点切换重连
// 端口不反复跳），其余按备选表顺延，exclude 里的口跳过（bind 重试）。
func candidateOrder(candidates []int, sticky int, exclude map[int]bool) []int {
	var out []int
	seen := map[int]bool{}
	add := func(p int) {
		if p > 0 && !seen[p] && !exclude[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	add(sticky)
	for _, p := range candidates {
		add(p)
	}
	return out
}

// pickPort 纯函数：按候选顺序挑第一个没被占的口；全占返回 0。
func pickPort(candidates []int, sticky int, occupied, exclude map[int]bool) int {
	for _, p := range candidateOrder(candidates, sticky, exclude) {
		if !occupied[p] {
			return p
		}
	}
	return 0
}

// isOurProxyPort 该端口是不是本程序可能写进系统代理的口
// （首选 7890 或任一避让备选口），残留自愈判定用。
func isOurProxyPort(port int) bool {
	for _, p := range proxyPortCandidates {
		if p == port {
			return true
		}
	}
	return false
}

// parseLocalProxyPort 解析 "127.0.0.1:17890" 形式的本地代理地址口。
func parseLocalProxyPort(server string) (int, bool) {
	s := strings.TrimSpace(server)
	host, portStr, ok := strings.Cut(s, ":")
	if !ok || (host != "127.0.0.1" && !strings.EqualFold(host, "localhost")) {
		return 0, false
	}
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}

// avoidPortLogLine 避让日志大白话：被谁占、改用哪个、不用关它。
func avoidPortLogLine(kind string, preferred int, owner *portOwner, chosen int) string {
	who := "别的程序"
	if owner != nil {
		who = describeOwner(*owner)
	}
	return fmt.Sprintf("⚠️ %d 端口被 %s 占着（多半是 Clash），不是本程序的残留，没动它；%s已自动改用 %d 端口，不用关它",
		preferred, who, kind, chosen)
}

// shouldReportAvoid 避让日志去重：同一次运行同一避让结果（占口者+
// 实际端口同文）只报一次，启动闸门报过连接闸门不再重复刷屏
// (2026-12-28 真机日志启动/连接各一行同文)。实际端口或占口者
// 变了文案就变，仍会报。
func (k *Kernel) shouldReportAvoid(line string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.avoidReported == nil {
		k.avoidReported = map[string]bool{}
	}
	if k.avoidReported[line] {
		return false
	}
	k.avoidReported[line] = true
	return true
}

// portBindable 探测端口能否绑上（选口竞态兜底靠 bind 重试）。
func portBindable(port int) bool {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

var (
	mixedPortLineRe   = regexp.MustCompile(`(?m)^mixed-port:.*$`)
	controlLineRe     = regexp.MustCompile(`(?m)^external-controller:.*$`)
	proxyServerAddrRe = regexp.MustCompile(`^127\.0\.0\.1:\d+$`)
)

// rewriteMihomoPorts 把配置里的 mixed-port / external-controller
// 改成实际选定的口（配置生成器仍写首选口，启动前统一改写，
// 测速临时内核的动态口替换逻辑不受影响）。
func rewriteMihomoPorts(yaml string, ports mihomoPorts) string {
	yaml = mixedPortLineRe.ReplaceAllString(yaml,
		fmt.Sprintf("mixed-port: %d", ports.Proxy))
	yaml = controlLineRe.ReplaceAllString(yaml,
		fmt.Sprintf("external-controller: 127.0.0.1:%d", ports.Control))
	return yaml
}

// mihomoBindErrorFor 本次启动日志段里有没有实际端口的 bind 失败。
func mihomoBindErrorFor(segment string, ports mihomoPorts) bool {
	for _, line := range strings.Split(segment, "\n") {
		l := strings.ToLower(line)
		if !strings.Contains(l, "bind") {
			continue
		}
		// 按完整端口 token 匹配：17890 含子串 7890，子串判会串口
		for _, p := range []int{ports.Proxy, ports.Control} {
			tok := ":" + strconv.Itoa(p)
			if strings.Contains(l, tok+":") || strings.Contains(l, tok+" ") {
				return true
			}
		}
	}
	return false
}

// currentPorts 本程序当前实际用的 mihomo 端口（未选过=首选口）。
func (k *Kernel) currentPorts() mihomoPorts {
	k.mu.Lock()
	defer k.mu.Unlock()
	p := mihomoPorts{Proxy: k.proxyPort, Control: k.controlPort}
	if p.Proxy == 0 {
		p.Proxy = mihomoProxyPort
	}
	if p.Control == 0 {
		p.Control = mihomoControlPort
	}
	return p
}

func (k *Kernel) setCurrentPorts(p mihomoPorts) {
	k.mu.Lock()
	k.proxyPort, k.controlPort = p.Proxy, p.Control
	k.mu.Unlock()
}
