package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// 专用 wintun 适配器 (v0.4.3)：v0.4.2 真机转发器/WARP 链已通、
// PUSH_REPLY 已收到，死在 open_tun「All wintun adapters on this system
// are currently in use or disabled」——openvpn 不带 --dev-node 时只能
// 捡系统里现成的 wintun 适配器 (多半是别的 VPN/mihomo TUN 建的那块)，
// 被占用就整台判死，5 台全这样。修法是官方口径：tapctl create
// --hwid wintun --name <专用名> 建一块只归本程序的适配器，openvpn
// --dev-node <专用名> 只用它，与 mihomo TUN/其它 VPN 不抢同一块。
const dedicatedAdapterBase = "LaobingHomeIP"

// dedicatedAdapterName 第 n 块专用适配器名 (第1块无后缀，被占死时
// 依次启用 2/3 块，不在同一块上反复撞)
func dedicatedAdapterName(n int) string {
	if n <= 1 {
		return dedicatedAdapterBase
	}
	return fmt.Sprintf("%s%d", dedicatedAdapterBase, n)
}

// tapctl list 输出行形如：'OpenVPN Wintun' {GUID} wintun
// v0.4.4 真机：网卡明明建好了，下一台 list 却没认出来，又去 create
// 撞 already exists 被误判失败。引号形态不靠谱，单/双/无引号都认。
var tapctlListRe = regexp.MustCompile(`(?m)^\s*['"]?([^'"\r\n]+?)['"]?\s+\{[0-9A-Fa-f-]+\}\s+(\S+)`)

// parseTapctlList 解析 tapctl list，返回 wintun 适配器名清单
func parseTapctlList(out string) []string {
	var names []string
	for _, m := range tapctlListRe.FindAllStringSubmatch(out, -1) {
		if strings.EqualFold(m[2], "wintun") {
			names = append(names, m[1])
		}
	}
	return names
}

// tapctlAlreadyExists create 输出说名字已存在 = 网卡就在，视为成功复用
// (v0.4.4：旧版误判失败、退回无 --dev-node 捡系统网卡)
func tapctlAlreadyExists(out string) bool {
	return strings.Contains(strings.ToLower(out), "already exists")
}

func adapterExists(names []string, want string) bool {
	for _, n := range names {
		if strings.EqualFold(n, want) {
			return true
		}
	}
	return false
}

// isTapctlDriverMissingError tapctl create 是否死在系统里没有 wintun
// 驱动 (2026-12-28 AUTOAGI、2026-12-30 刘两例同型)：包内只带
// wintun.dll + tapctl，不带驱动包 (.inf/.sys)，干净机器 (没装过
// OpenVPN/WireGuard/Clash TUN) 上 tapctl 走 SetupAPI DiInstallDevice
// 找不到驱动，报 0xe0000203。修法是改走 wintun.dll 自带的
// WintunCreateAdapter——dll 内嵌签名驱动、建卡时自动装驱动。
func isTapctlDriverMissingError(out string) bool {
	s := strings.ToLower(out)
	return strings.Contains(s, "0xe0000203") ||
		strings.Contains(s, "diinstalldevice failed")
}

// tapctlMissing 包内没有 tapctl 就建不了专用网卡，换网卡重试无意义
func (k *Kernel) tapctlMissing() bool {
	if runtime.GOOS != "windows" {
		return true
	}
	_, err := os.Stat(filepath.Join(k.dir, "tapctl.exe"))
	return err != nil
}

// isWintunInUseError openvpn 日志是否死在适配器被占用/禁用。
// v0.4.4 真机：带 --dev-node 时日志先刷别的适配器 already in use /
// Failed to register，紧接着 wintun device [LaobingHomeIP] opened 并
// NETSH 设址——那是成功路径，旧判读在设址途中误杀重试。已 opened
// 或已 Initialization 的段绝不算占用死。
func isWintunInUseError(segment string) bool {
	if strings.Contains(segment, "wintun device [") && strings.Contains(segment, "] opened") {
		return false
	}
	if strings.Contains(segment, "Initialization Sequence Completed") {
		return false
	}
	return strings.Contains(segment, "All wintun adapters") ||
		strings.Contains(segment, "Failed to register") && strings.Contains(segment, "adapter ring buffers")
}

// 专用网卡确认缓存落盘 (v0.4.5，v0.4.7 迁 AppData)：tapctl list
// 真机一次 4-13 秒、netsh 启用 9 秒。v0.4.5 把缓存写在解压目录
// kernels/ 里，用户每版解压到新目录缓存就丢，v0.4.6 真机第一台
// 又花 4 秒 list+create 撞 already exists。改存 stateDir (AppData，
// 与状态/WARP 设备同处)，跨版本命中；旧 kernels 缓存仍认 (迁移)。
func (k *Kernel) adapterCachePath() string {
	return filepath.Join(stateDir(), "adapter-cache.txt")
}

func (k *Kernel) adapterCacheLegacyPath() string {
	return filepath.Join(k.dir, "adapter-cache.txt")
}

func cacheFileHas(path, name string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.EqualFold(strings.TrimSpace(line), name) {
			return true
		}
	}
	return false
}

func (k *Kernel) adapterCacheHit(name string) bool {
	return cacheFileHas(k.adapterCachePath(), name) ||
		cacheFileHas(k.adapterCacheLegacyPath(), name)
}

func (k *Kernel) adapterCacheStore(name string) {
	if cacheFileHas(k.adapterCachePath(), name) {
		return
	}
	os.MkdirAll(stateDir(), 0o700)
	f, err := os.OpenFile(k.adapterCachePath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		fmt.Fprintln(f, name)
		f.Close()
	}
}

func (k *Kernel) adapterCacheInvalidate(name string) {
	k.mu.Lock()
	for n := range k.ensuredAdapters {
		if dedicatedAdapterName(n) == name {
			delete(k.ensuredAdapters, n)
		}
	}
	k.mu.Unlock()
	for _, path := range []string{k.adapterCachePath(), k.adapterCacheLegacyPath()} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var keep []string
		for _, line := range strings.Split(string(b), "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.EqualFold(t, name) {
				keep = append(keep, t)
			}
		}
		os.WriteFile(path, []byte(strings.Join(keep, "\n")), 0o600)
	}
	// 网卡被占/重建后 DNS 预置可能失效，标记一并清，下轮重新预置
	os.Remove(k.adapterDNSMarkerPath(name))
}

// 专用网卡 DNS 预置标记 (v0.4.7 提速)：NETSH 三步 DNS (删/设/加)
// 真机约 7 秒，是连接慢的大头。改法：连接前 (并行预备阶段) 把专用
// 网卡 DNS 预置为 8.8.8.8/1.1.1.1 并落标记，配置里 pull-filter
// 忽略节点推送的 dhcp-option DNS/WINS，openvpn 只剩设址一步。
// DNS 查询走隧道到 8.8.8.8，不泄漏到局域网路由器；标记不存在时
// 配置不忽略推送 (慢但安全)，预置成功后下一次起生效。
func (k *Kernel) adapterDNSMarkerPath(name string) string {
	return filepath.Join(stateDir(), "adapter-dns-"+name+".txt")
}

func (k *Kernel) adapterDNSPresetDone(name string) bool {
	_, err := os.Stat(k.adapterDNSMarkerPath(name))
	return err == nil
}

func (k *Kernel) adapterDNSMarkDone(name string) {
	os.MkdirAll(stateDir(), 0o700)
	os.WriteFile(k.adapterDNSMarkerPath(name), []byte("8.8.8.8\n1.1.1.1\n"), 0o600)
}

// isAdapterNotFoundError openvpn 日志是否死在专用网卡已不存在
// (v0.6.2 真机录制掉链子)：缓存命中但网卡已被删/驱动重装后没了，
// PUSH_REPLY 都收到了，open_tun 报 Adapter 'LaobingHomeIP' not found
// fatal。旧版只认占用错误换 2/3 块，not found 落到通用 fatal 判死
// 换台，10 台全死同一块不存在的网卡。not found 必须清缓存重建同块
// 网卡、同台重试。
func isAdapterNotFoundError(segment string) bool {
	if strings.Contains(segment, "wintun device [") && strings.Contains(segment, "] opened") {
		return false
	}
	return strings.Contains(segment, "Adapter '") && strings.Contains(segment, "' not found")
}

// adapterPresentInInterfaces 连接前真验网卡存在 (v0.6.2)：缓存只证明
// 以前建过，不证明现在还在。net.Interfaces 是本地枚举、毫秒级，
// 不跑 tapctl list (真机 4-13 秒)；查不到就清缓存走完整确认重建，
// 误报不存在也安全 (create 撞 already exists 视为复用)。
func adapterPresentInInterfaces(name string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	names := make([]string, 0, len(ifaces))
	for _, ifc := range ifaces {
		names = append(names, ifc.Name)
	}
	return adapterExists(names, name)
}
