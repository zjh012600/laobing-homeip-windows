//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// runTapctl 跑包内 tapctl.exe (与 openvpn 同版本 2.6.12 官方 MSI 提取)，
// 管理员运行下建/列 wintun 适配器。超时防卡死拖住连接任务。
func (k *Kernel) runTapctl(ctx context.Context, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, filepath.Join(k.dir, "tapctl.exe"), args...)
	cmd.Dir = k.dir
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ensureDedicatedAdapter 保证第 n 块专用 wintun 适配器存在并启用，
// 返回适配器名给 openvpn --dev-node。已存在直接复用 (不重复建、
// 不 churn 设备)；被禁用则 netsh 启用；不存在才 tapctl create。
// tapctl 缺失 (旧包/解压不全) 返回空名，调用方退回旧行为并明说。
func (k *Kernel) ensureDedicatedAdapter(ctx context.Context, n int) (string, error) {
	if _, err := os.Stat(filepath.Join(k.dir, "tapctl.exe")); err != nil {
		return "", fmt.Errorf("包内缺 tapctl.exe，无法建专用虚拟网卡，请重新解压完整包")
	}
	name := dedicatedAdapterName(n)
	// 本进程已确认建好的直接复用：每台都 list+create+netsh 要耗 3-4 秒，
	// 且 list 解析一旦没认出就会撞 already exists (v0.4.4 真机)
	k.mu.Lock()
	cached := k.ensuredAdapters[n]
	k.mu.Unlock()
	if cached || k.adapterCacheHit(name) {
		if !adapterPresentInInterfaces(name) {
			// v0.6.2：缓存命中但网卡已没 (被删/驱动重装)，清缓存
			// 走下面完整确认重建，不带不存在的网卡去连
			k.appendLog("openvpn", fmt.Sprintf("[网卡] 缓存里有 %s 但系统里已找不到，清缓存重建…", name))
			k.adapterCacheInvalidate(name)
		} else {
			// 落盘缓存命中且网卡真在：跳过 tapctl list (真机 13 秒) 与 netsh 启用 (9 秒)
			k.mu.Lock()
			if k.ensuredAdapters == nil {
				k.ensuredAdapters = map[int]bool{}
			}
			k.ensuredAdapters[n] = true
			k.mu.Unlock()
			k.presetAdapterDNS(ctx, name)
			return name, nil
		}
	}
	out, err := k.runTapctl(ctx, "list", "--hwid", "wintun")
	if err != nil {
		return "", fmt.Errorf("列虚拟网卡失败：%v %s", err, out)
	}
	created := false
	if !adapterExists(parseTapctlList(out), name) {
		k.appendLog("openvpn", fmt.Sprintf("[网卡] 建专用虚拟网卡 %s（只归本程序，不和别的 VPN/mihomo 抢）…", name))
		cout, cerr := k.runTapctl(ctx, "create", "--hwid", "wintun", "--name", name)
		if cerr != nil {
			// already exists = 网卡就在 (list 没认出的形态问题)，成功复用
			// 并照常带 --dev-node，绝不退回无 dev-node (v0.4.4)
			if tapctlAlreadyExists(cout) {
				k.appendLog("openvpn", fmt.Sprintf("[网卡] 专用虚拟网卡 %s 已存在，直接复用", name))
			} else if out2, _ := k.runTapctl(ctx, "list", "--hwid", "wintun"); !adapterExists(parseTapctlList(out2), name) {
				return "", fmt.Errorf("建专用虚拟网卡 %s 失败：%v %s", name, cerr, cout)
			}
		} else {
			created = true
			k.appendLog("openvpn", fmt.Sprintf("[网卡] 专用虚拟网卡 %s 已建好 %s", name, cout))
		}
	}
	// 新建网卡启用一次；已存在的复用路径跳过 netsh (真机 9 秒)。
	// 若它其实被禁用，openvpn 会报占用，届时缓存失效、下轮完整确认
	if created {
		ecmd := exec.CommandContext(ctx, "netsh", "interface", "set", "interface",
			"name="+name, "admin=enabled")
		hideWindow(ecmd)
		ecmd.Run()
	}
	k.adapterCacheStore(name)
	k.mu.Lock()
	if k.ensuredAdapters == nil {
		k.ensuredAdapters = map[int]bool{}
	}
	k.ensuredAdapters[n] = true
	k.mu.Unlock()
	k.presetAdapterDNS(ctx, name)
	return name, nil
}

// presetAdapterDNS 把专用网卡 DNS 预置为 8.8.8.8/1.1.1.1 并落标记
// (v0.4.7)：标记在，配置就忽略节点推送的 dhcp-option DNS/WINS，
// openvpn 省 NETSH 删/设/加 DNS 三步约 7 秒。预置在并行预备阶段
// 跑，不占关键路径；已标记直接跳过。失败不标记，配置自动退回
// 接受推送 (慢但安全)，下轮再试。
func (k *Kernel) presetAdapterDNS(ctx context.Context, name string) {
	if k.adapterDNSPresetDone(name) {
		return
	}
	set := exec.CommandContext(ctx, "netsh", "interface", "ip", "set", "dns",
		"name="+name, "static", "8.8.8.8", "validate=no")
	hideWindow(set)
	if out, err := set.CombinedOutput(); err != nil {
		k.appendLog("openvpn", "[网卡] DNS 预置没成（"+strings.TrimSpace(string(out))+
			"），本轮接受节点推送的 DNS（慢一点）")
		return
	}
	add := exec.CommandContext(ctx, "netsh", "interface", "ip", "add", "dns",
		"name="+name, "1.1.1.1", "index=2", "validate=no")
	hideWindow(add)
	add.Run() // 备用 DNS 加不上不致命，主 DNS 已设
	k.adapterDNSMarkDone(name)
	k.appendLog("openvpn", "[网卡] 专用网卡 "+name+" DNS 已预置 8.8.8.8/1.1.1.1，后续连接省 NETSH 设 DNS")
}

// cleanupResidualKernels 杀掉本程序 kernels 目录下残留的 openvpn/mihomo
// 进程 (上次强杀主程序/关窗口时子进程没收干净，会一直占着 wintun
// 适配器，下一轮 open_tun 必死「already in use」)。只认本目录路径，
// 用户自己装的 OpenVPN/其它 VPN 不碰。调用时机：新连接 StopAll 之后、
// 起任何内核之前，此时本目录下还活着的必是残留。
func (k *Kernel) cleanupResidualKernels() {
	dir := strings.ReplaceAll(k.dir, "'", "''")
	script := fmt.Sprintf(
		"Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and "+
			"$_.ExecutablePath.StartsWith('%s', 'OrdinalIgnoreCase') -and "+
			"$_.Name -in 'openvpn.exe','mihomo.exe','usque.exe' } | "+
			"ForEach-Object { Write-Output ($_.Name + ' pid=' + $_.ProcessId); "+
			"Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }", dir)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		k.appendLog("openvpn", "[网卡] 清理残留内核进程（占着虚拟网卡）："+
			strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", "；"))
		// 等适配器释放再往下走，立刻 open_tun 仍可能撞上未释放的 ring buffer
		time.Sleep(1500 * time.Millisecond)
	}
}

// cleanupNetwork 断开/停内核后清路由 (v0.5.0)：强杀 openvpn 不会自己
// 删 def1 路由 (0.0.0.0/1+128.0.0.0/1)，残留路由把流量继续往死隧道
// 送，真机表现为「断开不管用、上不了网」。删本程序网卡上的全部路由
// + CF 排除段，mihomo TUN 网卡同理。只碰 LaobingHomeIP* 网卡。
func (k *Kernel) cleanupNetwork() string {
	script := "Get-NetRoute -InterfaceAlias 'LaobingHomeIP*' -ErrorAction SilentlyContinue | " +
		"Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; " +
		"route delete 0.0.0.0 mask 128.0.0.0; route delete 128.0.0.0 mask 128.0.0.0; " +
		"route delete 162.159.192.0 mask 255.255.252.0; route delete 188.114.96.0 mask 255.255.254.0"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	hideWindow(cmd)
	cmd.Run()
	return "路由已清"
}

// addTunnelDefaultRoute 系统代理模式补路由 (v0.6.4，修 v0.6.3 EOF 回归)：
// route-nopull 后隧道网卡只有 /30 直连路由，mihomo interface-name 绑
// 网卡拨公网 IP 时该网卡上无路由可选，CONNECT 被关、验活 EOF，10 台
// 全死。补一条经隧道对端网关的高 metric (9999) 默认路由：整机默认
// 路由仍是物理网卡 (metric 低得多) 不全局，只有绑隧道网卡的流量
// (mihomo 出站) 才选这条。换台先删旧默认路由再加新的；断开时
// cleanupNetwork 删 LaobingHomeIP* 全部路由一并清掉。加完回读
// NextHop 确认落盘，不报假通。
func (k *Kernel) addTunnelDefaultRoute(ctx context.Context, adapter, peer string) error {
	if peer == "" {
		return fmt.Errorf("没解析到隧道网关 IP（PUSH_REPLY ifconfig），系统代理出站无路可走")
	}
	idx := 0
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if strings.EqualFold(ifc.Name, adapter) {
				idx = ifc.Index
			}
		}
	}
	if idx == 0 {
		return fmt.Errorf("找不到隧道网卡 %s 的接口序号", adapter)
	}
	// 删这块网卡上旧的默认路由 (上一台残留)，再加经新对端的
	del := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf("Get-NetRoute -InterfaceAlias '%s' -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue", adapter))
	hideWindow(del)
	del.Run()
	add := exec.CommandContext(ctx, "route", "add", "0.0.0.0", "mask", "0.0.0.0", peer,
		"metric", "9999", "if", fmt.Sprint(idx))
	hideWindow(add)
	if out, err := add.CombinedOutput(); err != nil {
		return fmt.Errorf("给隧道网卡加默认路由失败：%v %s", err, strings.TrimSpace(string(out)))
	}
	// 回读确认：这块网卡默认路由的下一跳必须是隧道对端
	chk := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf("(Get-NetRoute -InterfaceAlias '%s' -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop", adapter))
	hideWindow(chk)
	out, err := chk.Output()
	if err != nil || strings.TrimSpace(string(out)) != peer {
		return fmt.Errorf("隧道默认路由回读不对（期望下一跳 %s，实际 %q）", peer, strings.TrimSpace(string(out)))
	}
	k.appendLog("openvpn", fmt.Sprintf("[网卡] 系统代理模式：已给 %s 加高 metric 默认路由经隧道网关 %s（整机仍走物理网卡，不全局）", adapter, peer))
	return nil
}
