package main

// 内核缺失预检 + 出口验活失败翻译 (2026-12-28 15:30 轻巡检两条反馈)：
// 1) 11:32 匿名 v0.6.11：tapctl/usque/openvpn 全缺 (包不完整)，程序却
//    拉完清单逐台空试 8 台，每台「openvpn 内核未就位」——缺 openvpn 时
//    免费连接整条路不通，应开连前直接明说，不逐台空试。
// 2) 14:32 Wendy http 节点：服务端回 501 Unsupported method CONNECT，
//    连接步骤只显示「出口不通」，真因埋在内核日志里。验活失败时把
//    内核日志里的这类明确报错翻译成大白话显示在步骤里。

import (
	"os"
	"path/filepath"
	"strings"
)

// missingKernelFiles 返回 kernels 目录里缺失的文件显示名 (按入参顺序)。
// names 是内核名 (mihomo/usque/openvpn)，tapctl 文件名固定带 .exe。
func (k *Kernel) missingKernelFiles(names ...string) []string {
	var missing []string
	for _, n := range names {
		p := k.path(n)
		if n == "tapctl" {
			p = filepath.Join(k.dir, "tapctl.exe")
		}
		if _, err := os.Stat(p); err != nil {
			missing = append(missing, filepath.Base(p))
		}
	}
	return missing
}

// missingKernelHint 包不完整时给用户的大白话：缺什么、为什么、怎么修。
func missingKernelHint(missing []string) string {
	return "程序包不完整：kernels 文件夹缺 " + strings.Join(missing, "、") +
		"（常见是只把 exe 单独拿出来运行、在压缩包里直接运行，或杀毒软件把内核文件隔离了）。" +
		"请重新下载完整包、把整个压缩包解压到一个文件夹，留在解压后的文件夹里右键以管理员身份运行，不要把 exe 单独拷走；杀毒软件拦截的话请放行"
}

// explainExitFailure 把 mihomo 内核日志尾巴里的明确报错翻译成大白话；
// 认不出返回空串，调用方保持原「出口不通」说法，不瞎猜。
func explainExitFailure(kernelLog string) string {
	if strings.Contains(kernelLog, "501") && strings.Contains(kernelLog, "CONNECT") {
		return "服务器回了 501、不接受 CONNECT 代理请求：这个 http 节点的服务端不是能用的代理（或服务没真跑起来），" +
			"换同一条订阅里的其它协议节点试，或确认服务端 http 节点已开启、端口对得上"
	}
	if strings.Contains(kernelLog, "407") {
		return "服务器回了 407、要代理账号密码：这个节点的账号密码不对或已失效，更新订阅后重试"
	}
	return ""
}
