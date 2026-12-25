package main

// 一键检验全局模式 (v0.5.8)：用户替所有使用者问「怎么检验所有软件
// 都走代理」。勾选/状态栏自证不够，给可复现的实测：
// ① 程序内发一个不读系统代理的请求 (Transport.Proxy=nil，连环境变量
//    代理也不读，等同命令行/游戏那种不读系统代理的软件) 查出口 IP；
// ② 服务器模式再经本地代理口 7890 查一次出口，两者一致才说明
//    不读系统代理的流量也被虚拟网卡接管了；
// ③ 网卡+路由回读 (服务器 TUN 走 mihomo 配置+网卡 Up+接管路由，
//    免费连接查 openvpn 专用网卡 LaobingHomeIP 的接管路由)。
// 结果大白话：是全局 / 只是系统代理 / 没连上 / 没真生效，不报假通。
// 国内直连开着时国内网站本来就直连，检验用的是国外地址，文案明说。

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type globalCheckInput struct {
	Connected   bool
	Mode        string // free / server
	Tun         bool
	SysProxy    bool
	ChinaDirect bool
	StoredExit  string
	DirectIP    string // 不读系统代理请求的出口
	DirectLoc   string
	DirectErr   string
	ProxyIP     string // 经 7890 代理口的出口 (服务器模式)
	ProxyLoc    string
	ProxyErr    string
	AdapterName string
	AdapterErr  string // 空=网卡已启用且路由已接管
}

func judgeGlobalCheck(in globalCheckInput) (verdict string, ok bool, headline, detail string) {
	cnNote := ""
	if in.ChinaDirect {
		cnNote = "（国内网站按「国内直连」设置本来就直连，不算漏；这次检验查的是国外流量。）"
	}
	if !in.Connected {
		d := "先点大圆按钮连上，再点检验。"
		if in.DirectIP != "" {
			d += fmt.Sprintf("现在不读系统代理的请求出口是 %s%s，这就是你本机真实出口。", in.DirectIP, locSuffix(in.DirectLoc))
		}
		return "not_connected", false, "❌ 还没连上，谈不上全局", d
	}
	if in.DirectErr != "" || in.DirectIP == "" {
		return "failed", false, "❌ 检验请求没通，不能确认全局",
			"不读系统代理的检验请求失败：" + in.DirectErr + "。先确认能上网、连接没断，再点一次检验；还不行点问题反馈把日志发来。"
	}
	global := in.Mode == "free" || in.Tun
	if !global {
		// 系统代理模式：不读系统代理的请求必然绕过 7890，
		// 出口与代理出口不同就是铁证；相同多半是本机出口恰好同 IP，
		// 也不能据此说所有软件都走（网卡没接管）。
		d := fmt.Sprintf("浏览器等读系统代理的软件出口是 %s%s；不读系统代理的请求（命令行、游戏这类）出口是 %s%s，走的是你本机宽带。想让所有软件都走：勾「虚拟网卡（全局模式）」后重新连接，再点检验。%s",
			orDash(in.ProxyIP), locSuffix(in.ProxyLoc), in.DirectIP, locSuffix(in.DirectLoc), cnNote)
		return "sysproxy_only", false, "⚠️ 现在只是系统代理，不是所有软件都走", d
	}
	if in.AdapterErr != "" {
		return "failed", false, "❌ 全局没真生效",
			fmt.Sprintf("虚拟网卡回读没过：%s。不读系统代理的请求出口是 %s%s。确认以管理员运行、没有别的 VPN 占网卡，断开重连后再检验。", in.AdapterErr, in.DirectIP, locSuffix(in.DirectLoc))
	}
	// 网卡路由已接管，再看出口对不对得上：与代理口一致，或与连接时
	// 回读的出口一致 (免费模式无 7890 代理口)，才算数据面真走当前节点。
	matchProxy := in.ProxyIP != "" && in.ProxyIP == in.DirectIP
	matchStored := in.StoredExit != "" && in.StoredExit == in.DirectIP
	if in.Mode == "server" && in.ProxyErr != "" && !matchStored {
		return "failed", false, "❌ 检验没对上，不能确认全局",
			fmt.Sprintf("网卡路由已接管，但经代理口查出口失败（%s），不读系统代理的请求出口是 %s%s，与连接时出口 %s 对不上。断开重连后再检验。", in.ProxyErr, in.DirectIP, locSuffix(in.DirectLoc), orDash(in.StoredExit))
	}
	if !matchProxy && !matchStored {
		return "failed", false, "❌ 全局没真生效（出口对不上）",
			fmt.Sprintf("网卡路由已接管，但不读系统代理的请求出口是 %s%s，代理出口是 %s%s，两边不一致，说明有流量没走当前节点。断开重连后再检验；还这样点问题反馈发日志。", in.DirectIP, locSuffix(in.DirectLoc), orDash(in.ProxyIP), locSuffix(in.ProxyLoc))
	}
	return "global", true, "✅ 所有软件都走当前节点（全局已生效，任意节点都可全局）",
		fmt.Sprintf("不读系统代理的请求（命令行、游戏这类软件同理）出口也是 %s%s，和浏览器一致；虚拟网卡 %s 已启用、路由已接管整机流量。%s", in.DirectIP, locSuffix(in.DirectLoc), in.AdapterName, cnNote)
}

func locSuffix(loc string) string {
	if loc == "" {
		return ""
	}
	return "（" + loc + "）"
}

func orDash(s string) string {
	if s == "" {
		return "没查到"
	}
	return s
}

// apiCheckGlobal 一键检验：直连探活与代理探活并行，网卡回读随后。
func apiCheckGlobal(w http.ResponseWriter, r *http.Request) {
	st.mu.Lock()
	in := globalCheckInput{
		Connected: st.Connected, Mode: st.Mode, Tun: st.Opts.TUN,
		SysProxy: st.Opts.SysProxy, ChinaDirect: st.Opts.ChinaDirect,
		StoredExit: st.ExitIP,
	}
	st.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// probeDirect 的 Transport.Proxy=nil：不读系统代理、
		// 不读环境变量代理，模拟不读系统代理的软件。
		exit, err := probeDirect(ctx)
		if err != nil {
			in.DirectErr = err.Error()
			return
		}
		in.DirectIP, in.DirectLoc = exit["ip"], exit["loc"]
	}()
	if in.Connected && in.Mode == "server" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			exit, err := probeViaProxy(ctx)
			if err != nil {
				in.ProxyErr = err.Error()
				return
			}
			in.ProxyIP, in.ProxyLoc = exit["ip"], exit["loc"]
		}()
	}
	wg.Wait()

	// 网卡/路由回读：只在声称全局时查，系统代理模式不拿网卡判。
	if in.Connected && (in.Mode == "free" || in.Tun) {
		if in.Mode == "free" {
			in.AdapterName = "LaobingHomeIP"
			if err := checkTunAdapter(in.AdapterName); err != nil {
				in.AdapterErr = err.Error()
			}
		} else {
			in.AdapterName = mihomoTunDevice
			if err := verifyTunOnce(ctx); err != nil {
				in.AdapterErr = err.Error()
			}
		}
	}

	verdict, ok, headline, detail := judgeGlobalCheck(in)

	// 检验结果回写状态栏口径：全局通过/没生效都以实测为准，
	// 不再只靠连接当时的回读 (中途网卡被别的程序抢了也能发现)。
	if in.Connected && (in.Mode == "free" || in.Tun) {
		st.mu.Lock()
		st.TunEffective = ok
		st.TunDetail = strings.TrimPrefix(headline, "✅ ")
		st.TunDetail = strings.TrimPrefix(st.TunDetail, "❌ ")
		if ok {
			st.ExitIP, st.Country = in.DirectIP, in.DirectLoc
		}
		st.mu.Unlock()
	}

	jsonOut(w, map[string]any{
		"ok": ok, "verdict": verdict, "headline": headline, "detail": detail,
		"direct_ip": in.DirectIP, "direct_loc": in.DirectLoc, "direct_error": in.DirectErr,
		"proxy_ip": in.ProxyIP, "proxy_loc": in.ProxyLoc, "proxy_error": in.ProxyErr,
		"stored_exit": in.StoredExit, "adapter": in.AdapterName,
		"adapter_ok": in.AdapterErr == "", "adapter_error": in.AdapterErr,
		"mode": in.Mode, "tun": in.Tun, "china_direct": in.ChinaDirect,
	})
}
