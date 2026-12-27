package main

import "strings"

// 服务器直连警示 (v0.3.10)：自家面板六协议默认 Hy2 与 VLESS HTTPUpgrade 直连（出口是服务器
// 机房 IP）、其余走家宽，且逐协议可在面板切换出口。切换后节点名随之
// 变化（面板命名 云上老兵-<协议>-直连极速 / 云上老兵-<协议>-家宽），
// 所以判定以节点名后缀为准，不能只看协议：Hy2 切到家宽不标，
// VLESS 等切到直连要标。导入的机场/分享节点没有这套命名，
// 判不出出口是不是家宽，一律不标，免得误报；只有完整带自家命名
// 后缀的（比如把面板单节点链接粘进导入框）才算判得准，照样标。
func serverDirectExit(kind string, p Proxy) bool {
	name := strings.TrimSpace(p.Name)
	// 重名去重后缀「 (2)」不影响判定
	if i := strings.LastIndex(name, " ("); i > 0 && strings.HasSuffix(name, ")") {
		if digits := name[i+2 : len(name)-1]; digits != "" && strings.Trim(digits, "0123456789") == "" {
			name = name[:i]
		}
	}
	if strings.HasPrefix(name, "云上老兵-") {
		if strings.HasSuffix(name, "-家宽") {
			return false
		}
		if strings.HasSuffix(name, "-直连极速") {
			return true
		}
	}
	// 配对组里名字没带出口标签时按面板默认兜底：Hy2 与 HTTPUpgrade
	// 默认直连，其余协议默认家宽；名字里明说家宽的绝不标。
	if kind == "panel" && (p.Type == "hysteria2" || p.HttpUpgrade || p.Network == "httpupgrade") && !strings.Contains(name, "家宽") {
		return true
	}
	return false
}
