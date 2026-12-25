# 云上老兵·家宽版 Windows

没服务器，永久免费用纯净家庭宽带；有免费 VPS，电脑上直接切出口国家。

这是「云上老兵·家宽版」的 Windows 客户端，解压即用，内核随包，不用装一堆软件。

## 下载

到 [Releases](https://github.com/zjh012600/laobing-homeip-windows/releases) 下载最新版 zip，解压后双击 `laobing-homeip-windows.exe`。

> 免费连接和虚拟网卡（全局模式）需要管理员权限，程序会弹确认，点「是」即可。

## 三种用法

### 1. 免费连接（没服务器选这里）

打开就能用，不用注册、不用绑卡。点大圆按钮一键连接：先经 Cloudflare WARP 前置连日本筑波大学志愿者网络（VPNGate）的家庭宽带节点，不通自动换台、自动回退直连。也可以点列表里某一台连那台。

免费节点是志愿者分享的，高峰期可能不稳定、出口 IP 会变，临时用、日常刷没问题；要固定 IP 长期养号，请用自己的服务器配对。

### 2. 服务器配对（有自己的 VPS 选这里）

先在 VPS 上装家宽版服务端：https://github.com/zjh012600/laobing-homeip

然后：打开面板 → 节点订阅 → 复制链接 → 粘贴到本程序「设置」页的配对框 → 拉取节点。连上后可以在程序里直接换出口国家，不用断开重连。

标红的「直连」协议出口是服务器 IP，不是家宽，程序会明说，不忽悠。

### 3. 导入链接

机场订阅、别人分享的节点链接都能粘：支持订阅链接，以及 vless / vmess / hy2 / tuic / anytls / ss / trojan / socks5 等单节点链接，一次可粘多条。分组显示，可更新订阅、改名、删除。

## 常用功能

- **一键测速（真连接）**：真握手 + 真请求经节点验证，通一个显示一个；主显「延迟（到服务器）」，不通明说不通；测完自动按延时排序。
- **国内直连**（默认开）：中国大陆域名和 IP 直连不绕路，海外走节点。分流规则带 `no-resolve`，国外域名不会被国内 DNS 误判直连。
- **系统代理（默认）**：只管读系统代理的软件（浏览器等），不用管理员权限。
- **虚拟网卡（全局模式）**：所有软件都走当前节点（任意节点都可全局，不只家宽），需要管理员权限。勾选时会弹确认提权；连接后程序回读网卡和路由，验活通过才报生效，不报假通。
- **断线保护**：宁可断网，绝不回落机房 IP（服务器配对页）。
- **问题反馈**：界面右上角橙色按钮，点一下自动复制版本和日志并打开反馈页，粘贴即可。

## 怎么检验全局模式真生效

手动验法：开命令行 cmd 后输入 `curl ipinfo.io`，出口是节点 IP 就是全局生效；是本机 IP 就是没生效。也可以点程序里的「🔍 检验全局」按钮。

## 反馈问题

https://laobing.loveyaogu.com/posts/homeip-app-feedback.html

不用注册账号，把日志贴上去就行。贴出来的日志会在前台脱敏，原文只有管理员能看。

## 配套

- 服务端（装在 VPS 上）：https://github.com/zjh012600/laobing-homeip
- 安卓版：https://github.com/zjh012600/laobing-homeip-app
- 博客：https://laobing.loveyaogu.com

## 从源码构建

需要 Go。图标等二进制文件以 base64 放在 `app/assets/`，先解码再构建：

```powershell
cd app
certutil -decode assets\icon.png.b64 icon.png
certutil -decode assets\icon.ico.b64 icon.ico
certutil -decode assets\rsrc.syso.b64 rsrc.syso
$env:GOOS="windows"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -ldflags "-H windowsgui" -o laobing-homeip-windows.exe .
```

运行时还需要 `kernels/` 目录（mihomo / usque / openvpn 等内核与规则库），Release 的 zip 里已带齐。

## 许可证

GPL-3.0。内核组件各归其原许可证（mihomo、usque、OpenVPN 等）。
