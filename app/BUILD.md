# 构建（Windows 版）

需要 Go 1.23（与历版构建一致）。在本目录 `app/` 下：

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -ldflags "-H=windowsgui" -o ../build-v070/laobing-homeip-windows.exe .
```

**`-H=windowsgui` 勿删**：主 exe 必须是 GUI 子系统（PE subsystem=2），
否则启动常驻黑色控制台窗口（v0.6.8 及以前历版漏带此参数，用户真机截图实证，
v0.6.9 修复）。仓库 README 的构建命令一直写着它，实际打包时漏了，以本文件为准。

其它参数保持历版原样：不加 `-s -w`（历版 exe 带符号表）。

图标资源 `rsrc.syso` 在本目录，go build 自动链入，勿删勿改名。

## 打包 zip

zip 结构（与历版一致）：根目录放 `laobing-homeip-windows.exe`，
`kernels/` 放全部内核文件（mihomo / usque / openvpn / tapctl 与
geoip.metadb、geosite.dat、wintun.dll 及 OpenVPN 的 dll），
kernels 内容跨版不变时直接沿用上一版 `build-vXXX/kernels/`。

包名带版本号：`laobing-homeip-windows-v<版本>.zip`，放上一级目录；
构建目录 `build-v<版本去点>/`（如 v0.6.10 → `build-v070/`）。

## 发版前验证

- `go test ./...` 全过；`GOOS=windows GOARCH=amd64 go vet ./...` 过。
- 新 exe PE subsystem 读回 =2（GUI），exe 内版本串与 `main.go` 的
  `version` const 一致。
- zip 清单与上一版逐项对齐（exe + kernels/ 全部文件）。
- 真机验：启动无黑窗口、托盘与浏览器主窗口正常打开；
  删配置模拟首次使用首跑（注册 WARP + 免费连接）通。
