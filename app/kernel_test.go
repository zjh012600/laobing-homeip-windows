package main

import (
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sampleOvpn = "client\ndev tun\nproto tcp\nremote 219.100.37.84 443\n" +
	"resolv-retry infinite\ntun-mtu 1400\nsocks-proxy 10.0.0.1 9999\n" +
	"cipher AES-128-CBC\nauth SHA1\nauth-user-pass\n" +
	"<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n" +
	"<cert>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</cert>\n" +
	"<key>\n-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n</key>\n"

func TestBuildOpenVPNConfigWarpFront(t *testing.T) {
	// v0.4.0 转发器法：remote 改指本地转发口，不写 socks-proxy
	cfg, err := buildOpenVPNConfig(sampleOvpn, true, 18081)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "remote 127.0.0.1 18081\n") {
		t.Fatalf("remote must point at forwarder\n%s", cfg)
	}
	if strings.Contains(cfg, "219.100.37.84") || strings.Contains(cfg, "socks-proxy") ||
		strings.Contains(cfg, "10.0.0.1 9999") {
		t.Fatalf("node addr / socks-proxy must not remain in warp config\n%s", cfg)
	}
	for _, want := range []string{"proto tcp-client\n", "connect-retry-max 2",
		"tun-mtu 1200", "mssfix 1160", "route 162.159.192.0", "resolv-retry 0"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("missing %s\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "resolv-retry infinite") || strings.Count(cfg, "tun-mtu") != 1 ||
		strings.Count(cfg, "proto ") != 1 {
		t.Fatalf("duplicate/stale options\n%s", cfg)
	}
	if host, port := ovpnRemoteTarget(sampleOvpn); host != "219.100.37.84" || port != 443 {
		t.Fatalf("remote target = %s:%d", host, port)
	}
}

func TestBuildOpenVPNConfigDirect(t *testing.T) {
	cfg, err := buildOpenVPNConfig(sampleOvpn, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "socks-proxy") {
		t.Fatalf("direct phase must not add socks-proxy\n%s", cfg)
	}
	for _, want := range []string{"tun-mtu 1400", "mssfix 1360", "remote 219.100.37.84 443"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("missing %s\n%s", want, cfg)
		}
	}
}

func TestBuildOpenVPNConfigWarpPortRequired(t *testing.T) {
	if _, err := buildOpenVPNConfig(sampleOvpn, true, 0); err == nil {
		t.Fatal("warp phase with fwd port 0 must error")
	}
	if _, err := buildOpenVPNConfig("client\ndev tun\n", true, 18081); err == nil {
		t.Fatal("warp phase without remote must error")
	}
}

func TestBuildOpenVPNConfigProtoTcpClient(t *testing.T) {
	src := "client\ndev tun\nproto tcp\nremote 219.100.37.84 443 udp\n" +
		"<ca>\nMIIB\n</ca>\n"
	cfg, err := buildOpenVPNConfig(src, true, 2882)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "proto tcp-client\n") || strings.Count(cfg, "proto ") != 1 {
		t.Fatalf("proto must be normalized to tcp-client once\n%s", cfg)
	}
	if strings.Contains(cfg, "443 udp") || !strings.Contains(cfg, "remote 127.0.0.1 2882\n") {
		t.Fatalf("remote must be rewritten to forwarder without proto override\n%s", cfg)
	}
	direct, err := buildOpenVPNConfig(src, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(direct, "443 udp") || !strings.Contains(direct, "remote 219.100.37.84 443\n") {
		t.Fatalf("direct remote proto override must be stripped\n%s", direct)
	}
}

func TestOpenvpnSocksBypassed(t *testing.T) {
	direct := "Attempting to establish TCP connection with [AF_INET]219.100.37.84:443"
	if !openvpnSocksBypassed(direct, "219.100.37.84", 2882) {
		t.Fatal("direct attempt in warp phase must be flagged")
	}
	via := "Attempting to establish TCP connection with [AF_INET]127.0.0.1:2882\n" +
		"[转发器] 经WARP连 219.100.37.84:443 成功，透传中"
	if openvpnSocksBypassed(via, "219.100.37.84", 2882) {
		t.Fatal("forwarder attempt must not be flagged (forwarder log line is not direct evidence)")
	}
}

// 假 socks5 服务：记录 CONNECT 形式并回显，验转发器拨号用 IP 形式且透传通
func TestDialViaSocks5AndForwarder(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	echoPort := echo.Addr().(*net.TCPAddr).Port

	var gotReq []byte
	socks, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	go func() {
		for {
			c, err := socks.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 262)
				n, _ := c.Read(buf)
				_ = n
				c.Write([]byte{5, 0})
				n, _ = c.Read(buf)
				gotReq = append([]byte(nil), buf[:n]...)
				up, err := net.Dial("tcp", echo.Addr().String())
				if err != nil {
					return
				}
				defer up.Close()
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				go io.Copy(up, c)
				io.Copy(c, up)
			}(c)
		}
	}()
	socksPort := socks.Addr().(*net.TCPAddr).Port

	// 直接验 dialViaSocks5
	conn, err := dialViaSocks5(socksPort, "127.0.0.1", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo via socks failed: %v %q", err, buf)
	}
	// CONNECT 必须是 IP 形式 atyp=1，不是域名形式装 IP 字符串
	if len(gotReq) != 10 || gotReq[3] != 1 {
		t.Fatalf("CONNECT must use IPv4 atyp=1, got % x", gotReq)
	}

	// 再验转发器整链：连转发口 -> 经 socks -> echo
	k := &Kernel{dir: t.TempDir()}
	fwdPort, err := k.startForwarder(socksPort, "127.0.0.1", echoPort)
	if err != nil {
		t.Fatal(err)
	}
	defer k.stopForwarder()
	fc, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdPort)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	fc.SetDeadline(time.Now().Add(3 * time.Second))
	fc.Write([]byte("pong"))
	if _, err := io.ReadFull(fc, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("echo via forwarder failed: %v %q", err, buf)
	}
}
