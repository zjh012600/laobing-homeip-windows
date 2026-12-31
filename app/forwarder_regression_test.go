package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// v0.4.2 回归：StartOpenVPN 先起转发器再 start("openvpn")，旧版 start 内部
// k.stop("openvpn") 连带关掉转发器监听，真机 Attempting 本地转发口后
// 无人 accept、转发器零记录。用假 openvpn 脚本真连本地转发口验整链：
// 假 openvpn -> 转发器 -> 假 socks -> echo，日志须有监听/收到/成功三行。
func TestStartOpenVPNKeepsForwarderAlive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake openvpn script is unix-only")
	}
	// echo 目标
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	// 假 socks5：接受 CONNECT 后拨 echo 透传
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 512)
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				skip := 4
				if buf[3] == 3 {
					io.ReadFull(c, buf[:1])
					skip = int(buf[0])
				}
				io.ReadFull(c, buf[:skip+2])
				up, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", echoPort))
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
	socksPort := socksLn.Addr().(*net.TCPAddr).Port

	dir := t.TempDir()
	for _, dll := range []string{"libssl-3-x64.dll", "libcrypto-3-x64.dll", "libpkcs11-helper-1.dll", "wintun.dll"} {
		os.WriteFile(filepath.Join(dir, dll), []byte("x"), 0o600)
	}
	// 假 openvpn：读配置 remote，真连转发口，发数据等回显，再报完成
	script := "#!/bin/bash\n" +
		"cfg=\"$2\"\n" +
		"port=$(awk '$1==\"remote\"{print $3}' \"$cfg\")\n" +
		"echo \"Attempting to establish TCP connection with [AF_INET]127.0.0.1:$port\"\n" +
		"exec 3<>/dev/tcp/127.0.0.1/$port\n" +
		"echo hello >&3\n" +
		"read -r line <&3\n" +
		"echo \"echo-back:$line\"\n" +
		"echo \"Initialization Sequence Completed\"\n" +
		"sleep 5\n"
	if err := os.WriteFile(filepath.Join(dir, "openvpn"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	kk := &Kernel{dir: dir, procs: map[string]*exec.Cmd{}, done: map[string]chan struct{}{},
		exitErr: map[string]error{}, logOffset: map[string]int64{}, warpPort: socksPort}
	defer kk.StopAll()
	cfg := strings.Replace(sampleOvpn, "219.100.37.84", "127.0.0.1", 1)
	cfg = strings.Replace(cfg, "remote 127.0.0.1 443", fmt.Sprintf("remote 127.0.0.1 %d", echoPort), 1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := kk.StartOpenVPN(ctx, cfg, true, true, false, "test"); err != nil {
		t.Fatalf("StartOpenVPN: %v\nlog:\n%s", err, kk.logTailN("openvpn", 50))
	}
	fwd := kk.forwarderLines(60)
	for _, want := range []string{"已监听", "收到 openvpn 连接", "成功，透传中"} {
		if !strings.Contains(fwd, want) {
			t.Fatalf("forwarder log missing %q:\n%s", want, fwd)
		}
	}
	if seg := kk.logSegment("openvpn"); !strings.Contains(seg, "echo-back:") {
		t.Fatalf("data plane via forwarder broken:\n%s", seg)
	}
}

func TestOvpnProgressRank(t *testing.T) {
	if ovpnProgressRank("Attempting to establish TCP connection") != 1 {
		t.Fatal("attempt rank")
	}
	// PUSH_REQUEST 重发不算进展，等级停在 Peer Connection Initiated
	s := "TCP connection established\nPeer Connection Initiated\nSENT CONTROL 'PUSH_REQUEST'\nSENT CONTROL 'PUSH_REQUEST'"
	if r := ovpnProgressRank(s); r != 7 {
		t.Fatalf("push_request must not advance rank, got %d", r)
	}
}
