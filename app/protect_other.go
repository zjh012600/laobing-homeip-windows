//go:build !windows

package main

import "fmt"

// 非 Windows 仅供桌面开发/单测：无 DPAPI，明文加标记前缀 (正式包只发 Windows)。
func protectBytes(raw []byte) ([]byte, error) {
	return append([]byte("PLAIN1:"), raw...), nil
}

func unprotectBytes(enc []byte) ([]byte, error) {
	const prefix = "PLAIN1:"
	if len(enc) < len(prefix) || string(enc[:len(prefix)]) != prefix {
		return nil, fmt.Errorf("状态文件格式不对")
	}
	return enc[len(prefix):], nil
}

func isAdmin() bool { return true }
