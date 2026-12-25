//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

// DPAPI 当前用户加密：状态文件被拷走也解不开，订阅链接不明文落盘。
var (
	crypt32              = syscall.NewLazyDLL("crypt32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
	procLocalFree        = kernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func blobOf(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

func cryptCall(proc *syscall.LazyProc, in []byte) ([]byte, error) {
	inBlob := blobOf(in)
	var outBlob dataBlob
	r, _, err := proc.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r == 0 {
		return nil, fmt.Errorf("DPAPI 失败: %v", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}

func protectBytes(raw []byte) ([]byte, error) {
	enc, err := cryptCall(procCryptProtectData, raw)
	if err != nil {
		return nil, err
	}
	return append([]byte("DPAPI1:"), enc...), nil
}

func unprotectBytes(enc []byte) ([]byte, error) {
	const prefix = "DPAPI1:"
	if len(enc) < len(prefix) || string(enc[:len(prefix)]) != prefix {
		return nil, fmt.Errorf("状态文件格式不对")
	}
	return cryptCall(procCryptUnprotect, enc[len(prefix):])
}

// isAdmin 免费直连/虚拟网卡要建 wintun 网卡，非管理员提前明说，不等超时
func isAdmin() bool {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()
	var elevated uint32
	var retLen uint32
	err = syscall.GetTokenInformation(token, syscall.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &retLen)
	return err == nil && elevated != 0
}
