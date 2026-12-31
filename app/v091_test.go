package main

// v0.6.21-beta 回归 (2026-12-31 Wendy 反馈)：
// 自家面板订阅短链拉取失败时，旧版把订阅链接本身当 http 代理节点
// 导入，只出 1 个假节点，连它拿面板网页当代理、面板回 501。
// 修：面板短链/带路径的订阅地址拉不到就明说原因，不生成假节点；
// 真 http 代理单节点链接 (无路径) 仍可导入；拉订阅走代理候选。

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPanelSubLinkFetchFailNoFakeHttpNode(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	link := srv.URL + "/s/0123456789abcdef0123456789abcdef"
	res, err := importText(link)
	if err == nil {
		t.Fatalf("面板短链拉不到应报错，却导入了 %d 个节点: %+v", len(res.Proxies), res.Proxies)
	}
	if len(res.Proxies) != 0 {
		t.Errorf("不应生成假节点，got %+v", res.Proxies)
	}
	if !strings.Contains(err.Error(), "订阅原文") {
		t.Errorf("报错应给 base64 原文兜底办法，got %v", err)
	}
}

func TestGenericSubURLWithPathFetchFailNoFakeHttpNode(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	res, err := importText(srv.URL + "/subscribe?token=abc")
	if err == nil {
		t.Fatalf("带路径订阅地址拉不到应报错，却导入了 %+v", res.Proxies)
	}
	if len(res.Proxies) != 0 {
		t.Errorf("不应生成假节点，got %+v", res.Proxies)
	}
}

func TestPlainHttpProxyLinkStillImports(t *testing.T) {
	// 无路径的 http 代理单节点：拉取必失败 (端口 1)，走单节点兜底
	res, err := importText("http://user:pass@127.0.0.1:1#myproxy")
	if err != nil {
		t.Fatalf("http 代理单节点应可导入: %v", err)
	}
	if len(res.Proxies) != 1 || res.Proxies[0].Type != "http" {
		t.Errorf("got %+v", res.Proxies)
	}
}

func TestPanelSubLinkSuccessImportsAllNodes(t *testing.T) {
	links := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@1.2.3.4:21001?encryption=none&security=reality&sni=example.com&fp=chrome&pbk=abc&sid=01&type=tcp#vless-node",
		"hysteria2://pass@1.2.3.4:21003?sni=example.com&insecure=1#hy2-node",
		"anytls://pass@1.2.3.4:21005?sni=example.com&insecure=1#anytls-node",
	}, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(links))))
	}))
	defer srv.Close()
	res, err := importText(srv.URL + "/s/0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("面板短链拉取成功应导入: %v", err)
	}
	if res.Kind != "panel" || len(res.Proxies) != 3 {
		t.Errorf("kind=%s nodes=%d %+v", res.Kind, len(res.Proxies), res.Proxies)
	}
}

func TestFriendlyFetchErrorCert(t *testing.T) {
	got := friendlyFetchError(errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority"))
	if !strings.Contains(got, "证书校验没过") {
		t.Errorf("got %s", got)
	}
	if friendlyFetchError(nil) != "" {
		t.Error("nil 应返回空串")
	}
}
