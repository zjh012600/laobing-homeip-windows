package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v0.6.20-beta 回归 (2026-12-31 00:26 反馈，Windows v0.6.19 免费连接)：
// 清单只拉到 17 台（全挤同一簇日本节点），WARP 10 台 + 直连 8 台全灭。
// 根因：六源竞速先到先得，镜像产出的小清单最快返回，把新鲜大清单挡掉。
// 修复：台数 ≥40 先到先得；小清单先到时多等 3 秒收其余源，取台数最多。

func v090CSV(n int) string {
	var b strings.Builder
	b.WriteString("*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "h%d,10.0.0.%d,%d,10,1000,Japan,JP,1,1,1,1,2weeks,DNC,msg,QUJD\n", i, i+1, 1000-i)
	}
	return b.String()
}

func TestV090SmallListWaitsForBigger(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, v090CSV(17))
	}))
	defer small.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond) // 大清单稍慢到
		fmt.Fprint(w, v090CSV(90))
	}))
	defer big.Close()
	old := vpngateSources
	vpngateSources = []string{small.URL, big.URL}
	defer func() { vpngateSources = old }()
	nodeCache, nodeCacheAt = nil, time.Time{}
	nodes, src, err := fetchNodesRace(context.Background(), nil)
	if err != nil {
		t.Fatalf("竞速不应报错: %v", err)
	}
	if len(nodes) != 90 || src != big.URL {
		t.Errorf("小清单先到应等大清单择优，got %d 台 src=%s", len(nodes), src)
	}
}

func TestV090OnlySmallListStillWorks(t *testing.T) {
	t.Setenv("LAOBING_STATE_DIR", t.TempDir())
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, v090CSV(17))
	}))
	defer small.Close()
	old := vpngateSources
	vpngateSources = []string{small.URL, "http://127.0.0.1:1/dead.csv"}
	defer func() { vpngateSources = old }()
	nodeCache, nodeCacheAt = nil, time.Time{}
	start := time.Now()
	nodes, _, err := fetchNodesRace(context.Background(), nil)
	if err != nil || len(nodes) != 17 {
		t.Fatalf("只有小清单时应照用，got %d 台 err=%v", len(nodes), err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("源都回完后不应干等宽限期，耗时 %v", time.Since(start))
	}
}
