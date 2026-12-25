package main

import (
	"os"
	"strings"
	"testing"
)

func TestV050FlagImages(t *testing.T) {
	b, _ := os.ReadFile("ui.html")
	s := string(b)
	for _, want := range []string{"const FLAGS=", "data:image/svg+xml,", "flagimg",
		"flag(n.CountryShort)", "flag(c.code)", "flag(n.country_code)",
		"flagForName(x.r.Name)", "stripFlagEmoji", "discbtn", "disconnectNow"} {
		if !strings.Contains(s, want) {
			t.Errorf("ui.html 缺 %s", want)
		}
	}
	if strings.Contains(s, "fromCodePoint(0x1F1E6") {
		t.Error("国旗仍走 emoji 拼字，Win10 不渲染")
	}
	for _, cc := range []string{`"JP"`, `"KR"`, `"US"`, `"RU"`, `"TH"`} {
		if !strings.Contains(s, cc+":") {
			t.Errorf("FLAGS 缺 %s", cc)
		}
	}
}

func TestV050DisconnectCleanup(t *testing.T) {
	kb, _ := os.ReadFile("kernel.go")
	for _, want := range []string{"cleanupResidualKernels()", "cleanupNetwork()", "stopForwarder()"} {
		if !strings.Contains(string(kb), want) {
			t.Errorf("StopAll 缺 %s", want)
		}
	}
	wb, _ := os.ReadFile("wintun_windows.go")
	for _, want := range []string{"LaobingHomeIP*", "Remove-NetRoute", "usque.exe",
		"route delete 0.0.0.0", "route delete 128.0.0.0"} {
		if !strings.Contains(string(wb), want) {
			t.Errorf("cleanupNetwork 缺 %s", want)
		}
	}
}
