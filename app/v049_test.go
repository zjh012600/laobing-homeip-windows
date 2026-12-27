package main

import (
	"os"
	"strings"
	"testing"
)

// v0.4.9 UI：三日志默认折叠、节点国旗全覆盖、反馈按钮明显位置
func TestV049UI(t *testing.T) {
	b, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	ui := string(b)
	// 三日志区默认收起：details 无 open，调试可展开
	for _, id := range []string{"progbox", "fwdbox", "kernbox"} {
		if !strings.Contains(ui, `<details class="logbox" id="`+id+`">`) {
			t.Errorf("日志区 %s 应为默认折叠 details", id)
		}
	}
	if strings.Contains(ui, "<details open>") {
		t.Error("不应再有默认展开的日志 details")
	}
	// 一键复制保留：全部 + 每份
	for _, want := range []string{"copyAllLogs()", "copyLog('proglog')", "copyLog('fwdlog')", "copyLog('kernlog')", "一键复制全部日志"} {
		if !strings.Contains(ui, want) {
			t.Errorf("缺复制入口 %s", want)
		}
	}
	// 失败自动展开日志引导反馈
	if !strings.Contains(ui, "e.open=true") {
		t.Error("连接失败应自动展开日志")
	}
	// 国旗：免费行/服务器导入行/状态当前节点/出口网格节点
	for _, want := range []string{
		"flag(n.CountryShort)",       // 免费节点行
		"flagForName(x.r.Name)",      // 服务器/导入节点行
		"flagForName(conn.selected)", // 状态当前节点
		"flag(c.code)",               // 出口国家网格
		"flag(n.country_code)",       // 出口节点行
		"flag(s.country)",            // 状态出口
		"flagForName(g.name)",        // 分组标题
	} {
		if !strings.Contains(ui, want) {
			t.Errorf("缺国旗覆盖 %s", want)
		}
	}
	// 反馈按钮明显位置：吸顶栏 + 左导航 + 设置页，链博客反馈页带版本/日志复制
	if strings.Count(ui, "💬 问题反馈") < 3 {
		t.Error("反馈按钮应在吸顶/导航/设置三处出现")
	}
	if !strings.Contains(ui, `id="feedbackbtn"`) ||
		!strings.Contains(ui, "laobing.loveyaogu.com/posts/homeip-app-feedback.html") ||
		!strings.Contains(ui, "diagText()") {
		t.Error("反馈应链博客反馈页并自动复制版本+日志")
	}
	if compareVersions(version, "0.6.5") < 0 {
		t.Errorf("version=%s want 0.6.5", version)
	}
}

func TestV049FlagEmoji(t *testing.T) {
	if flagEmoji("JP") != "🇯🇵" || flagEmoji("kr") != "🇰🇷" {
		t.Errorf("flagEmoji JP/KR 不对: %q %q", flagEmoji("JP"), flagEmoji("kr"))
	}
	if flagEmoji("") != "🌐" || flagEmoji("J1") != "🌐" {
		t.Error("未知代码应回 🌐")
	}
}
