package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// v0.6.16 按名称排序: 按钮/记住/测速完不静默改序文案在位,
// 自然序比较器真跑 node 验证 lb2<lb10、家宽/直连分组整齐、同名稳定。
func TestSortByNameUI(t *testing.T) {
	raw, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	ui := string(raw)
	for _, want := range []string{
		"按名称排序", "sortByName(true)", "function nameCmp",
		"saveListOpen('sortname',true)", "if(listOpen.sortname)sortMode='name'",
		"已保持名称排序", "测完自动按延时排序（选了名称排序则保持名称序）",
		"nameCmp(a.r.Name,b.r.Name)||a.i-b.i",
	} {
		if !strings.Contains(ui, want) {
			t.Errorf("ui.html 缺 %q", want)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("无 node, 跳过自然序真跑")
	}
	start := strings.Index(ui, "function nameCmp")
	end := strings.Index(ui, "function sortByName")
	if start < 0 || end <= start {
		t.Fatal("nameCmp 函数提取失败")
	}
	js := ui[start:end] + `
let rows=['云上老兵-VMess WS-家宽 · 优选 lb10','云上老兵-VMess WS-家宽 · 优选 lb2',
'云上老兵-VMess WS-家宽 · 优选 lb1','云上老兵-VLESS HTTPUpgrade-直连极速 · 优选 lb8',
'云上老兵-VLESS HTTPUpgrade-直连极速','云上老兵-VMess WS-家宽'];
let idx=rows.map((n,i)=>({n,i}));
idx.sort((a,b)=>nameCmp(a.n,b.n)||a.i-b.i);
console.log(idx.map(x=>x.n).join('|'));
if(nameCmp('lb2','lb10')>=0)process.exit(2);
if(nameCmp('a01','a1')!==0)process.exit(3);
`
	out, err := exec.Command(node, "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("node 自然序验证失败: %v %s", err, out)
	}
	got := strings.TrimSpace(string(out))
	want := strings.Join([]string{
		"云上老兵-VLESS HTTPUpgrade-直连极速",
		"云上老兵-VLESS HTTPUpgrade-直连极速 · 优选 lb8",
		"云上老兵-VMess WS-家宽",
		"云上老兵-VMess WS-家宽 · 优选 lb1",
		"云上老兵-VMess WS-家宽 · 优选 lb2",
		"云上老兵-VMess WS-家宽 · 优选 lb10",
	}, "|")
	if got != want {
		t.Errorf("自然序结果不对:\n got %s\nwant %s", got, want)
	}
}
