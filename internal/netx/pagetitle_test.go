package netx

import (
	"net/http"
	"testing"
)

// PageTitle 是 webtitle / PoC 判定里最常见的文本来源，边界都在这里：
// 大小写标签、实体、混进来的子标签、超长、GBK 页面。
func TestPageTitle(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"简单", `<html><head><title>Simple</title></head></html>`, "Simple"},
		{"大写标签", `<TITLE>Upper</TITLE>`, "Upper"},
		{"带属性", `<title lang="zh">Attr</title>`, "Attr"},
		{"实体", `<title>A &amp; B &lt;x&gt;</title>`, "A & B <x>"},
		{"&nbsp;", `<title>a&nbsp;b</title>`, "a b"},
		{"嵌标签", `<title>x<b>y</b>z</title>`, "xyz"},
		{"多空白", "<title>  a\n\t b  </title>", "a b"},
		{"中文", `<title>中文标题 测试</title>`, "中文标题 测试"},
		{"没有 title", `<html><body>hi</body></html>`, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := PageTitle([]byte(c.body), nil); got != c.want {
				t.Fatalf("PageTitle = %q, want %q", got, c.want)
			}
		})
	}
}

// 超长标题按 rune 截断：按字节截会把多字节字符切成半个，终端上直接是乱码。
func TestPageTitleTruncatesByRune(t *testing.T) {
	long := ""
	for i := 0; i < 200; i++ {
		long += "中"
	}
	got := PageTitle([]byte("<title>"+long+"</title>"), nil)
	if n := len([]rune(got)); n != 120 {
		t.Fatalf("截断后 rune 数 = %d, want 120", n)
	}
	for _, r := range got {
		if r == '\uFFFD' {
			t.Fatal("截断产生了半个字符（U+FFFD）")
		}
	}
}

func TestPageTitleGBK(t *testing.T) {
	// "中文" 的 GBK 编码
	body := append([]byte(`<html><head><meta charset="gbk"><title>`), 0xD6, 0xD0, 0xCE, 0xC4)
	body = append(body, []byte(`</title></head></html>`)...)
	if got := PageTitle(body, http.Header{}); got != "中文" {
		t.Fatalf("GBK 标题解码错误: %q", got)
	}
}
