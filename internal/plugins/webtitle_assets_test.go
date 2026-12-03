package plugins

import (
	"net/url"
	"testing"
)

// TestResolveSameOrigin 只认同源 http(s) 资源：跨源 CDN、data:/javascript: 一律不抓。
func TestResolveSameOrigin(t *testing.T) {
	base, _ := url.Parse("http://10.0.0.5:8080/admin/")
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"/static/js/app.js", "http://10.0.0.5:8080/static/js/app.js", true},
		{"js/app.js", "http://10.0.0.5:8080/admin/js/app.js", true},
		{"//10.0.0.5:8080/x.js", "http://10.0.0.5:8080/x.js", true},
		{"http://10.0.0.5:8080/x.js", "http://10.0.0.5:8080/x.js", true},
		{"https://cdn.example.com/vue.js", "", false},
		{"data:text/javascript,var a=1", "", false},
		{"javascript:void(0)", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := resolveSameOrigin(base, c.in)
		if ok != c.ok || got != c.want {
			t.Fatalf("resolveSameOrigin(%q) = %q,%v，期望 %q,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// TestAssetRefExtraction 首页里的 <script src> 与 <link rel=stylesheet href> 都要能被抓出来。
func TestAssetRefExtraction(t *testing.T) {
	body := []byte(`<html><head>
<link rel="stylesheet" href="/static/css/app.css">
<link rel="icon" href="/favicon.ico">
<script src="/static/js/vue.global.prod.3.4.21.js"></script>
<script src='/static/js/jquery.min.js'></script>
<script>var inline = 1;</script>
</head></html>`)

	var scripts []string
	for _, m := range scriptSrcRe.FindAllSubmatch(body, -1) {
		scripts = append(scripts, string(m[1]))
	}
	if len(scripts) != 2 || scripts[0] != "/static/js/vue.global.prod.3.4.21.js" || scripts[1] != "/static/js/jquery.min.js" {
		t.Fatalf("脚本地址提取错误: %v", scripts)
	}

	var css []string
	for _, tag := range linkTagRe.FindAll(body, -1) {
		if !linkCssRe.Match(tag) {
			continue
		}
		if m := linkHrefRe.FindSubmatch(tag); len(m) == 2 {
			css = append(css, string(m[1]))
		}
	}
	if len(css) != 1 || css[0] != "/static/css/app.css" {
		t.Fatalf("样式表地址提取错误: %v", css)
	}
}
