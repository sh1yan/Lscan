package webdict

import (
	"regexp"
	"testing"
)

// 模拟老版本实现：每次识别都重新编译全部规则
func oldCheck(body, headers []byte) []string {
	var out []string
	for _, rule := range RuleDatas {
		var matched bool
		if rule.Type == "headers" {
			matched, _ = regexp.MatchString(rule.Rule, string(headers))
		} else {
			matched, _ = regexp.MatchString(rule.Rule, string(body))
		}
		if matched {
			out = append(out, rule.Name)
		}
	}
	return out
}

var sampleBody = []byte(`<html><head><title>后台管理系统</title>
<meta name="generator" content="WordPress 6.2" />
<script src="/static/js/jquery.min.js"></script>
<link rel="stylesheet" href="/static/css/app.css" />
</head><body><div id="app">hello world, this is a reasonably sized body used to
emulate a real page so that regex scanning has something to chew on.</div></body></html>`)

var sampleHeader = []byte("Server: nginx/1.20.1\r\nContent-Type: text/html\r\nSet-Cookie: PHPSESSID=abc\r\nX-Powered-By: PHP/7.4\r\n")

func BenchmarkCheckOld(b *testing.B) {
	for i := 0; i < b.N; i++ {
		oldCheck(sampleBody, sampleHeader)
	}
}

func BenchmarkCheckNew(b *testing.B) {
	data := []CheckDatas{{Body: sampleBody, Headers: string(sampleHeader)}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		WebAppTypeCheck(data)
	}
}
