package assetmeta

import (
	"testing"

	"Lscan/internal/plugin"
)

func TestHostPortNormalization(t *testing.T) {
	cases := []struct {
		target  string
		port    int
		host    string
		outPort int
		ok      bool
	}{
		{"10.0.0.5:8080", 0, "10.0.0.5", 8080, true},
		{"http://10.0.0.5:8080/login", 0, "10.0.0.5", 8080, true},
		{"https://example.com/admin", 443, "example.com", 443, true},
		{"[fe80::1]:8443", 0, "fe80::1", 8443, true},
		{"", 8080, "", 0, false},
		{"10.0.0.5", 0, "", 0, false},
	}
	for _, c := range cases {
		host, port, ok := HostPort(c.target, c.port)
		if ok != c.ok || host != c.host || (ok && port != c.outPort) {
			t.Fatalf("HostPort(%q,%d) = %q,%d,%v；期望 %q,%d,%v",
				c.target, c.port, host, port, ok, c.host, c.outPort, c.ok)
		}
	}
}

func TestWebTitleMeta(t *testing.T) {
	res := plugin.Result{
		Plugin: "webtitle",
		Target: "http://10.0.0.5:8080/",
		Port:   8080,
		Data: map[string]any{
			"url":   "http://10.0.0.5:8080/",
			"title": "后台管理",
			"tech":  "PHP",
		},
	}
	if got := Service(res); got != "http" {
		t.Fatalf("Service = %q", got)
	}
	if got := Title(res); got != "后台管理" {
		t.Fatalf("Title = %q", got)
	}

	other := plugin.Result{Plugin: "ssh", Title: "SSH 弱口令", Data: map[string]any{"url": "https://x/"}}
	if Service(other) != "" || Title(other) != "" {
		t.Fatal("非 webtitle 结果不应写资产服务/标题")
	}
}
