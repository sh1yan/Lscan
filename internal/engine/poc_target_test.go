package engine

import (
	"net/url"
	"testing"

	"Lscan/internal/netx"
	"Lscan/internal/pocengine"
)

// TestWebBaseDir 锁住"从 URL 推导应用根目录"的规则：
// 只看 URL 结构，不猜、不探测。猜错的代价是模板打到不存在的位置。
func TestWebBaseDir(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"http://h:8080", ""},
		{"http://h:8080/", ""},
		{"http://h:8080/app", "/app/"},
		{"http://h:8080/app/", "/app/"},
		{"http://h:8080/app/v1/", "/app/v1/"},
		{"http://h:8080/app/v1/index.php", "/app/v1/"},
		{"http://h:8080/index.php", ""},
		{"http://h:8080/login.jsp?from=x", ""},
		{"http://h:8080/a/b/c.html", "/a/b/"},
		{"http://h:8080/api/v2/", "/api/v2/"},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatalf("解析 %s: %v", c.raw, err)
		}
		if got := webBaseDir(u); got != c.want {
			t.Errorf("webBaseDir(%s) = %q，期望 %q", c.raw, got, c.want)
		}
	}
}

// TestCollectWebTargetsKeepsPath 是本轮 P2 的回归：
// 同一 origin 下的不同子应用必须各自成为目标，路径不能被丢掉。
func TestCollectWebTargetsKeepsPath(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-np")

	got := eng.collectWebTargets([]string{
		"http://127.0.0.1:18085/app/v1/index.php",
		"http://127.0.0.1:18085/admin/",
		"http://127.0.0.1:18085/",
		// 与第 1 条同目录：应去重
		"http://127.0.0.1:18085/app/v1/other.php",
	}, nil)

	want := map[string]bool{
		"http://127.0.0.1:18085/app/v1/": true,
		"http://127.0.0.1:18085/admin/":  true,
		"http://127.0.0.1:18085":         true,
	}
	if len(got) != len(want) {
		t.Fatalf("目标数 = %d，期望 %d：%v", len(got), len(want), got)
	}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("出现了非预期目标 %q（全部：%v）", g, got)
		}
	}
}

// TestPocTargetPathEndToEnd 把两段逻辑串起来：
// 应用根目录 → pocengine.Target → netx.BuildURL，确认模板 path 落在业务子目录下，
// 而 ^ 前缀仍然回到站点根（这是模板作者控制"我要打根"的开关）。
func TestPocTargetPathEndToEnd(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-np")
	targets := eng.collectWebTargets([]string{"http://127.0.0.1:18085/app/v1/index.php"}, nil)
	if len(targets) != 1 {
		t.Fatalf("目标数 = %d，期望 1：%v", len(targets), targets)
	}

	tg, err := pocengine.TargetFromURL(targets[0])
	if err != nil {
		t.Fatalf("TargetFromURL: %v", err)
	}
	base, err := url.Parse(tg.String())
	if err != nil {
		t.Fatalf("解析 base: %v", err)
	}

	cases := []struct{ path, want string }{
		{"/admin", "http://127.0.0.1:18085/app/v1/admin"},
		{"admin", "http://127.0.0.1:18085/app/v1/admin"},
		{"/admin/index.php?id=1", "http://127.0.0.1:18085/app/v1/admin/index.php?id=1"},
		{"/", "http://127.0.0.1:18085/app/v1"},
		// ^ = 从站点根开始，不受应用前缀影响
		{"^/admin", "http://127.0.0.1:18085/admin"},
	}
	for _, c := range cases {
		if got := netx.BuildURL(base, c.path); got != c.want {
			t.Errorf("BuildURL(base=%s, %q) = %q，期望 %q", tg.String(), c.path, got, c.want)
		}
	}
}
