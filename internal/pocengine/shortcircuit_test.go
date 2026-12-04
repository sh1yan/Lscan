package pocengine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestShortCircuitMode 锁住"哪些表达式允许短路"的判定口径：
// 只有纯规则链（r0() || r1() / r0() && r1()）才算，其它一律完整求值。
func TestShortCircuitMode(t *testing.T) {
	cases := []struct {
		exp  string
		want string
	}{
		{"r0()", ""},
		{"r0() || r1()", "first_match"},
		{"r0() && r1()", "first_mismatch"},
		{"r0() || r1() || r2()", "first_match"},
		{"  r0()\n  ||  r1()  ", "first_match"},
		// 混用运算符：短路语义不成立
		{"r0() || r1() && r2()", ""},
		// 带括号分组：可能整体为假但子项为真，不能短路
		{"(r0() || r1()) && r2()", ""},
		// 字面量里出现 || / &&：不是运算符，绝不能据它短路
		{`response.body.bcontains(b"a||b")`, ""},
		{`response.body.bcontains(b"x&&y")`, ""},
		{`response.body.bmatches("a\\|\\|b")`, ""},
		// 规则调用里带参数 / 与普通表达式混写
		{"r0(1) || r1()", ""},
		{"r0() || response.status == 200", ""},
		{"response.status == 200 && response.body.bcontains(b\"ok\")", ""},
	}
	for _, c := range cases {
		if got := shortCircuitMode(c.exp); got != c.want {
			t.Errorf("shortCircuitMode(%q) = %q，期望 %q", c.exp, got, c.want)
		}
	}
}

// TestOrLiteralDoesNotFalsePositive 是本轮 P1 的回归：
// 表达式里出现 "||" 字面量时，不能被当成 first_match 而跳过表达式求值。
// 修复前：任意 200 页面都报 high；修复后：不命中。
func TestOrLiteralDoesNotFalsePositive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>hello</body></html>") // 正文里没有 a||b
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: or-literal
info: {name: OR Literal, severity: high}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: response.body.bcontains(b"a||b")
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("表达式不成立却判命中（假阳性），rule=%q", out.Rule)
	}
}

// TestOrLiteralHitsWhenTrue 对照组：同一条模板在正文真的包含该串时必须命中，
// 确保修复不是"把表达式关掉"。
func TestOrLiteralHitsWhenTrue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "value = a||b")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: or-literal-hit
info: {name: OR Literal Hit, severity: high}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: response.body.bcontains(b"a||b")
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("表达式成立却未命中，errors=%v", out.Errors)
	}
}

// TestPureOrChainStillShortCircuits 确认优化还在：r0() || r1() 里 r0 命中后，
// 不再发 r1 的请求（省一次请求），且判定仍由表达式给出。
func TestPureOrChainStillShortCircuits(t *testing.T) {
	var later int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/later") {
			atomic.AddInt32(&later, 1)
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: pure-or
info: {name: Pure OR, severity: high}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
  r1:
    request: {method: GET, path: /later}
    expression: response.status == 200
expression: r0() || r1()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatal("应命中")
	}
	if got := atomic.LoadInt32(&later); got != 0 {
		t.Fatalf("纯 || 链应短路，实际又发了 %d 次 /later 请求", got)
	}
}
