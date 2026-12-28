package pocengine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Lscan/pkg/poc"
)

// 回归主题：内网 PoC 扫描把 404 响应判成攻击成功。
//
// 真实站点（反向代理统一错误页、SPA 回退页、带请求回显的 404）会在 404 正文里
// 带上各种特征串。模板只写正文匹配、不约束状态码时，旧逻辑会把“查无此页”
// 当成漏洞证据。下面同时锁住两边：
//   - 404 上的正文匹配 / 宽松状态条件 / 常量前置门 / 无表达式 stop_if_match 不命中；
//   - 非 404 的正常命中、显式接受 404 的模板、OOB 回连、带真实最终证据的多步模板仍命中。

const nfMarker = "LSCAN_VULN_MARKER_9f3a"

// nfServer 所有路径都回 404，且正文回显路径与请求体（模拟会回显请求的统一错误页）。
func nfServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Powered-By", "LSCAN-FAKE-404-FINGERPRINT")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "<html><title>404 Not Found</title><body>%s resource=%s</body></html>", nfMarker, r.URL.RequestURI())
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestNotFoundContentOnlyRuleIsNotHit(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-content
info: {name: 404 content-only, severity: high}
rules:
  r0:
    request: {method: GET, path: /api/not-exist}
    expression: response.body.bcontains(b"`+nfMarker+`")
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("404 上的正文匹配不应判命中: rule=%q evidence=%+v", out.Rule, out.Evidences)
	}
	if out.Requests != 1 {
		t.Fatalf("请求仍应真实发出一次，Requests=%d", out.Requests)
	}
	if len(out.Evidences) != 0 {
		t.Fatalf("未命中不应带命中证据: %+v", out.Evidences)
	}
	if out.Rule != "" {
		t.Fatalf("未命中不应保留命中规则名: %q", out.Rule)
	}
}

// 反向代理常把 404 页面也加上 Server/X-Powered-By 等响应头；只有原始响应头特征
// 同样不能把 404 变成命中。
func TestNotFoundHeaderOnlyRuleIsNotHit(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-header
info: {name: 404 header-only, severity: medium}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.raw_header.ibcontains(b"LSCAN-FAKE-404-FINGERPRINT")
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("404 上的响应头特征不应单独构成命中: %+v", out)
	}
}

// 宽松状态条件（有响应即通过）不是“显式接受 404”，仍然是常见的误报口径。
func TestNotFoundLooseStatusPredicatesAreNotTrusted(t *testing.T) {
	cases := []struct {
		name string
		expr string
	}{
		{"status!=0", `response.status != 0 && response.body.bcontains(b"` + nfMarker + `")`},
		{"status>=200", `response.status >= 200 && response.body.bcontains(b"` + nfMarker + `")`},
		{"status>=100&&status<600", `response.status >= 100 && response.status < 600 && response.body.bcontains(b"` + nfMarker + `")`},
		{"status!=200||content without status guard", `response.status != 301 || response.body.bcontains(b"` + nfMarker + `")`},
		{"latency-only", `response.latency >= 0 && response.body.bcontains(b"` + nfMarker + `")`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := nfServer(t)
			e := newEngine(t)
			out := runPoc(t, e, `id: nf-loose
info: {name: loose, severity: high}
rules:
  r0:
    request: {method: GET, path: /}
    expression: '`+c.expr+`'
expression: r0()
`, targetOf(t, srv))
			if out.Hit {
				t.Fatalf("404 命中宽松条件 %q 不应算成功: %+v", c.expr, out)
			}
		})
	}
}

// 未写表达式但用 stop_if_match 的“有响应即命中”写法：200/403 仍按原语义命中，
// 404 不能命中。
func TestNotFoundStopIfMatchWithoutExpression(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-stop-implicit
info: {name: implicit, severity: medium}
rules:
  r0:
    stop_if_match: true
    request: {method: GET, path: /admin}
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("404 响应不应被无表达式的 stop_if_match 判成命中: %+v", out)
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "token=abc")
	}))
	defer okSrv.Close()
	out = runPoc(t, e, `id: ok-stop-implicit
info: {name: implicit ok, severity: medium}
rules:
  r0:
    stop_if_match: true
    request: {method: GET, path: /}
`, targetOf(t, okSrv))
	if !out.Hit {
		t.Fatalf("200 响应下 stop_if_match 无表达式的原有语义应保留: errors=%v", out.Errors)
	}
}

// 常量 true 只是多步模板里的“前置请求已发出”门，单独在 404 上不能报命中。
func TestNotFoundConstantTrueAloneDoesNotHit(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-true-only
info: {name: true only, severity: high}
rules:
  r0:
    request: {method: GET, path: /_ignition/execute-solution}
    expression: true
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("仅常量 true 前置门 + 404 不应命中: %+v", out)
	}
}

// CVE-2021-3129 类多步模板：前置步骤用常量 true 跳过过程响应，真正的最终证据是
// 最后一条规则的 500 + 命令回显。前置步骤恰好回 404 时，真实命中不能被误伤，
// 且报告证据应指向最终判定而不是过程响应。
func TestNotFoundConstantPrerequisiteWithRealFinalEvidenceStillHits(t *testing.T) {
	var stage int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&stage, 1) <= 5 {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "process response 404")
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "uid=0(root) gid=0(root) groups=0(root) Illuminate\\Support\\Facades\\Ignition")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: nf-laravel-chain
info: {name: chained final evidence, severity: critical}
rules:
  r0:
    request: {method: POST, path: /_ignition/execute-solution}
    expression: true
  r1:
    request: {method: POST, path: /_ignition/execute-solution}
    expression: true
  r2:
    request: {method: POST, path: /_ignition/execute-solution}
    expression: true
  r3:
    request: {method: POST, path: /_ignition/execute-solution}
    expression: true
  r4:
    request: {method: POST, path: /_ignition/execute-solution}
    expression: true
  r5:
    request: {method: POST, path: /_ignition/execute-solution}
    expression: response.status == 500 && response.body.bcontains(b"uid=0(root)") && response.body.bcontains(b"groups=0(root)") && response.body.bcontains(b"Ignition")
expression: r0() && r1() && r2() && r3() && r4() && r5()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("最终规则有 500 + 回显的独立证据，应命中: errors=%v", out.Errors)
	}
	if out.Rule != "r5" {
		t.Fatalf("命中规则应为最终证据 r5，实际 %q", out.Rule)
	}
	if len(out.Evidences) == 0 {
		t.Fatal("缺少命中证据")
	}
	ev := out.Evidences[0]
	if ev.Rule != "r5" || !strings.Contains(ev.Response, "500 Internal Server Error") || !strings.Contains(ev.Response, "uid=0(root)") {
		t.Fatalf("报告证据应指向最终判定响应（500 + 回显），实际 rule=%q response=%.160q", ev.Rule, ev.Response)
	}
	for _, e := range out.Evidences {
		if strings.Contains(e.Response, "process response 404") {
			t.Fatalf("404 过程响应不应出现在命中证据里: %+v", ev)
		}
	}
}

// 显式把 404 当作漏洞信号（或明确筛选非 200）的模板必须继续命中，
// 不能为了压误报把这类真实检测一起关掉。
func TestNotFoundExplicitlyAcceptedStillHits(t *testing.T) {
	cases := []struct {
		name string
		expr string
	}{
		{"status==404", `response.status == 404 && response.body.bcontains(b"` + nfMarker + `")`},
		{"literal-on-left", `404 == response.status && response.body.bcontains(b"` + nfMarker + `")`},
		{"status-in-list", `response.status in [404, 410] && response.body.bcontains(b"` + nfMarker + `")`},
		{"status==200||status==404", `(response.status == 200 || response.status == 404) && response.body.bcontains(b"` + nfMarker + `")`},
		{"status!=200", `response.status != 200 && response.body.bcontains(b"` + nfMarker + `")`},
		{"status>=400", `response.status >= 400 && response.body.bcontains(b"` + nfMarker + `")`},
		{"negated-status-eq200", `!(response.status == 200) && response.body.bcontains(b"` + nfMarker + `")`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := nfServer(t)
			e := newEngine(t)
			out := runPoc(t, e, `id: nf-explicit
info: {name: explicit 404, severity: medium}
rules:
  r0:
    request: {method: GET, path: /}
    expression: '`+c.expr+`'
expression: r0()
`, targetOf(t, srv))
			if !out.Hit {
				t.Fatalf("显式接受 404 的判定式 %q 应保留命中: errors=%v", c.expr, out.Errors)
			}
		})
	}
}

// 只在字符串字面量里出现 “status == 404” 不是显式状态判断，仍是正文匹配误报。
func TestNotFoundStatusTextInsideLiteralIsNotExplicitAcceptance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `debug hint: "status == 404"`)
	}))
	defer srv.Close()
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-literal
info: {name: literal, severity: high}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.body.bcontains(b'status == 404')
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("正文里出现 status == 404 字样不代表模板显式接受 404: %+v", out)
	}
}

// 正常 200/403 响应的命中逻辑不能受影响。
func TestNonNotFoundResponsesStillHit(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusForbidden} {
		t.Run(fmt.Sprintf("status-%d", code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(code)
				fmt.Fprint(w, nfMarker)
			}))
			defer srv.Close()
			e := newEngine(t)
			out := runPoc(t, e, `id: ok-content
info: {name: content on non-404, severity: medium}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.body.bcontains(b"`+nfMarker+`")
expression: r0()
`, targetOf(t, srv))
			if !out.Hit {
				t.Fatalf("非 404（%d）上的正文命中不应被 404 防护拦截: errors=%v", code, out.Errors)
			}
		})
	}
}

// 纯 || 链：前一条在 404 上正文命中（不可信）必须继续尝试后面的规则，
// 后一条在 200 上有真实证据时仍要命中，不能被提前短路或整体关掉。
func TestNotFoundInOrChainContinuesToTrustedRule(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vuln" {
			fmt.Fprint(w, "real-vulnerable-marker")
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, nfMarker)
	}))
	defer srv.Close()
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-or-chain
info: {name: or chain, severity: high}
rules:
  r0:
    request: {method: GET, path: /missing}
    expression: response.body.bcontains(b"`+nfMarker+`")
  r1:
    request: {method: GET, path: /vuln}
    expression: response.status == 200 && response.body.bcontains(b"real-vulnerable-marker")
expression: r0() || r1()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("r0 在 404 上的误匹配被忽略后，应继续执行 r1 并命中: errors=%v", out.Errors)
	}
	if out.Rule != "r1" {
		t.Fatalf("命中规则应为 r1，实际 %q", out.Rule)
	}
	if out.Requests != 2 {
		t.Fatalf("应实际发出两次请求，Requests=%d", out.Requests)
	}
}

// && 链里只要有一条关键证据来自 404 上的无状态码正文匹配，整条模板不能命中。
func TestNotFoundInAndChainIsNotHit(t *testing.T) {
	calledVerify := int32(0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exists" {
			fmt.Fprint(w, "known-endpoint")
			return
		}
		atomic.AddInt32(&calledVerify, 1)
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, nfMarker)
	}))
	defer srv.Close()
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-and-chain
info: {name: and chain, severity: high}
rules:
  r0:
    request: {method: GET, path: /exists}
    expression: response.status == 200 && response.body.bcontains(b"known-endpoint")
  r1:
    request: {method: GET, path: /exploit}
    expression: response.body.bcontains(b"`+nfMarker+`")
expression: r0() && r1()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("r1 仅凭 404 正文匹配，整条 && 模板不应命中: %+v", out)
	}
	if atomic.LoadInt32(&calledVerify) != 1 {
		t.Fatalf("r1 请求应已执行以便判定，实际次数=%d", calledVerify)
	}
}

// 模板级直接对 response 求值（不经规则表达式）时同样要过 404 门禁。
func TestNotFoundTemplateLevelDirectExpression(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-top-direct
info: {name: top direct, severity: medium}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: response.body.bcontains(b"`+nfMarker+`")
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("模板级表达式仅凭正文在 404 上为真，不应命中: %+v", out)
	}

	out = runPoc(t, e, `id: top-direct-explicit
info: {name: top direct explicit, severity: medium}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: response.status == 404 && response.body.bcontains(b"`+nfMarker+`")
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("模板级表达式显式写了 status == 404 时应保留: errors=%v", out.Errors)
	}
}

// expressions 列表（OR）：只靠无状态码的正文分支命中不算；显式 404 分支才算。
func TestNotFoundExpressionsList(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	out := runPoc(t, e, `id: nf-expressions-generic
info: {name: exprlist generic, severity: medium}
rules:
  r0:
    request: {method: GET, path: /}
    expressions:
      - response.status == 200
      - response.body.bcontains(b"`+nfMarker+`")
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("expressions 列表里仅无状态码正文分支成立不应命中: %+v", out)
	}

	out = runPoc(t, e, `id: nf-expressions-explicit
info: {name: exprlist explicit, severity: medium}
rules:
  r0:
    request: {method: GET, path: /}
    expressions:
      - response.status == 200
      - response.status == 404 && response.body.bcontains(b"`+nfMarker+`")
expression: r0()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("expressions 列表里显式 404 分支成立应命中: errors=%v", out.Errors)
	}
}

// OOB 回连是与 HTTP 状态无关的独立证据：利用请求返回 404 不代表没有触发反连。
func TestNotFoundOOBEvidenceStillHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "not found")
	}))
	defer srv.Close()
	fake := &fakeOOB{token: "lscan404"}
	fake.hits = append(fake.hits, hitFixture())
	e := newOOBEngine(t, fake, 100*time.Millisecond)
	out := runPoc(t, e, `id: nf-oob
info: {name: oob on 404, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.URL}}
    expression: oobCheck(oob.ProtocolHTTP, 1)
expression: r0()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("目标回 404 但收集器确实收到回连，应判命中: errors=%v", out.Errors)
	}
	if len(out.Evidences) == 0 || !strings.Contains(out.Evidences[0].Response, "oob hit:") {
		t.Fatalf("应保留反连证据: %+v", out.Evidences)
	}
}

// brute 规则在 404 上逐条正文命中不能算成功；显式 404 + 正文特征时应立即命中。
func TestNotFoundBrute(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	// 404 上每个组合的正文都含 marker，但都是不可信命中 → 全部忽略，不落证据、不报命中。
	// 注意不能 return false 提前结束：后面的组合未必还是 404，所以请求会按组合跑完。
	out := runPoc(t, e, `id: nf-brute
info: {name: brute 404, severity: high}
rules:
  r0:
    brute:
      mode: clusterbomb
      commit: winner
      continue: false
      user: ["admin", "test"]
      pass: ["123456", "admin"]
    request: {method: POST, path: /login, body: "u={{user}}&p={{pass}}"}
    expression: response.body.bcontains(b"`+nfMarker+`")
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("brute 规则在 404 上的正文匹配不应命中: %+v", out)
	}
	if out.Requests != 4 {
		t.Fatalf("4 个组合都应尝试且都被判为不可信，Requests=%d", out.Requests)
	}
	if len(out.Evidences) != 0 || out.Rule != "" {
		t.Fatalf("不可信命中不应留下证据/规则名: rule=%q evidences=%+v", out.Rule, out.Evidences)
	}

	out = runPoc(t, e, `id: nf-brute-explicit
info: {name: brute explicit 404, severity: medium}
rules:
  r0:
    brute:
      mode: clusterbomb
      commit: winner
      continue: false
      user: ["admin", "test"]
      pass: ["123456", "admin"]
    request: {method: POST, path: /login, body: "u={{user}}&p={{pass}}"}
    expression: response.status == 404 && response.body.bcontains(b"`+nfMarker+`")
expression: r0()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("显式接受 404 的 brute 规则应命中: errors=%v", out.Errors)
	}
	if out.Requests != 1 {
		t.Fatalf("显式命中后 continue:false 应立即停止，Requests=%d", out.Requests)
	}
}

// nuclei 适配后的 word-only 模板同样受保护；带 status matcher 的按 and 正常判定。
func TestNotFoundNucleiConvertedTemplates(t *testing.T) {
	srv := nfServer(t)
	e := newEngine(t)
	tg := targetOf(t, srv)

	generic, err := poc.Parse([]byte(`
id: nf-nuclei-word-only
info: {name: nuclei word only, author: test, severity: high}
http:
  - method: GET
    path: ["/x"]
    matchers:
      - type: word
        words: ["`+nfMarker+`"]
`), "nf-nuclei-word-only.yaml")
	if err != nil {
		t.Fatalf("Parse nuclei word-only: %v", err)
	}
	if out := e.RunPoc(context.Background(), generic, tg); out.Hit {
		t.Fatalf("nuclei word-only matcher 在 404 正文上命中不应上报: %+v", out)
	}

	strict, err := poc.Parse([]byte(`
id: nf-nuclei-status-and-word
info: {name: nuclei status+word, author: test, severity: medium}
http:
  - method: GET
    path: ["/x"]
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["`+nfMarker+`"]
`), "nf-nuclei-and.yaml")
	if err != nil {
		t.Fatalf("Parse nuclei and: %v", err)
	}
	if out := e.RunPoc(context.Background(), strict, tg); out.Hit {
		t.Fatalf("status:[200] && word 在 404 上不应命中: %+v", out)
	}

	explicit404, err := poc.Parse([]byte(`
id: nf-nuclei-404
info: {name: nuclei explicit 404, author: test, severity: medium}
http:
  - method: GET
    path: ["/x"]
    matchers-condition: and
    matchers:
      - type: status
        status: [404]
      - type: word
        words: ["`+nfMarker+`"]
`), "nf-nuclei-404.yaml")
	if err != nil {
		t.Fatalf("Parse nuclei 404: %v", err)
	}
	if out := e.RunPoc(context.Background(), explicit404, tg); !out.Hit {
		t.Fatalf("nuclei status:[404] && word 应保留命中: errors=%v", out.Errors)
	}
}

// 短上下文时确认测试不会因额外探测请求而卡住（probe 只做表达式重算，不发网络请求）。
func TestNotFoundGuardAddsNoNetworkRequests(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, nfMarker)
	}))
	defer srv.Close()
	e := newEngineWith(t, Options{Timeout: 2 * time.Second})
	out := runPoc(t, e, `id: nf-no-extra-req
info: {name: no extra request, severity: low}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.body.bcontains(b"`+nfMarker+`")
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatal("不应命中")
	}
	if got := atomic.LoadInt32(&n); got != 1 {
		t.Fatalf("门禁只能做表达式重算，不应额外发请求；实际服务端收到 %d 次", got)
	}
}

// 用仓库里真实存在的导入模板复现：nsq-admin-panel-unauth 两条规则都只验正文
// （<title>nsqadmin</title>、JSON 里的 message/topics），没有状态码。
// 统一 404 页若恰好带这些前端/接口回显内容，旧引擎会报 high；现在必须不命中。
func TestBundledContentOnlyTemplateOnUnified404Page(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `<html><head><title>nsqadmin</title></head><body>{"message":"","topics":[]}</body></html>`)
	}))
	defer srv.Close()

	p, err := poc.ParseFile("../../pocs/vulnerability/nsq-admin-panel-unauth.yaml")
	if err != nil {
		t.Fatalf("加载内置模板失败: %v", err)
	}
	e := newEngine(t)
	out := e.RunPoc(context.Background(), p, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("内置的纯正文模板在统一 404 页上不应判命中: rule=%q evidences=%+v", out.Rule, out.Evidences)
	}
	if out.Rule != "" || len(out.Evidences) != 0 {
		t.Fatalf("被拦截的 404 误报不应留下规则名/证据: rule=%q evidences=%+v", out.Rule, out.Evidences)
	}
}
