package pocengine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Lscan/internal/netx"
	"Lscan/pkg/poc"
)

func newEngine(t *testing.T) *Engine {
	t.Helper()
	d, err := netx.NewDialer(2*time.Second, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	h, err := netx.NewHTTPClient(2*time.Second, d, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		h.Close()
		d.Limiter().Close()
	})
	return NewEngine(h, d, nil, Options{Timeout: 2 * time.Second})
}

func runPoc(t *testing.T, e *Engine, src string, target Target) *Outcome {
	t.Helper()
	p, err := poc.Parse([]byte(src), "test.yaml")
	if err != nil {
		t.Fatalf("解析 PoC 失败: %v", err)
	}
	return e.RunPoc(context.Background(), p, target)
}

func targetOf(t *testing.T, srv *httptest.Server) Target {
	t.Helper()
	tg, err := TargetFromURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestRunBasicHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Lscan-Test")
		fmt.Fprint(w, `{"code":0,"msg":"hello lscan"}`)
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: basic
info: {name: Basic, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200 && response.body.bcontains(b"hello lscan")
expression: r0()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("应命中，errors=%v", out.Errors)
	}
	if out.Severity != poc.SeverityHigh || out.PocID != "basic" {
		t.Fatalf("结果元信息错误: %+v", out)
	}
	if len(out.Evidences) == 0 || !strings.Contains(out.Evidences[0].Response, "hello lscan") {
		t.Fatalf("证据缺失: %+v", out.Evidences)
	}
	if out.Requests != 1 {
		t.Fatalf("请求数 = %d", out.Requests)
	}
}

func TestRunMiss(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		fmt.Fprint(w, "not found")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: miss
info: {name: Miss, severity: info}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatal("不应命中")
	}
}

func TestRunMultiRuleAndExtractor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `{"token":"abc123","version":"1.2.3"}`)
		case "/check":
			if strings.Contains(r.URL.RawQuery, "token=abc123") {
				fmt.Fprint(w, "vulnerable")
				return
			}
			w.WriteHeader(403)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: chain
info: {name: Chain, severity: critical}
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200
    extractors:
      - name: token
        type: json
        part: body
        path: $.token
    output:
      ver: response.body.submatch("\"version\":\"(?P<v>[\\d.]+)\"")["v"]
  r1:
    request:
      method: GET
      path: /check?token={{token}}
    expression: response.body.bcontains(b"vulnerable")
expression: r0() && r1()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("应命中，errors=%v", out.Errors)
	}
	if out.Extracted["token"] != "abc123" {
		t.Fatalf("提取 token = %v", out.Extracted)
	}
	if out.Rule != "r0" && out.Rule != "r1" {
		t.Fatalf("命中规则 = %q", out.Rule)
	}
}

func TestStopIfMatchSkipsLaterRules(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/later" {
			atomic.AddInt32(&hits, 1)
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: stop
info: {name: Stop, severity: high}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
    stop_if_match: true
  r1:
    request: {method: GET, path: /later}
    expression: response.status == 200
expression: r0() || r1()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatal("应命中")
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("stop_if_match 后不应再发请求")
	}
}

func TestBruteLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("user") == "admin" && r.PostForm.Get("pass") == "S3cret!" {
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(401)
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: brute
info: {name: Brute, severity: high}
rules:
  r0:
    brute:
      mode: clusterbomb
      commit: winner
      continue: false
      user: ["admin", "test"]
      pass: ["123456", "S3cret!"]
    request:
      method: POST
      path: /login
      headers:
        Content-Type: application/x-www-form-urlencoded
      body: user={{user}}&pass={{pass}}
    expression: response.status == 302
expression: r0()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("爆破应命中，errors=%v", out.Errors)
	}
	// 笛卡尔积顺序：admin+123456 → admin+S3cret! 命中即停，共 2 次请求
	if out.Requests != 2 {
		t.Fatalf("请求数 = %d，期望 2", out.Requests)
	}
	if !strings.Contains(out.Evidences[0].Request, "S3cret%21") && !strings.Contains(out.Evidences[0].Request, "S3cret!") {
		t.Fatalf("证据应是命中的那次请求: %s", out.Evidences[0].Request)
	}
}

func TestRawRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" && r.Header.Get("X-Test") == "lscan" {
			fmt.Fprint(w, "admin-panel")
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: raw
info: {name: Raw, severity: medium}
rules:
  r0:
    request:
      raw: |
        GET /admin HTTP/1.1
        Host: {{host}}
        X-Test: lscan
        Connection: close
    expression: response.status == 200 && response.body.bcontains(b"admin-panel")
expression: r0()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("raw 应命中，errors=%v", out.Errors)
	}
}

func TestFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		fmt.Fprint(w, "final-page")
	}))
	defer srv.Close()

	e := newEngine(t)
	noFollow := runPoc(t, e, `id: redirect-no
info: {name: NoFollow, severity: low}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 302
expression: r0()
`, targetOf(t, srv))
	if !noFollow.Hit {
		t.Fatalf("默认不应跟随重定向: %+v", noFollow.Errors)
	}

	yesFollow := runPoc(t, e, `id: redirect-yes
info: {name: Follow, severity: low}
rules:
  r0:
    request: {method: GET, path: /, follow_redirects: true}
    expression: response.body.bcontains(b"final-page")
expression: r0()
`, targetOf(t, srv))
	if !yesFollow.Hit {
		t.Fatalf("跟随重定向后应命中: %+v", yesFollow.Errors)
	}
}

func TestTCPPoc(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				if strings.Contains(string(buf[:n]), "PING") {
					_, _ = c.Write([]byte("+PONG\r\n"))
				}
			}(conn)
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	var p int
	fmt.Sscanf(port, "%d", &p)
	e := newEngine(t)
	out := runPoc(t, e, `id: tcp
info: {name: TCP, severity: medium}
rules:
  r0:
    request:
      type: tcp
      data: "PING\r\n"
      read-size: 64
      read-timeout: 2
    expression: response.raw.bcontains(b"+PONG")
expression: r0()
`, TargetFromHostPort(host, p, "http"))
	if !out.Hit {
		t.Fatalf("tcp 应命中，errors=%v", out.Errors)
	}
}

func TestExpressionErrorIsNonFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: err
info: {name: Err, severity: low}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.body.bcontains(b"_does_not_exist_") && unknownFn(1)
expression: r0()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatal("不应命中")
	}
}

func TestTemplateLevelExpressionWithoutRulesHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: level
info: {name: Level, severity: info}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: r0()
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("应命中: %+v", out)
	}
}

func TestTCPLegacyExtractorAndVersionGate(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 16)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("ActiveMQ\nProviderVersion\":\"5.15.10\"\n"))
			}(conn)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	e := newEngine(t)
	out := runPoc(t, e, `id: activemq-style
info:
  name: ActiveMQ
  severity: critical
set:
  hostname: request.url.host
rules:
  r0:
    request:
      type: tcp
      host: "{{hostname}}"
      data: "\n"
      read-size: 1024
    expression: response.raw.ibcontains(b"ActiveMQ")
    extractors:
      - type: regex
        extractor:
          ext1: '"ProviderVersion.+(?P<version>[0-9]+\.[0-9]{1,2}\.[0-9]{1,2})".bsubmatch(response.raw)'
          version: ext1["version"]
expression: |
  r0() && versionCompare(string(version), "<", "5.15.16")
`, TargetFromHostPort(host, port, "http"))
	if !out.Hit {
		t.Fatalf("应命中，errors=%v extracted=%v", out.Errors, out.Extracted)
	}
	if out.Extracted["version"] != "5.15.10" {
		t.Fatalf("提取版本 = %q", out.Extracted["version"])
	}
}

// TestStopIfMatchKeepsTemplateExpression 回归：规则 stop_if_match 命中只应停止
// 后续规则，最终判定仍看模板级 expression。
//
// 真实案例：pocs/vulnerability/shiro-key.yaml 先用 r0 确认是 Shiro，
// 再用 r1（stop_if_match）爆破默认 key。早先 r1 命中即 return Hit=true，
// 顶层 expression: r0() && r1() 被整体跳过，任意 200 站点都会误报 critical。
func TestStopIfMatchKeepsTemplateExpression(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 普通站点：没有 rememberMe=deleteMe
		fmt.Fprint(w, "hello")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: stop-if-match
info: {name: StopIfMatch, severity: critical}
rules:
  r0:
    request:
      method: GET
      path: /
      headers:
        cookie: "rememberMe=123"
    expression: response.raw_header.bcontains(b"rememberMe=deleteMe")
  r1:
    stop_if_match: true
    request:
      method: GET
      path: /
      headers:
        cookie: "rememberMe=abc"
    expression: response.status == 200
expression: r0() && r1()
`, targetOf(t, srv))
	if out.Hit {
		t.Fatalf("r0 不成立时不应命中（当前实现把 stop_if_match 当成整条模板命中）")
	}
}

// TestStopIfMatchWithoutExpression 规则命中 + 无模板表达式时仍应命中。
func TestStopIfMatchWithoutExpression(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "token=abc")
	}))
	defer srv.Close()

	e := newEngine(t)
	out := runPoc(t, e, `id: stop-if-match-only
info: {name: Only, severity: medium}
rules:
  r0:
    stop_if_match: true
    request:
      method: GET
      path: /
    expression: response.status == 200
`, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("无模板表达式时 stop_if_match 命中应算命中，errors=%v", out.Errors)
	}
}
