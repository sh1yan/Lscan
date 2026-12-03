package pocengine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"Lscan/internal/netx"
)

// 复用 oob_test.go 里的 fakeOOB（token 由测试指定，完全脱网）。
func oobFixture() *fakeOOB { return &fakeOOB{token: "tok123"} }

func newEngineWith(t *testing.T, opt Options) *Engine {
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
	opt.Timeout = 2 * time.Second
	return NewEngine(h, d, nil, opt)
}

// oob.HTTP 早先没有定义，语料里 46 条模板会把 {{oob.HTTP}} 原样发给目标。
func TestOOBHTTPVariableRendersURL(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.URL.Query().Get("h"):
		default:
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	e := newEngineWith(t, Options{OOB: oobFixture()})
	src := `id: oob-http
info: {name: oob-http, severity: low}
rules:
  r0:
    request:
      method: GET
      path: /probe?h={{oob.HTTP}}
    expression: response.status == 200
expression: r0()
`
	out := runPoc(t, e, src, targetOf(t, srv))
	if !out.Hit {
		t.Fatalf("模板未命中: %+v", out.Errors)
	}
	select {
	case v := <-got:
		if v != "http://oob.test/tok123" {
			t.Fatalf("oob.HTTP 渲染成了 %q，期望完整反连地址", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("服务端没收到请求")
	}
}

// 没有 -oob-dns-suffix 时 oob.DNS 保持 host 形式；配置后必须变成真域名。
func TestOOBDNSVariableDependsOnSuffix(t *testing.T) {
	cases := []struct {
		suffix string
		want   string
	}{
		{"", "oob.test/tok123"},
		{"oob.example.com", "tok123.oob.example.com"},
	}
	for _, c := range cases {
		got := make(chan string, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case got <- r.URL.Query().Get("d"):
			default:
			}
			fmt.Fprint(w, "ok")
		}))
		e := newEngineWith(t, Options{OOB: oobFixture(), OOBDNSSuffix: c.suffix})
		src := `id: oob-dns
info: {name: oob-dns, severity: low}
rules:
  r0:
    request:
      method: GET
      path: /probe?d={{oob.DNS}}
    expression: response.status == 200
expression: r0()
`
		runPoc(t, e, src, targetOf(t, srv))
		select {
		case v := <-got:
			if v != c.want {
				t.Fatalf("suffix=%q 时 oob.DNS=%q, want %q", c.suffix, v, c.want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("suffix=%q 超时", c.suffix)
		}
		srv.Close()
	}
}

// set: hosturl: request.url 早先渲染成 "map[domain:... host:...]"，34 处使用点全废。
func TestHostURLRendersAsString(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.URL.Query().Get("h"):
		default:
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	e := newEngineWith(t, Options{})
	src := `id: hosturl
info: {name: hosturl, severity: low}
set:
  hosturl: request.url
rules:
  r0:
    request:
      method: GET
      path: /probe?h={{hosturl}}
    expression: response.status == 200
expression: r0()
`
	runPoc(t, e, src, targetOf(t, srv))
	select {
	case v := <-got:
		if strings.Contains(v, "map[") || !strings.HasPrefix(v, "http") {
			t.Fatalf("hosturl 渲染成了 %q，期望 URL 字符串", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("服务端没收到请求")
	}
}

// 字段访问不能被 Stringer 改造破坏：hosturl.host 仍要能取到。
func TestURLObjectFieldAccessStillWorks(t *testing.T) {
	r := &runner{vars: map[string]any{}}
	r.vars["hosturl"] = urlObject{
		"scheme": "http", "host": "10.0.0.5:8080", "port": "8080",
		"domain": "10.0.0.5", "path": "/a", "query": "", "fragment": "",
	}
	if got := r.render("{{hosturl.host}}"); got != "10.0.0.5:8080" {
		t.Fatalf("hosturl.host 渲染成了 %q", got)
	}
	if got := r.render("{{hosturl}}"); got != "http://10.0.0.5:8080/a" {
		t.Fatalf("hosturl 渲染成了 %q", got)
	}
}

// brute 每轮都要从模板原文重新渲染请求头：早先第二轮起拿到的是第一轮的渲染结果。
func TestBruteHeaderRenderedEachRound(t *testing.T) {
	var (
		mu      sync.Mutex
		origins []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		origins = append(origins, r.Header.Get("Origin"))
		mu.Unlock()
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	e := newEngineWith(t, Options{})
	src := `id: brute-header
info: {name: brute-header, severity: low}
rules:
  r0:
    request:
      method: GET
      path: /probe
      headers:
        Origin: "{{user}}"
    brute:
      user:
        - alice
        - bob
      continue: true
    expression: response.status == 200
expression: r0()
`
	runPoc(t, e, src, targetOf(t, srv))
	mu.Lock()
	defer mu.Unlock()
	if len(origins) < 2 {
		t.Fatalf("爆破只发了 %d 个请求: %v", len(origins), origins)
	}
	if origins[0] != "alice" || origins[1] != "bob" {
		t.Fatalf("头部没有逐轮渲染: %v", origins)
	}
}

// 缓存 key 必须区分 follow_redirects：否则 302 与跟随后的 200 会互相串用。
func TestCacheKeySeparatesRedirectPolicy(t *testing.T) {
	base := &netx.RequestSpec{Method: "GET", URL: "http://10.0.0.5/redir"}
	follow := &netx.RequestSpec{Method: "GET", URL: "http://10.0.0.5/redir", FollowRedirects: true}
	k1, k2 := cacheKey(base), cacheKey(follow)
	if k1 == "" || k2 == "" {
		t.Fatalf("GET 请求应当可缓存: %q %q", k1, k2)
	}
	if k1 == k2 {
		t.Fatal("follow_redirects 不同却共用同一个缓存 key")
	}
}

// 语料里 100 条模板用 set: {x: request.url.host}，必须仍然能取到 host。
func TestRequestURLHostPathStillWorks(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case got <- r.URL.Query().Get("h"):
		default:
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	e := newEngineWith(t, Options{})
	src := `id: url-host
info: {name: url-host, severity: low}
set:
  hostname: request.url.host
  domain: request.url.domain
  port: request.url.port
rules:
  r0:
    request:
      method: GET
      path: /probe?h={{hostname}}|{{domain}}|{{port}}
    expression: response.status == 200
expression: r0()
`
	runPoc(t, e, src, targetOf(t, srv))
	select {
	case v := <-got:
		if strings.Contains(v, "map[") || !strings.Contains(v, "|") {
			t.Fatalf("request.url.* 渲染失败: %q", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("服务端没收到请求")
	}
}
