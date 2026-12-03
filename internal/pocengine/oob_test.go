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

	"Lscan/internal/oob"
)

// fakeOOB 完全脱网的 OOBer：命中由测试预置，Wait 只计数不阻塞。
type fakeOOB struct {
	token     string
	hits      []oob.Hit
	waitCalls int32
	checkCall int32
}

func (f *fakeOOB) Token() string            { return f.token }
func (f *fakeOOB) URL(token string) string  { return "http://oob.test/" + token }
func (f *fakeOOB) Host(token string) string { return "oob.test/" + token }

func (f *fakeOOB) Check(ctx context.Context, token string) ([]oob.Hit, error) {
	atomic.AddInt32(&f.checkCall, 1)
	return f.hits, nil
}

func (f *fakeOOB) Wait(ctx context.Context, token string, wait time.Duration) []oob.Hit {
	atomic.AddInt32(&f.waitCalls, 1)
	return f.hits
}

func (f *fakeOOB) waits() int { return int(atomic.LoadInt32(&f.waitCalls)) }

func hitFixture() oob.Hit {
	return oob.Hit{
		Protocol:  "http",
		Remote:    "10.0.0.9:4567",
		Method:    "GET",
		Path:      "/lscanabc?x=1",
		UserAgent: "Java/1.8",
		At:        time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
	}
}

func newOOBEngine(t *testing.T, o OOBer, wait time.Duration) *Engine {
	t.Helper()
	e := newEngine(t)
	e.opt.OOB = o
	e.opt.OOBWait = wait
	return e
}

func TestOobCheckExpressionHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	fake := &fakeOOB{token: "lscanfake", hits: []oob.Hit{hitFixture()}}
	e := newOOBEngine(t, fake, 100*time.Millisecond)
	out := runPoc(t, e, `id: oob-expr
info: {name: OOB Expr, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.URL}}
    expression: response.status == 200
expression: oobCheck(oob.ProtocolHTTP, 1)
`, targetOf(t, srv))

	if !out.Hit {
		t.Fatalf("oobCheck 应判定命中，errors=%v", out.Errors)
	}
	if fake.waits() != 1 {
		t.Fatalf("oobCheck 应调用一次 Wait，实际 %d", fake.waits())
	}
	if len(out.Evidences) == 0 || !strings.Contains(out.Evidences[0].Response, "oob hit: 10.0.0.9:4567 GET /lscanabc?x=1") {
		t.Fatalf("反连证据缺失: %+v", out.Evidences)
	}
}

func TestOobCheckExpressionMiss(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	fake := &fakeOOB{token: "lscanfake"}
	e := newOOBEngine(t, fake, 100*time.Millisecond)
	out := runPoc(t, e, `id: oob-miss
info: {name: OOB Miss, severity: medium}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.URL}}
    expression: response.status == 200
expression: oobCheck(oob.ProtocolHTTP, 1)
`, targetOf(t, srv))

	if out.Hit {
		t.Fatal("没有命中时不应判定为漏洞")
	}
	// oobCheck 自己等一次；跑完仍未命中，收尾的滞后校验再等一次
	if fake.waits() != 2 {
		t.Fatalf("oobCheck+滞后校验应调用两次 Wait，实际 %d", fake.waits())
	}
}

func TestOobLagCheckAfterRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	fake := &fakeOOB{token: "lscanfake", hits: []oob.Hit{hitFixture()}}
	e := newOOBEngine(t, fake, 2*time.Second)
	// 模板只用反连地址、不写 oobCheck，规则判定为否：命中只能靠滞后校验补
	out := runPoc(t, e, `id: oob-lag
info: {name: OOB Lag, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.URL}}
    expression: response.status == 599
expression: r0()
`, targetOf(t, srv))

	if !out.Hit {
		t.Fatalf("滞后校验应把结果补成命中，errors=%v", out.Errors)
	}
	if fake.waits() != 1 {
		t.Fatalf("滞后校验应调用一次 Wait，实际 %d", fake.waits())
	}
	if out.Rule != "" {
		t.Fatalf("滞后命中不应伪造规则名: %q", out.Rule)
	}
	if len(out.Evidences) == 0 || !strings.Contains(out.Evidences[0].Response, "oob hit:") {
		t.Fatalf("滞后校验证据缺失: %+v", out.Evidences)
	}
}

func TestOobNoWaitForPlainTemplate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello lscan")
	}))
	defer srv.Close()

	fake := &fakeOOB{token: "lscanfake", hits: []oob.Hit{hitFixture()}}
	e := newOOBEngine(t, fake, 2*time.Second)
	out := runPoc(t, e, `id: plain
info: {name: Plain, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200 && response.body.bcontains(b"hello lscan")
expression: r0()
`, targetOf(t, srv))

	if !out.Hit {
		t.Fatalf("普通模板应正常命中，errors=%v", out.Errors)
	}
	if fake.waits() != 0 {
		t.Fatalf("没用 OOB 的模板不应触发等待，实际 %d 次", fake.waits())
	}
}

func TestOobLagSkippedWhenAlreadyHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello lscan")
	}))
	defer srv.Close()

	fake := &fakeOOB{token: "lscanfake", hits: []oob.Hit{hitFixture()}}
	e := newOOBEngine(t, fake, 2*time.Second)
	out := runPoc(t, e, `id: oob-render-and-hit
info: {name: OOB Render, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.URL}}
    expression: response.status == 200 && response.body.bcontains(b"hello lscan")
expression: r0()
`, targetOf(t, srv))

	if !out.Hit {
		t.Fatalf("应正常命中，errors=%v", out.Errors)
	}
	if fake.waits() != 0 {
		t.Fatalf("已经命中就无需再等反连，实际等待 %d 次", fake.waits())
	}
}

func TestOobDisabledFallsBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	// 未配置 OOB：oobCheck 恒 false，且模板里的 {{oob.URL}} 原样保留在请求里
	e := newEngine(t)
	out := runPoc(t, e, `id: oob-off
info: {name: OOB Off, severity: low}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.URL}}
    expression: response.status == 200
expression: oobCheck(oob.ProtocolHTTP, 1)
`, targetOf(t, srv))

	if out.Hit {
		t.Fatal("未启用反连时 oobCheck 应为 false")
	}
	if len(out.Errors) != 0 {
		t.Fatalf("不应报错: %v", out.Errors)
	}
}
