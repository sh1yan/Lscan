package pocengine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"Lscan/internal/netx"
)

// -poc-cache 打开时，同一目标上重复的 GET 只真正发一次；关掉时每次都发。
func TestRequestCacheHit(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	d, err := netx.NewDialer(2*time.Second, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	h, err := netx.NewHTTPClient(2*time.Second, d, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		h.Close()
		d.Limiter().Close()
	}()

	src := `id: cache-test
info:
  name: 缓存测试
rules:
  r0:
    request:
      method: GET
      path: /same
    expression: response.status == 200 && response.body.bcontains(b"ok")
expression: r0()`
	target := targetOf(t, srv)

	// 无缓存：两次执行 = 两次请求
	noCache := NewEngine(h, d, nil, Options{Timeout: 2 * time.Second})
	runPoc(t, noCache, src, target)
	runPoc(t, noCache, src, target)
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("-poc-cache 关闭时应发 2 次，实际 %d 次", got)
	}

	// 有缓存：两次执行 = 一次请求
	atomic.StoreInt32(&hits, 0)
	withCache := NewEngine(h, d, nil, Options{Timeout: 2 * time.Second, RequestCache: true})
	o1 := runPoc(t, withCache, src, target)
	o2 := runPoc(t, withCache, src, target)
	if !o1.Hit || !o2.Hit {
		t.Fatalf("缓存命中不应影响判定：o1.Hit=%v o2.Hit=%v", o1.Hit, o2.Hit)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("-poc-cache 打开时应只发 1 次，实际 %d 次", got)
	}
}

// 带 body 的请求不能被缓存；不同 path / 不同头也不能共用缓存。
func TestRequestCacheKeyScope(t *testing.T) {
	if cacheKey(&netx.RequestSpec{Method: "POST", URL: "http://a/x", Body: []byte("1")}) != "" {
		t.Fatal("POST 不应进入缓存")
	}
	if cacheKey(&netx.RequestSpec{Method: "GET", URL: "http://a/x", Body: []byte("b")}) != "" {
		t.Fatal("带 body 的 GET 不应进入缓存")
	}
	k1 := cacheKey(&netx.RequestSpec{Method: "GET", URL: "http://a/x"})
	k2 := cacheKey(&netx.RequestSpec{Method: "GET", URL: "http://a/y"})
	if k1 == "" || k1 == k2 {
		t.Fatalf("不同 path 的 key 必须不同: %q %q", k1, k2)
	}
	k3 := cacheKey(&netx.RequestSpec{Method: "GET", URL: "http://a/x",
		Headers: []netx.HeaderKV{{Key: "Cookie", Value: "a=1"}}})
	if k1 == k3 {
		t.Fatal("不同请求头的 key 必须不同")
	}
}

// 缓存必须有 TTL：过期后重新请求。
func TestRespCacheTTL(t *testing.T) {
	c := newRespCache(30 * time.Millisecond)
	resp := &netx.RichResponse{Code: 200, Body: []byte("x")}
	c.put("k", resp)
	if _, ok := c.get("k"); !ok {
		t.Fatal("刚写入的缓存应命中")
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := c.get("k"); ok {
		t.Fatal("过期缓存不应命中")
	}
}
