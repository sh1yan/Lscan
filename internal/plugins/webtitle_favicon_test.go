package plugins

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"Lscan/internal/config"
	"Lscan/internal/logging"
	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

// 同一 origin 的多个 URL 只应抓一次 favicon。
func TestFaviconCachedPerOrigin(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			atomic.AddInt32(&hits, 1)
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write([]byte("fake-icon-bytes"))
			return
		}
		fmt.Fprint(w, "<html><title>t</title></html>")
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
	log := logging.New(1, true, true)
	defer log.Close()
	c := plugin.NewContext(context.Background(), plugin.Target{Host: "127.0.0.1", Port: 80},
		&config.Config{WebTimeout: 2 * time.Second}, log, d, h, nil, nil)

	// 不同路径、同一 origin
	for _, path := range []string{srv.URL + "/a.html", srv.URL + "/b.html", srv.URL + "/c.html"} {
		if _, ok, body, _ := fetchFavicon(c, path); !ok || len(body) == 0 {
			t.Fatalf("%s 未取到 favicon", path)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("favicon 请求次数 %d，期望 1（同 origin 应命中缓存）", got)
	}

	// 不同端口 = 不同 origin，必须重新抓
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			atomic.AddInt32(&hits, 1)
			_, _ = w.Write([]byte("icon2"))
			return
		}
	}))
	defer srv2.Close()
	if _, ok, _, _ := fetchFavicon(c, srv2.URL+"/x"); !ok {
		t.Fatal("另一个 origin 未取到 favicon")
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("不同 origin 应各自抓一次，实际 %d 次", got)
	}
}
