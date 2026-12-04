package netx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// hopServer 造一条 /h1 → /h2 → … → /hN（最后一跳 200）的跳转链。
func hopServer(t *testing.T, hops int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n int
		if _, err := fmt.Sscanf(r.URL.Path, "/h%d", &n); err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if n < hops {
			http.Redirect(w, r, fmt.Sprintf("/h%d", n+1), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "end")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestMaxRedirectFollowsExactlyN 回归：CheckRedirect 里 len(via) >= n 会把
// "最多 N 跳" 变成 "最多 N-1 跳"（四跳链 -max-redirect 4 拿不到 200）。
func TestMaxRedirectFollowsExactlyN(t *testing.T) {
	srv := hopServer(t, 4) // /h1 → /h2 → /h3 → /h4(200)，共 4 次请求、3 次跳转
	d, err := NewDialer(2*time.Second, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Limiter().Close()

	cases := []struct {
		n        int
		wantCode int
		wantPath string
	}{
		{0, 302, "/h1"},
		{1, 302, "/h2"},
		{2, 302, "/h3"},
		{3, 200, "/h4"},
		{10, 200, "/h4"},
	}
	for _, c := range cases {
		h, err := NewHTTPClientWithOptions(2*time.Second, d, HTTPOptions{MaxRedirect: c.n, Threads: 4})
		if err != nil {
			t.Fatal(err)
		}
		res, err := h.Get(context.Background(), srv.URL+"/h1", FetchOptions{})
		if err != nil {
			t.Fatalf("max-redirect=%d: %v", c.n, err)
		}
		if res.Code != c.wantCode {
			t.Fatalf("max-redirect=%d 应得 %d，实际 %d（FinalURL=%s）", c.n, c.wantCode, res.Code, res.FinalURL)
		}
		if want := srv.URL + c.wantPath; res.FinalURL != want {
			t.Fatalf("max-redirect=%d FinalURL 应为 %s，实际 %s", c.n, want, res.FinalURL)
		}
		h.Close()
	}
}

// TestFinalURLNotRequestedURL 回归：Response.URL 是请求地址，FinalURL 是跟随后的地址，
// 报告里的 url 字段必须取后者，否则会出现 "code=200 但 url 还停在第一跳"。
func TestFinalURLNotRequestedURL(t *testing.T) {
	srv := hopServer(t, 3)
	d, _ := NewDialer(2*time.Second, "", 0)
	defer d.Limiter().Close()
	h, err := NewHTTPClientWithOptions(2*time.Second, d, HTTPOptions{MaxRedirect: 10, Threads: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	res, err := h.Get(context.Background(), srv.URL+"/h1", FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.URL != srv.URL+"/h1" {
		t.Fatalf("URL 应是请求地址，实际 %s", res.URL)
	}
	if res.FinalURL != srv.URL+"/h3" {
		t.Fatalf("FinalURL 应是最终地址 %s，实际 %s", srv.URL+"/h3", res.FinalURL)
	}
	if res.Code != 200 {
		t.Fatalf("应拿到 200，实际 %d", res.Code)
	}
}

// TestSocksAddrValidation 回归：socks5 只校验 scheme 时，空主机 / 缺端口 /
// 端口越界都会被当成"已启用"，最后只表现成"未发现存活主机"。
func TestSocksAddrValidation(t *testing.T) {
	bad := []string{"socks5://", "socks5://host", "socks5://127.0.0.1:0", "socks5://127.0.0.1:65536", "socks5://127.0.0.1:abc"}
	for _, s := range bad {
		if _, err := NewDialer(time.Second, s, 0); err == nil {
			t.Fatalf("%s 应报错", s)
		}
	}
	for _, s := range []string{"socks5://127.0.0.1:1080", "socks5://proxy.local:1080"} {
		d, err := NewDialer(time.Second, s, 0)
		if err != nil {
			t.Fatalf("%s 应该合法: %v", s, err)
		}
		d.Limiter().Close()
	}
}
