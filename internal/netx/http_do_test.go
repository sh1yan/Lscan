package netx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestDoHonorsGlobalUserAgent 全局 -ua 必须对 PoC 请求（Do）生效。
func TestDoHonorsGlobalUserAgent(t *testing.T) {
	got := make([]http.Header, 0, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Clone())
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, err := NewHTTPClientWithOptions(2*time.Second, mustDialer(t), HTTPOptions{
		UserAgent: "QA-UA-XYZ", MaxRedirect: 10,
	})
	if err != nil {
		t.Fatalf("构造客户端失败: %v", err)
	}
	if _, err := c.Do(context.Background(), RequestSpec{URL: srv.URL}); err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("服务端收到 %d 次请求，期望 1 次", len(got))
	}
	if ua := got[0].Get("User-Agent"); ua != "QA-UA-XYZ" {
		t.Fatalf("全局 -ua 未生效：服务端收到 User-Agent=%q", ua)
	}
}

// TestDoHonorsGlobalCookie 全局 -cookie 必须注入到 PoC 请求。
func TestDoHonorsGlobalCookie(t *testing.T) {
	got := make([]http.Header, 0, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Clone())
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, err := NewHTTPClientWithOptions(2*time.Second, mustDialer(t), HTTPOptions{
		Cookie: "sid=abc123", MaxRedirect: 10,
	})
	if err != nil {
		t.Fatalf("构造客户端失败: %v", err)
	}
	if _, err := c.Do(context.Background(), RequestSpec{URL: srv.URL}); err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("服务端收到 %d 次请求，期望 1 次", len(got))
	}
	if ck := got[0].Get("Cookie"); !strings.Contains(ck, "sid=abc123") {
		t.Fatalf("全局 -cookie 未生效：服务端收到 Cookie=%q", ck)
	}
}

// TestDoTemplateHeadersWin 模板自己写的 UA / Cookie 优先于全局值。
func TestDoTemplateHeadersWin(t *testing.T) {
	got := make([]http.Header, 0, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Clone())
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, err := NewHTTPClientWithOptions(2*time.Second, mustDialer(t), HTTPOptions{
		UserAgent: "GLOBAL-UA", Cookie: "global=1", MaxRedirect: 10,
	})
	if err != nil {
		t.Fatalf("构造客户端失败: %v", err)
	}
	spec := RequestSpec{
		URL: srv.URL,
		Headers: []HeaderKV{
			{Key: "User-Agent", Value: "TEMPLATE-UA"},
			{Key: "Cookie", Value: "tpl=2"},
		},
	}
	if _, err := c.Do(context.Background(), spec); err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("服务端收到 %d 次请求，期望 1 次", len(got))
	}
	if ua := got[0].Get("User-Agent"); ua != "TEMPLATE-UA" {
		t.Fatalf("模板 UA 未生效：服务端收到 User-Agent=%q", ua)
	}
	if ck := got[0].Get("Cookie"); !strings.Contains(ck, "tpl=2") || strings.Contains(ck, "global=1") {
		t.Fatalf("模板 Cookie 未生效：服务端收到 Cookie=%q", ck)
	}
}

// TestDoDefaultUAWhenNoOverride 既没模板 UA 也没 -ua 时，仍要是内置默认 UA。
func TestDoDefaultUAWhenNoOverride(t *testing.T) {
	got := make([]http.Header, 0, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Clone())
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, err := NewHTTPClientWithOptions(2*time.Second, mustDialer(t), HTTPOptions{MaxRedirect: 10})
	if err != nil {
		t.Fatalf("构造客户端失败: %v", err)
	}
	if _, err := c.Do(context.Background(), RequestSpec{URL: srv.URL}); err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if ua := got[0].Get("User-Agent"); !strings.Contains(ua, "lscan") {
		t.Fatalf("默认 UA 缺失：服务端收到 User-Agent=%q", ua)
	}
}

// mustDialer 构造一个直连 dialer（测试用）
func mustDialer(t *testing.T) *Dialer {
	t.Helper()
	d, err := NewDialer(2*time.Second, "", 0)
	if err != nil {
		t.Fatalf("构造 dialer 失败: %v", err)
	}
	return d
}
