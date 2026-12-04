package netx

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// 起几个本地监听端口，验证扫描能准确识别开放/关闭
func TestScanPorts(t *testing.T) {
	var openPorts []int
	var listeners []net.Listener
	for i := 0; i < 3; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		p, _ := strconv.Atoi(portStr)
		openPorts = append(openPorts, p)
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}(ln)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()

	// 找一个确认关闭的端口（避免与开放端口重合）
	inUse := map[int]bool{}
	for _, p := range openPorts {
		inUse[p] = true
	}
	closed := 0
	for cand := 42000; cand < 43000; cand++ {
		if inUse[cand] {
			continue
		}
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cand)), 100*time.Millisecond)
		if err != nil {
			closed = cand
			break
		}
		_ = c.Close()
	}
	if closed == 0 {
		t.Skip("找不到可用的关闭端口")
	}
	ports := append([]int{}, openPorts...)
	ports = append(ports, closed)

	d, err := NewDialer(300*time.Millisecond, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var opened int64
	got, err := d.ScanPorts(context.Background(), []string{"127.0.0.1"}, ports, PortScanOptions{
		Threads: 20, Timeout: 300 * time.Millisecond,
	}, func(host string, port int) {
		atomic.AddInt64(&opened, 1)
	})
	if err != nil {
		t.Fatal(err)
	}
	open := got["127.0.0.1"]
	if len(open) != len(openPorts) {
		t.Fatalf("开放端口识别错误: 期望 %v, 实际 %v", openPorts, open)
	}
	if atomic.LoadInt64(&opened) != int64(len(openPorts)) {
		t.Fatalf("回调次数错误: %d", opened)
	}
	for _, p := range open {
		if p == closed {
			t.Fatalf("误报关闭端口 %d", p)
		}
	}
}

func TestScanPortsCancel(t *testing.T) {
	d, _ := NewDialer(200*time.Millisecond, "", 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// 全端口范围 + 已取消的 ctx：应立即返回而不是跑完
	start := time.Now()
	_, err := d.ScanPorts(ctx, []string{"192.0.2.1"}, []int{1, 2, 3, 4, 5, 6, 7, 8}, PortScanOptions{Threads: 4}, nil)
	if err == nil {
		t.Fatal("ctx 取消后应返回错误")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("取消后仍运行 %s", elapsed)
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(50)
	start := time.Now()
	ctx := context.Background()
	for i := 0; i < 100; i++ {
		if err := l.Wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	// 100 个令牌、50/s：至少 1 秒
	if elapsed < 900*time.Millisecond {
		t.Fatalf("限速未生效: %s", elapsed)
	}
	if err := (*Limiter)(nil).Wait(ctx); err != nil {
		t.Fatal("nil Limiter 应放行")
	}
}

func TestSurvivalTCPFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	d, _ := NewDialer(300*time.Millisecond, "", 0)
	alive := d.SurvivalScan(context.Background(), []string{"127.0.0.1"}, SurvivalOptions{
		Threads:     4,
		Timeout:     300 * time.Millisecond,
		TCPPorts:    []int{port},
		FallbackTCP: true,
	}, nil)
	if len(alive) != 1 {
		t.Fatalf("TCP 兜底存活探测失败: %v", alive)
	}
}

func TestGuessScheme(t *testing.T) {
	d, _ := NewDialer(time.Second, "", 0)
	if got := d.GuessScheme("127.0.0.1", 443, time.Second); got != "https" {
		t.Fatalf("443 应判定为 https, got %s", got)
	}
	if got := d.GuessScheme("127.0.0.1", 8080, 100*time.Millisecond); got != "http" {
		t.Fatalf("无监听端口应判定为 http, got %s", got)
	}
}

// TestMaxRedirectZeroDoesNotFollow 回归：-max-redirect 0 必须完全不跟随跳转。
func TestMaxRedirectZeroDoesNotFollow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	d, err := NewDialer(2*time.Second, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Limiter().Close()
	h, err := NewHTTPClientWithOptions(2*time.Second, d, HTTPOptions{MaxRedirect: 0, Threads: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	res, err := h.Get(context.Background(), srv.URL+"/a", FetchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Code != 302 {
		t.Fatalf("-max-redirect 0 不应跟随跳转，实际 code=%d", res.Code)
	}
}
