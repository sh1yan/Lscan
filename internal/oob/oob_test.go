package oob

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newTestClient 用 httptest 包住 Server.Handler，得到一个真实可跑的收集器。
func newTestClient(t *testing.T, s *Server) *Client {
	t.Helper()
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	c, err := New(ts.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestHitRecordedAndChecked(t *testing.T) {
	s := NewServer(ServerOptions{})
	c := newTestClient(t, s)
	token := c.Token()
	if !strings.HasPrefix(token, "lscan") || len(token) != len("lscan")+16 {
		t.Fatalf("token 形状不对: %q", token)
	}

	// 任意 path/query 都要记下来，不能只认固定路径
	for _, p := range []string{"/" + token, "/" + token + "/a/b", "/" + token + "/?x=1&y=%2F"} {
		resp, err := http.Get(c.BaseURL() + p)
		if err != nil {
			t.Fatalf("访问 %s 失败: %v", p, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("命中响应状态 = %d", resp.StatusCode)
		}
		body := make([]byte, 16)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		if got := string(body[:n]); !strings.HasPrefix(got, "ok") {
			t.Fatalf("命中响应体 = %q", got)
		}
	}

	hits, err := c.Check(context.Background(), token)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(hits) != 3 {
		t.Fatalf("命中数 = %d, 期望 3: %+v", len(hits), hits)
	}
	h := hits[2]
	if h.Protocol != "http" || h.Method != "GET" || h.Path != "/"+token+"/?x=1&y=%2F" {
		t.Fatalf("命中字段错误: %+v", h)
	}
	if h.Remote == "" || h.At.IsZero() {
		t.Fatalf("remote/at 缺失: %+v", h)
	}
	if time.Since(h.At) > time.Minute {
		t.Fatalf("时间戳不是 UTC 当前时间: %s", h.At)
	}

	// 别的 token 查不到（token 隔离）
	if other, _ := c.Check(context.Background(), "lscan0000000000000000"); len(other) != 0 {
		t.Fatalf("不同 token 不应串数据: %+v", other)
	}
}

func TestHitAPIJSONShape(t *testing.T) {
	s := NewServer(ServerOptions{})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	if _, err := http.Get(ts.URL + "/tok?q=1"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(ts.URL + "/_oob/api/hits?token=tok")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload struct {
		Token string `json:"token"`
		Hits  []struct {
			Protocol  string `json:"protocol"`
			Remote    string `json:"remote"`
			Method    string `json:"method"`
			Path      string `json:"path"`
			UserAgent string `json:"user_agent"`
			At        string `json:"at"`
		} `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	if payload.Token != "tok" || len(payload.Hits) != 1 {
		t.Fatalf("hit API 形状错误: %+v", payload)
	}
	hit := payload.Hits[0]
	if hit.Protocol != "http" || hit.Method != "GET" || hit.Path != "/tok?q=1" {
		t.Fatalf("hit 内容错误: %+v", hit)
	}
	if _, err := time.Parse(time.RFC3339, hit.At); err != nil {
		t.Fatalf("at 不是 RFC3339: %q (%v)", hit.At, err)
	}
}

func TestHealthEndpoint(t *testing.T) {
	s := NewServer(ServerOptions{})
	c := newTestClient(t, s)
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if _, err := http.Get(c.BaseURL() + "/_oob/api/health"); err != nil {
		t.Fatalf("health 端点不可用: %v", err)
	}
}

func TestServerCapPerToken(t *testing.T) {
	s := NewServer(ServerOptions{MaxPerToken: 3})
	c := newTestClient(t, s)
	token := "cap"
	for i := 0; i < 5; i++ {
		if _, err := http.Get(c.BaseURL() + "/" + token + "/" + string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	hits := s.Hits(token)
	if len(hits) != 3 {
		t.Fatalf("单 token 上限失效: %d", len(hits))
	}
	// 保留的是最后 3 条
	if hits[2].Path != "/cap/e" {
		t.Fatalf("应淘汰最旧命中，实际保留: %+v", hits)
	}
	// 单 token 淘汰也要同步全局计数，否则 health 会虚高
	if h := s.health(); h.Hits != 3 {
		t.Fatalf("health 命中数 = %d, 期望 3", h.Hits)
	}
}

func TestServerGlobalCap(t *testing.T) {
	s := NewServer(ServerOptions{MaxTotal: 3, MaxPerToken: 10})
	c := newTestClient(t, s)
	for _, tk := range []string{"a", "b", "c", "d"} {
		if _, err := http.Get(c.BaseURL() + "/" + tk); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(s.Tokens()); got != 3 {
		t.Fatalf("全局 token 数 = %d, 期望 3", got)
	}
	if len(s.Hits("a")) != 0 {
		t.Fatalf("最旧的 token 应被淘汰")
	}
	if len(s.Hits("d")) != 1 {
		t.Fatalf("最新 token 应保留")
	}
}

func TestServerTTL(t *testing.T) {
	s := NewServer(ServerOptions{TTL: time.Minute})
	now := time.Now()
	s.now = func() time.Time { return now }
	s.record("tk", Hit{Protocol: "http", Path: "/tk", At: now.UTC()})
	if len(s.Hits("tk")) != 1 {
		t.Fatal("未过期前应可见")
	}
	now = now.Add(2 * time.Minute)
	if len(s.Hits("tk")) != 0 {
		t.Fatalf("TTL 过期后应清理: %+v", s.Hits("tk"))
	}
	if len(s.Tokens()) != 0 {
		t.Fatal("过期 token 应被移除")
	}
}

func TestClientWaitReturnsOnHit(t *testing.T) {
	s := NewServer(ServerOptions{})
	c := newTestClient(t, s)
	token := c.Token()

	go func() {
		time.Sleep(150 * time.Millisecond)
		resp, err := http.Get(c.URL(token))
		if err == nil {
			resp.Body.Close()
		}
	}()

	start := time.Now()
	hits := c.Wait(context.Background(), token, 3*time.Second)
	if len(hits) != 1 {
		t.Fatalf("Wait 未拿到命中: %+v", hits)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("命中后应立即返回，实际 %s", elapsed)
	}
}

func TestClientWaitTimeout(t *testing.T) {
	s := NewServer(ServerOptions{})
	c := newTestClient(t, s)
	start := time.Now()
	if hits := c.Wait(context.Background(), "nohit", 300*time.Millisecond); len(hits) != 0 {
		t.Fatalf("不应有命中: %+v", hits)
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("等待时长异常: %s", elapsed)
	}
}

func TestNewRejectsBadURL(t *testing.T) {
	for _, bad := range []string{"", "   ", "ftp://127.0.0.1:9999", "http://", "http:///path"} {
		if _, err := New(bad); err == nil {
			t.Fatalf("%q 应报错", bad)
		}
	}
	// 省略 scheme 要能自动补全
	c, err := New("127.0.0.1:9999")
	if err != nil {
		t.Fatalf("省略 scheme 应可用: %v", err)
	}
	if c.BaseURL() != "http://127.0.0.1:9999" {
		t.Fatalf("归一化错误: %s", c.BaseURL())
	}
}

func TestServerServeAndShutdown(t *testing.T) {
	s := NewServer(ServerOptions{Listen: "127.0.0.1:0"})
	ln, err := s.Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeListener(ctx, ln, nil) }()

	c, err := New("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var healthErr error
	for i := 0; i < 20; i++ {
		if healthErr = c.Health(context.Background()); healthErr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if healthErr != nil {
		t.Fatalf("Serve 启动后 health 失败: %v", healthErr)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("优雅退出返回错误: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve 未在 ctx 取消后退出")
	}
}
