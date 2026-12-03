package console

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 登录失败到阈值后必须进入退避，且退避时长逐次翻倍、封顶。
func TestLoginGuardEscalates(t *testing.T) {
	g := newLoginGuard()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }

	ip := "10.0.0.9"
	for i := 1; i < loginFreeRetries; i++ {
		if blocked, _ := g.fail(ip); blocked {
			t.Fatalf("第 %d 次失败就锁定了，阈值应是 %d", i, loginFreeRetries)
		}
	}
	blocked, backoff := g.fail(ip)
	if !blocked {
		t.Fatalf("第 %d 次失败应触发退避", loginFreeRetries)
	}
	if backoff != loginBaseBackoff {
		t.Fatalf("首次退避 = %s, want %s", backoff, loginBaseBackoff)
	}
	if wait, ok := g.blocked(ip); !ok || wait <= 0 {
		t.Fatalf("退避期内 blocked 应为 true: wait=%s ok=%v", wait, ok)
	}

	// 退避结束后再失败一次：翻倍
	now = now.Add(backoff + time.Second)
	if _, ok := g.blocked(ip); ok {
		t.Fatal("退避到期后不应仍被锁定")
	}
	_, backoff2 := g.fail(ip)
	if backoff2 != loginBaseBackoff*2 {
		t.Fatalf("第二次退避 = %s, want %s", backoff2, loginBaseBackoff*2)
	}

	// 一直失败也不能超过上限
	for i := 0; i < 20; i++ {
		now = now.Add(loginMaxBackoff + time.Second)
		if _, b := g.fail(ip); b > loginMaxBackoff {
			t.Fatalf("退避超过上限: %s", b)
		}
	}
}

// 登录成功后清零，不能因为之前失败过就一直惩罚正确密码。
func TestLoginGuardResetsOnSuccess(t *testing.T) {
	g := newLoginGuard()
	for i := 0; i < loginFreeRetries+2; i++ {
		g.fail("10.0.0.10")
	}
	if _, ok := g.blocked("10.0.0.10"); !ok {
		t.Fatal("应处于退避期")
	}
	g.reset("10.0.0.10")
	if _, ok := g.blocked("10.0.0.10"); ok {
		t.Fatal("reset 后不该还被锁定")
	}
}

// 记账表不能无界增长：伪造来源 IP 刷登录时，map 要有硬上限。
func TestLoginGuardBoundedMemory(t *testing.T) {
	g := newLoginGuard()
	for i := 0; i < loginMaxEntries*3; i++ {
		g.fail("10.1." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250))
	}
	g.mu.Lock()
	n := len(g.byIP)
	g.mu.Unlock()
	if n > loginMaxEntries {
		t.Fatalf("记账表 %d 条，超过上限 %d", n, loginMaxEntries)
	}
}

// 端到端：HTTP 层连续错误密码，达到阈值后应返回 429 + Retry-After。
func TestLoginHTTPRateLimited(t *testing.T) {
	srv, _ := newTestServer(t) // 现有 helper 的密码是 test-pass

	attempt := func(ip, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/login",
			strings.NewReader(`{"password":"`+pass+`"}`))
		req.RemoteAddr = ip
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	for i := 1; i < loginFreeRetries; i++ {
		if code := attempt("192.0.2.7:54321", "wrong").Code; code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败返回 %d, want 401", i, code)
		}
	}
	rec := attempt("192.0.2.7:54321", "wrong")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("达到阈值后应为 429，实际 %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 响应缺少 Retry-After")
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("响应不是 JSON: %v", err)
	}
	if msg, _ := payload["error"].(string); !strings.Contains(msg, "失败次数过多") {
		t.Fatalf("错误信息不明确: %v", payload)
	}

	// 正确密码在退避期内同样被拒（否则限速就成了摆设）
	if code := attempt("192.0.2.7:54321", "test-pass").Code; code != http.StatusTooManyRequests {
		t.Fatalf("退避期内用正确密码登录应仍被拒，实际 %d", code)
	}

	// 换一个网段不受影响：限速按来源子网记，不是全局开关
	if code := attempt("198.51.100.8:1234", "test-pass").Code; code != http.StatusOK {
		t.Fatalf("另一个 IP 登录失败: %d", code)
	}
}

// 同一子网的另一个地址必须共享退避：否则 IPv6 /64 换地址就能绕过限速。
func TestLoginGuardSharesSubnet(t *testing.T) {
	g := newLoginGuard()
	k1, k2 := clientKey("2001:db8:1:2::1"), clientKey("2001:db8:1:2::ffff")
	if k1 != k2 {
		t.Fatalf("同一 /64 应归一成同一记账键: %q vs %q", k1, k2)
	}
	other := clientKey("2001:db8:1:3::1")
	if other == k1 {
		t.Fatal("不同 /64 不应共享记账键")
	}
	for i := 1; i < loginFreeRetries; i++ {
		g.fail(k1)
	}
	if blocked, _ := g.fail(k2); !blocked {
		t.Fatal("同子网另一个地址应继承退避")
	}
	if blocked, _ := g.fail(other); blocked {
		t.Fatal("不同子网不应受影响")
	}

	// IPv4 按 /24：同网段共享，邻段不共享
	if clientKey("10.0.0.1") != clientKey("10.0.0.200") {
		t.Fatal("IPv4 同 /24 应共享记账键")
	}
	if clientKey("10.0.0.1") == clientKey("10.0.1.1") {
		t.Fatal("IPv4 不同 /24 不应共享记账键")
	}
}

// 记账表记满时只淘汰最旧的一条，不能整表清空（否则退避记录会被一起抹掉）。
func TestLoginGuardEvictsNotResets(t *testing.T) {
	g := newLoginGuard()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }

	// 先让一个 IP 进入退避，并且它的 lastSeen 比后面灌入的都新
	victim := "10.9.9.9"
	for i := 0; i < loginFreeRetries; i++ {
		g.fail(victim)
	}
	if _, blocked := g.blocked(victim); !blocked {
		t.Fatal("预置的退避没生效")
	}
	if len(g.byIP) != 1 {
		t.Fatalf("预置后记账表应有 1 条，实际 %d", len(g.byIP))
	}

	// 用大量来源填满表：victim 的 lastSeen 最早（now 未变），会被淘汰；
	// 但只要不是整表清空，剩下的条目仍在。
	for i := 0; i < loginMaxEntries+50; i++ {
		g.fail("10." + strconv.Itoa(i/65536) + "." + strconv.Itoa((i/256)%256) + "." + strconv.Itoa(i%256))
	}
	if n := len(g.byIP); n > loginMaxEntries {
		t.Fatalf("记账表 %d 条，超过上限 %d", n, loginMaxEntries)
	}
	if len(g.byIP) < loginMaxEntries-10 {
		t.Fatalf("表被整表清空了：只剩 %d 条", len(g.byIP))
	}
}
