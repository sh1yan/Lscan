package console

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// 首屏会话探活必须免登录且只回 bool，否则前端只能先请求 /api/me 吃 401。
func TestSessionProbe(t *testing.T) {
	srv, _ := newTestServer(t)

	req := httptest.NewRequest("GET", "/api/session", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("未登录 session 状态码 = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"authenticated":false`) {
		t.Fatalf("未登录应返回 authenticated=false: %s", rec.Body.String())
	}

	req = httptest.NewRequest("GET", "/api/session", nil)
	req.Header.Set("Authorization", "Bearer "+tokenOf(t, srv))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"authenticated":true`) {
		t.Fatalf("已登录 session 返回错误: %d %s", rec.Code, rec.Body.String())
	}
}

// 控制台展示的等价命令不应带内部的空输出开关。
func TestCommandHidesInternalOutputFlags(t *testing.T) {
	cmd := (ScanRequest{Targets: "127.0.0.1", Ports: "28080", Mode: "single", Module: "webtitle", NoProbe: true}).Command()
	if strings.Contains(cmd, "-o=") || strings.Contains(cmd, "-json=") {
		t.Fatalf("命令里不应出现内部输出开关: %s", cmd)
	}
	if !strings.Contains(cmd, "-no-color") || !strings.Contains(cmd, "-np") {
		t.Fatalf("命令缺少应有的参数: %s", cmd)
	}
}

// TestLogoutRevokesBearerToken 退出登录后，同一枚 Bearer token 必须立即失效。
func TestLogoutRevokesBearerToken(t *testing.T) {
	srv, _ := newTestServer(t)
	tok := tokenOf(t, srv)

	call := func(method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := call("GET", "/api/overview"); code != 200 {
		t.Fatalf("登录后 overview 应为 200，实际 %d", code)
	}
	if code := call("POST", "/api/logout"); code != 200 {
		t.Fatalf("logout 应为 200，实际 %d", code)
	}
	if code := call("GET", "/api/overview"); code != 401 {
		t.Fatalf("登出后同一 token 应 401，实际 %d", code)
	}
}
