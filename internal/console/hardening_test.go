package console

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"Lscan/internal/ledger"
	"Lscan/internal/logging"
)

// 探活接口免登录，但不能替对方做指纹：只回 ok。
func TestHealthIsMinimal(t *testing.T) {
	srv, _ := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health 应 200，实际 %d", rec.Code)
	}
	body := rec.Body.String()
	for _, leak := range []string{"version", "uptime", "running_tasks"} {
		if strings.Contains(body, leak) {
			t.Fatalf("health 不应暴露 %s：%s", leak, body)
		}
	}
}

// 跨站改状态请求一律 403；同源与无 Origin（curl/脚本）放行。
func TestCrossOriginRejected(t *testing.T) {
	srv, _ := newTestServer(t)

	cases := []struct {
		name   string
		origin string
		site   string
		method string
		want   int
	}{
		{"跨站 Origin", "http://evil.example", "", http.MethodPost, http.StatusForbidden},
		{"同站不同源", "http://other.host:8899", "same-site", http.MethodPost, http.StatusForbidden},
		{"同源 Origin", "", "", http.MethodPost, http.StatusUnauthorized},
		{"无 Origin（脚本）", "", "", http.MethodPost, http.StatusUnauthorized},
		{"GET 不校验", "http://evil.example", "", http.MethodGet, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := "/api/tasks"
			if c.method == http.MethodGet {
				path = "/api/health"
			}
			req := httptest.NewRequest(c.method, path, strings.NewReader("{}"))
			req.Host = "127.0.0.1:8899"
			if c.origin != "" {
				req.Header.Set("Origin", c.origin)
			}
			if c.site != "" {
				req.Header.Set("Sec-Fetch-Site", c.site)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("%s：期望 %d，实际 %d（%s）", c.name, c.want, rec.Code, rec.Body.String())
			}
		})
	}

	// 同源（Origin 与 Host 一致）的 POST 应走到鉴权，而不是被判跨站
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader("{}"))
	req.Host = "127.0.0.1:8899"
	req.Header.Set("Origin", "http://127.0.0.1:8899")
	req.Header.Set("Authorization", "Bearer "+tokenOf(t, srv))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("同源请求被误判为跨站：%s", rec.Body.String())
	}
}

// 对外开放 + 弱口令：直接拒绝启动。
func TestWeakPasswordOnPublicListenRejected(t *testing.T) {
	db, err := ledger.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	log := logging.New(1, true, true)
	defer log.Close()

	if _, err := New(Options{Ledger: db, Addr: "0.0.0.0:8899", Log: log, Password: "123456"}); err == nil {
		t.Fatal("对外开放 + 弱口令应拒绝启动")
	}
	if _, err := New(Options{Ledger: db, Addr: ":8899", Log: log, Password: "123456"}); err == nil {
		t.Fatal("空 host（全接口）同样应拒绝")
	}
	// 只开本机时不拦：密码强度由使用者自己负责
	if _, err := New(Options{Ledger: db, Addr: "127.0.0.1:8899", Log: log, Password: "123456"}); err != nil {
		t.Fatalf("回环监听不应拒绝弱口令: %v", err)
	}
	// 对外开放 + 足够长的密码：放行
	if _, err := New(Options{Ledger: db, Addr: "0.0.0.0:8899", Log: log, Password: "lscan-console-2026"}); err != nil {
		t.Fatalf("长口令不应被拒: %v", err)
	}
}
