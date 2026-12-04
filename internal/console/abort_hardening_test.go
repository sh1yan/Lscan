package console

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPocsPageOverflowNoPanic 是 P2-6 的回归：page 取到 int64 极大值时
// page*size 整数溢出成负数，早先只夹取上界，filtered[start:end] 直接
// panic（slice bounds out of range [-20:]），客户端拿到 code=000。
func TestPocsPageOverflowNoPanic(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		src := fmt.Sprintf(`id: ovf-%d
info: {name: ovf-%d, severity: info}
rules:
  r0:
    request: {method: GET, path: /p%d}
    expression: response.status == 200
expression: r0()`, i, i, i)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("p%d.yaml", i)), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srv, _ := newTestServerWithPocs(t, dir)

	for _, page := range []string{
		"9223372036854775807", // maxint：page*20 溢出成负数
		"461168601842738790",  // 恰好让 page*20 接近 int 上界
		"999999999999999",     // 溢出但没到 maxint
	} {
		rec, payload := do(t, srv, http.MethodGet, "/api/pocs?size=20&page="+page, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("page=%s 状态码 %d（panic 会直接断连）", page, rec.Code)
		}
		items, _ := payload["items"].([]any)
		if len(items) != 0 {
			t.Fatalf("page=%s 应返回空列表，实际 %d 条", page, len(items))
		}
	}

	// 负数页码依旧按第 0 页处理（夹到 0，不是报错）
	rec, payload := do(t, srv, http.MethodGet, "/api/pocs?size=20&page=-1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("page=-1 状态码 %d", rec.Code)
	}
	if items, _ := payload["items"].([]any); len(items) != 3 {
		t.Fatalf("page=-1 应按第 0 页返回 3 条，实际 %d 条", len(items))
	}
}

// TestHTTPServerTimeouts 锁住四个超时都在。
// 早先只有 ReadHeaderTimeout：一个声明了 Content-Length 却不发 body 的连接
// 可以一直占着 goroutine，一旦 -web-addr 绑到 0.0.0.0 就是连接耗尽入口。
func TestHTTPServerTimeouts(t *testing.T) {
	srv, _ := newTestServer(t)
	hs := srv.httpServer()
	if hs.Handler == nil {
		t.Fatal("httpServer 没有挂 Handler")
	}
	for name, d := range map[string]time.Duration{
		"ReadHeaderTimeout": hs.ReadHeaderTimeout,
		"ReadTimeout":       hs.ReadTimeout,
		"WriteTimeout":      hs.WriteTimeout,
		"IdleTimeout":       hs.IdleTimeout,
	} {
		if d <= 0 {
			t.Errorf("%s 未设置（= %v）", name, d)
		}
	}
}

// TestCommandQuotesApostrophe 是 P2-7 的回归：目标串里带单引号时，
// 台账里那条"可复制命令"过去会提前闭合引号，粘到终端就把后面的东西当命令执行。
func TestCommandQuotesApostrophe(t *testing.T) {
	req := ScanRequest{
		Targets: `10.0.0.1';echo PWNED;'`,
		Ports:   "80",
		Mode:    "info",
		NoProbe: true,
	}
	cmd := req.Command()
	if strings.Contains(cmd, `';echo PWNED`) {
		t.Fatalf("单引号没有转义，复制出来等于执行注入：%s", cmd)
	}
	if !strings.Contains(cmd, `'\''`) {
		t.Fatalf("应按 POSIX 规则用 '\\'' 转义单引号：%s", cmd)
	}
}

// TestShellQuoteCases 逐条钉住转义口径。
func TestShellQuoteCases(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "''"},
		{"80", "80"},
		{"10.0.0.1,10.0.0.2", "'10.0.0.1,10.0.0.2'"},
		{"a b", "'a b'"},
		{`a'b`, `'a'\''b'`},
		{"a;b", "'a;b'"},
		{"$HOME", "'$HOME'"},
		{"a`id`", "'a`id`'"},
		{"a|b", "'a|b'"},
		{"a&b", "'a&b'"},
		{`a"b`, `'a"b'`},
		{"a=b", "'a=b'"},
		{"plain-value", "plain-value"},
	}
	for _, c := range cases {
		if got := shellQuote(c.in); got != c.want {
			t.Errorf("shellQuote(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// 兜底：转义后的串没有任何"未受保护"的元字符
	for _, in := range []string{"a'b", "$(id)", "x;y"} {
		q := shellQuote(in)
		if !strings.HasPrefix(q, "'") || !strings.HasSuffix(q, "'") {
			t.Errorf("需要转义的参数没有整体加引号: %q → %q", in, q)
		}
	}
}

// TestShellQuoteSurvivesBash 把转义结果真的丢给 bash 解析一遍：
// 取回来的参数必须与原串逐字节相等（等价于"粘贴到终端不会多执行一条命令"）。
// 没有 bash 的环境（Windows CI）跳过。
func TestShellQuoteSurvivesBash(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("没有 bash，跳过真实解析验证")
	}
	raws := []string{
		`10.0.0.1';echo PWNED;'`,
		`a'b`,
		`$(id)`,
		"`id`",
		`x;y`,
		"a b",
		`a$HOME`,
		`a|b&c`,
		`10.0.0.1,10.0.0.2`,
		`plain`,
	}
	for _, raw := range raws {
		cmd := exec.Command(bash, "-c", "printf %s "+shellQuote(raw))
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("bash 解析 %q 失败: %v", raw, err)
		}
		if string(out) != raw {
			t.Fatalf("转义后取回的参数被改了：原 %q → 回 %q（quote=%s）", raw, string(out), shellQuote(raw))
		}
	}
}
