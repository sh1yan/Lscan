package engine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"Lscan/internal/config"
	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

func newTestEngine(t *testing.T, args ...string) *Engine {
	t.Helper()
	dir := t.TempDir()
	args = append(args, "-o", filepath.Join(dir, "outcome.txt"), "-logl", "1")
	cfg, err := config.Parse(args)
	if err != nil {
		t.Fatalf("解析参数失败: %v", err)
	}
	log := logging.New(1, true, false)
	t.Cleanup(log.Close)
	eng, err := New(cfg, log)
	if err != nil {
		t.Fatalf("构造引擎失败: %v", err)
	}
	t.Cleanup(eng.Close)
	return eng
}

func findRecord(recs []plugin.Result, pluginName string) (plugin.Result, bool) {
	for _, r := range recs {
		if r.Plugin == pluginName {
			return r, true
		}
	}
	return plugin.Result{}, false
}

func TestEnginePocStageEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/config" {
			fmt.Fprint(w, "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://git.example.com/x.git\n")
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	pocDir := t.TempDir()
	pocYAML := `id: e2e-git
info: {name: Git 泄露, severity: high}
rules:
  r0:
    request: {method: GET, path: /.git/config}
    expression: response.status == 200 && response.body.bcontains(b"repositoryformatversion")
expression: r0()
`
	if err := os.WriteFile(filepath.Join(pocDir, "git.yaml"), []byte(pocYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := newTestEngine(t, "-u", srv.URL, "-m", "poc", "-poc", pocDir, "-np")
	if !eng.pocOn {
		t.Fatal("PoC 插件未启用")
	}
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	rec, ok := findRecord(eng.sink.Records(), "poc")
	if !ok {
		t.Fatalf("没有 PoC 命中，记录: %+v", eng.sink.Records())
	}
	if rec.Severity != plugin.SeverityHigh || rec.Title != "Git 泄露" {
		t.Fatalf("PoC 结果字段错误: %+v", rec)
	}
	if rec.Data["poc"] != "e2e-git" {
		t.Fatalf("poc id 错误: %v", rec.Data["poc"])
	}
	if _, ok := rec.Data["request"]; !ok {
		t.Fatal("缺少请求证据")
	}
}

// fakeSSHPlugin 顶替内置 ssh 插件：只记录是否被路由到，不做真实爆破。
type fakeSSHPlugin struct{ hits int32 }

func (f *fakeSSHPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "ssh",
		Kind:          plugin.KindAuth,
		DefaultAttack: true,
		RequiresPort:  true,
	}
}

func (f *fakeSSHPlugin) Run(c *plugin.Context) error {
	atomic.AddInt32(&f.hits, 1)
	return nil
}

func TestServiceFingerprintRoute(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"))
			_ = conn.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	// 用假 ssh 插件顶替内置实现：验证「服务指纹 → 插件路由」链路，而不是真的爆破
	fake := &fakeSSHPlugin{}
	plugin.Register(fake)
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", portStr, "-satt", "-nm", "poc", "-np")
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	recs := eng.sink.Records()
	rec, ok := findRecord(recs, "fingerprint")
	if !ok {
		t.Fatalf("没有服务指纹结果: %+v", recs)
	}
	if rec.Data["service"] != "ssh" {
		t.Fatalf("服务识别错误: %+v", rec.Data)
	}
	if !strings.Contains(rec.Detail, "OpenSSH") {
		t.Fatalf("产品信息缺失: %q", rec.Detail)
	}
	// 识别为 ssh 后不应再对该端口发 HTTP 标题探测
	if _, ok := findRecord(recs, "webtitle"); ok {
		t.Fatal("SSH 端口不应跑 webtitle")
	}
	if atomic.LoadInt32(&fake.hits) != 1 {
		t.Fatalf("ssh 插件应被路由执行 1 次，实际 %d", fake.hits)
	}
}

// TestWebTargetsCollected 只验证目标收集/去重逻辑，不依赖内置插件注册
// （主程序用 blank import 注册插件，测试二进制里没有这一步）。
func TestWebTargetsCollected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><title>面板</title>ok</html>")
	}))
	defer srv.Close()

	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-m", "survival", "-np")
	// 以上参数只用于构造引擎；这里直接验证收集逻辑本身
	urls := eng.collectWebTargets([]string{srv.URL, srv.URL + "/", "http://127.0.0.1:1"}, nil)
	if len(urls) != 2 {
		t.Fatalf("URL 去重/归一化异常: %v", urls)
	}
	for _, u := range urls {
		if strings.HasSuffix(u, ":1") {
			continue
		}
		if !strings.Contains(u, "127.0.0.1") {
			t.Fatalf("URL 异常: %s", u)
		}
	}
}

// TestAssetHookOnOpenPort 资产发现钩子：只有真正开放的端口才回调。
func TestAssetHookOnOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port

	// 先占一个端口再放掉，拿到一个可预期关闭的端口号
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", fmt.Sprintf("%d,%d", openPort, closedPort),
		"-m", "portscan", "-np", "-t", "4")

	var mu sync.Mutex
	var seen []string
	eng.SetAssetHook(func(host string, port int) {
		mu.Lock()
		seen = append(seen, fmt.Sprintf("%s:%d", host, port))
		mu.Unlock()
	})
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != fmt.Sprintf("127.0.0.1:%d", openPort) {
		t.Fatalf("资产钩子应只对开放端口回调一次: %v", seen)
	}
}
