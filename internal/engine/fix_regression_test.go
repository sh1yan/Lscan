package engine

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestSingleModeFingerprintStage 回归：结果里明明有 plugin=fingerprint，
// 但 -m fingerprint 报"未知插件"、-nm fingerprint 静默无效。
func TestSingleModeFingerprintStage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		_, _ = w.Write([]byte("<html><head><title>fp</title></head></html>"))
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	eng := newTestEngine(t, "-h", host, "-p", portStr, "-m", "fingerprint", "-np", "-time", "2")
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	if _, ok := findRecord(eng.sink.Records(), "fingerprint"); !ok {
		t.Fatalf("-m fingerprint 应该产出服务指纹，实际结果: %+v", eng.sink.Records())
	}
}

// TestNoModulesFingerprintDisablesStage 回归：-nm fingerprint 必须真的关掉服务指纹阶段
// （它不是注册插件，早先写进 -nm 会被静默忽略）。
func TestNoModulesFingerprintDisablesStage(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-satt", "-nm", "fingerprint")
	if !eng.cfg.NoServiceProbe {
		t.Fatal("-nm fingerprint 应等价于 -nosp")
	}
	// -nm service 是别名
	eng2 := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-satt", "-nm", "service")
	if !eng2.cfg.NoServiceProbe {
		t.Fatal("-nm service 应等价于 -nosp")
	}
}

// TestReportWriteFailureIsReported 回归：-html/-sarif/-assets/-json-summary 写失败
// 只打一行 ERROR 然后 exit 0，CI 会以为产物已生成。
func TestReportWriteFailureIsReported(t *testing.T) {
	dir := t.TempDir()
	// 用一个"文件"当目录：在其下建子路径必然失败
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng := newTestEngine(t,
		"-u", "http://127.0.0.1:1/",
		"-m", "webtitle",
		"-html", filepath.Join(blocker, "sub", "r.html"),
		"-sarif", filepath.Join(blocker, "sub", "r.sarif"),
		"-assets", filepath.Join(blocker, "sub", "r.csv"),
		"-json-summary", filepath.Join(blocker, "sub", "r.json"),
	)
	// 目标不可达也没关系：只要走到 writeReports 就会记下失败
	_ = eng.Run(context.Background())
	errs := eng.ReportErrors()
	if len(errs) != 4 {
		t.Fatalf("应有 4 个报告写入失败，实际 %d: %v", len(errs), errs)
	}
}

// TestReportWriteSuccessNoError 确认正常写盘不会误报。
func TestReportWriteSuccessNoError(t *testing.T) {
	dir := t.TempDir()
	eng := newTestEngine(t,
		"-u", "http://127.0.0.1:1/",
		"-m", "webtitle",
		"-html", filepath.Join(dir, "r.html"),
		"-sarif", filepath.Join(dir, "r.sarif"),
	)
	_ = eng.Run(context.Background())
	if errs := eng.ReportErrors(); len(errs) != 0 {
		t.Fatalf("不该有报告错误: %v", errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "r.html")); err != nil {
		t.Fatalf("HTML 报告应存在: %v", err)
	}
}
