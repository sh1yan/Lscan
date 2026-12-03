package external

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"Lscan/internal/config"
	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

// writeManifest 在临时目录写一个清单
func writeManifest(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func newCtx(t *testing.T, target plugin.Target) (*plugin.Context, *[]plugin.Result) {
	t.Helper()
	var got []plugin.Result
	log := logging.New(5, true, false)
	emit := func(r plugin.Result) { got = append(got, r) }
	c := plugin.NewContext(context.Background(), target, &config.Config{Timeout: time.Second}, log, nil, nil, nil, emit)
	return c.Clone(plugin.Metadata{Name: "test"}, target), &got
}

func TestLoadAndRunJSONL(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "demo.yaml", `
name: demo-jsonl
kind: vuln
ports: [8080]
output: jsonl
command:
  - sh
  - -c
  - 'printf ''{"host":"{{target}}","template-id":"cve-2024-0001","info":{"name":"演示漏洞","severity":"high"}}\n{"target":"x","title":"第二条"}\n'''
`)
	plugins, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(plugins) != 1 {
		t.Fatalf("应加载 1 个插件, got %d", len(plugins))
	}
	if p, ok := plugin.Lookup("demo-jsonl"); !ok || p.Meta().Kind != plugin.KindVuln {
		t.Fatal("插件注册失败")
	}

	c, results := newCtx(t, plugin.Target{Host: "1.2.3.4", Port: 8080})
	if err := plugins[0].Run(c); err != nil {
		t.Fatal(err)
	}
	if len(*results) != 2 {
		t.Fatalf("应解析出 2 条结果, got %d: %+v", len(*results), *results)
	}
	r := (*results)[0]
	if r.Severity != plugin.SeverityHigh || r.Plugin != "demo-jsonl" {
		t.Fatalf("字段映射错误: %+v", r)
	}
	if r.Title != "演示漏洞" {
		t.Fatalf("title 未取到 info.name: %+v", r)
	}
}

func TestLoadAndRunLines(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "lines.yaml", `
name: demo-lines
kind: discovery
output: lines
severity: low
command: ["sh", "-c", "echo hello-{{host}}:{{port}}; echo second"]
`)
	plugins, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, results := newCtx(t, plugin.Target{Host: "10.0.0.9", Port: 81})
	if err := plugins[0].Run(c); err != nil {
		t.Fatal(err)
	}
	if len(*results) != 2 {
		t.Fatalf("got %d results", len(*results))
	}
	if (*results)[0].Title != "hello-10.0.0.9:81" || (*results)[0].Severity != plugin.SeverityLow {
		t.Fatalf("占位符替换/等级错误: %+v", (*results)[0])
	}
}

func TestLoadInvalid(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "bad.yaml", "name: bad\n")
	if _, err := Load(dir); err == nil {
		t.Fatal("缺少 command 应报错")
	}
}

func TestLoadMissingDir(t *testing.T) {
	if _, err := Load("/nonexistent-dir-xxx"); err != nil {
		t.Fatalf("目录不存在应静默跳过: %v", err)
	}
	if _, err := Load(""); err != nil {
		t.Fatal(err)
	}
}

func TestCommandFailureIsNotFatal(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "fail.yaml", `
name: demo-fail
kind: discovery
output: lines
command: ["sh", "-c", "exit 3"]
`)
	plugins, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, results := newCtx(t, plugin.Target{Host: "1.1.1.1", Port: 1})
	if err := plugins[0].Run(c); err != nil {
		t.Fatalf("外部命令失败不应中断扫描: %v", err)
	}
	if len(*results) != 0 {
		t.Fatal("不应有结果")
	}
}
