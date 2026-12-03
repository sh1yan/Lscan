package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodPoc = `id: good-one
info:
  name: Good
  severity: high
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200
expression: r0()
`

const oobPoc = `id: oob-one
info:
  name: OOB
  severity: high
rules:
  r0:
    request:
      method: GET
      path: /?x={{oob.DNS}}
    expression: oobCheck(oob.ProtocolDNS, 5)
expression: r0()
`

func TestImportCopiesOnlySupported(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "imported")
	if err := os.MkdirAll(filepath.Join(src, "cve"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "cve", "good.yaml"), []byte(goodPoc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "oob.yaml"), []byte(oobPoc), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := run(src, dst, false, "IMPORT.md"); err != nil {
		t.Fatalf("导入失败: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dst, "cve", "good.yaml")); err != nil {
		t.Fatalf("可用模板未复制: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "oob.yaml")); err == nil {
		t.Fatal("OOB 模板不应被复制")
	}
	data, err := os.ReadFile(filepath.Join(dst, "IMPORT.md"))
	if err != nil {
		t.Fatalf("清单未生成: %v", err)
	}
	text := string(data)
	if !strings.Contains(text, "跳过：1") || !strings.Contains(text, "反连平台") || !strings.Contains(text, "oob.yaml") {
		t.Fatalf("清单内容不完整:\n%s", text)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "imported")
	if err := os.WriteFile(filepath.Join(src, "good.yaml"), []byte(goodPoc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(src, dst, true, "IMPORT.md"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("dry-run 不应创建目标目录")
	}
}

// TestImportAllowOOB 验证 -allow-oob：反连模板从“被跳过”变成“可导入”。
func TestImportAllowOOB(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "imported")
	if err := os.WriteFile(filepath.Join(src, "oob.yaml"), []byte(oobPoc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runWith(src, dst, false, "IMPORT.md", true); err != nil {
		t.Fatalf("导入失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "oob.yaml")); err != nil {
		t.Fatalf("allow-oob 后 OOB 模板应被复制: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "IMPORT.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "反连平台") {
		t.Fatalf("启用 OOB 后不应再报“反连平台”跳过:\n%s", data)
	}
	if !strings.Contains(string(data), "可用模板：1") {
		t.Fatalf("清单统计不对:\n%s", data)
	}
}
