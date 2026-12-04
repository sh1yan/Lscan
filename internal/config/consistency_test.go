package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestMultipleDurationErrorsListedInOrder 回归：多个时长参数同时写错时，
// 必须按声明顺序全部列出（早先是 map 遍历，报哪条随机、且只报一条）。
func TestMultipleDurationErrorsListedInOrder(t *testing.T) {
	for i := 0; i < 8; i++ { // 多跑几次，随机顺序会暴露出来
		_, err := Parse([]string{"-h", "1.1.1.1", "-p", "1", "-time", "abc", "-gt", "xyz"})
		if err == nil {
			t.Fatal("-time/-gt 同时写错应该报错")
		}
		msg := err.Error()
		if !strings.Contains(msg, "-time") || !strings.Contains(msg, "-gt") {
			t.Fatalf("两个参数的错误都要报出来，实际 %q", msg)
		}
		if strings.Index(msg, "-time") > strings.Index(msg, "-gt") {
			t.Fatalf("错误顺序应与声明顺序一致（-time 在 -gt 前），实际 %q", msg)
		}
	}
}

// TestEmptyDurationRejected 回归：-time "" 不能静默当默认值。
func TestEmptyDurationRejected(t *testing.T) {
	_, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-time="})
	if err == nil {
		t.Fatal("-time= 空值应该报错")
	}
	if !strings.Contains(err.Error(), "-time") || !strings.Contains(err.Error(), "不能为空") {
		t.Fatalf("错误文案应说明空值，实际 %q", err)
	}
}

// TestPortAndPortFileConflict 回归：-p 与 -pf 同时给时报冲突（此前静默按 -p）。
func TestPortAndPortFileConflict(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "ports.txt")
	if err := os.WriteFile(pf, []byte("80\n443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Parse([]string{"-h", "127.0.0.1", "-p", "8080", "-pf", pf})
	if err == nil {
		t.Fatal("-p 与 -pf 同时给应该报错")
	}
	if !strings.Contains(err.Error(), "-p") || !strings.Contains(err.Error(), "-pf") {
		t.Fatalf("错误文案应同时点出两个参数，实际 %q", err)
	}
}

// TestOutputPathConflicts 回归：-db / -resume 与报告同路径要拦下来。
func TestOutputPathConflicts(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"db 与 o", []string{"-h", "1.1.1.1", "-p", "1", "-db", "same.txt", "-o", "same.txt"}, "-db"},
		{"resume 与 o", []string{"-h", "1.1.1.1", "-p", "1", "-resume", "r.txt", "-o", "r.txt"}, "-resume"},
		{"resume 与 json", []string{"-h", "1.1.1.1", "-p", "1", "-resume", "r.txt", "-json", "r.txt"}, "-resume"},
	}
	for _, c := range cases {
		_, err := Parse(c.args)
		if err == nil {
			t.Fatalf("%s：同路径应该报错", c.name)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s：错误应指明 %s，实际 %q", c.name, c.want, err)
		}
	}
	// -no-save-db 时台账根本不打开，不该为没发生的事报错
	if _, err := Parse([]string{"-h", "1.1.1.1", "-p", "1", "-no-save-db", "-db", "x.txt", "-o", "x.txt"}); err != nil {
		t.Fatalf("-no-save-db 下 -db 与 -o 同路径不该报错，实际 %v", err)
	}
}

// TestSamePathCaseInsensitive 回归：大小写不敏感的文件系统上，
// out.txt 与 OUT.TXT 是同一个文件，必须被拦下。
func TestSamePathCaseInsensitive(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "out.txt")
	b := filepath.Join(dir, "OUT.TXT")
	// 两个都不存在的场景：darwin/windows 视为同一文件，Linux 不是
	if got := samePath(a, b); got != (runtime.GOOS == "darwin" || runtime.GOOS == "windows") {
		t.Fatalf("不存在路径的大小写判定不符合平台预期：%v (GOOS=%s)", got, runtime.GOOS)
	}
	// 都存在的场景：问文件系统（同一 inode 才算）
	if err := os.WriteFile(a, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		if !samePath(a, b) {
			t.Fatal("已存在的同一文件（大小写不同）应判为同一路径")
		}
	}
	if _, err := Parse([]string{"-h", "1.1.1.1", "-p", "1", "-o", a, "-json", b}); err == nil &&
		(runtime.GOOS == "darwin" || runtime.GOOS == "windows") {
		t.Fatal("大小写不同的同一路径应报参数错误")
	}
}

// TestOOBDNSSuffixLabels 回归：空标签 / 标签首尾连字符必须拒绝。
func TestOOBDNSSuffixLabels(t *testing.T) {
	bad := []string{"a..b", "-a.com", "a.-b.com", "a-.com"}
	for _, v := range bad {
		if _, err := Parse([]string{"-h", "1.1.1.1", "-p", "1", "-oob-dns-suffix", v}); err == nil {
			t.Fatalf("-oob-dns-suffix %q 应该报错", v)
		}
	}
	good := []string{"oob.example.com", "a-b.example.com", "x.y"}
	for _, v := range good {
		if _, err := Parse([]string{"-h", "1.1.1.1", "-p", "1", "-oob-dns-suffix", v}); err != nil {
			t.Fatalf("-oob-dns-suffix %q 应该接受，实际 %v", v, err)
		}
	}
}
