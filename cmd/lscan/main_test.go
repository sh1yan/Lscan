package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"Lscan/internal/engine"
)

// TestWriteUsageErrorPrintsUsageOnce 锁住"参数错误只带一份用法"。
//
// 回归背景：config.Parse 过去把 flag 包的输出接到 stderr，而 flag 包在解析
// 失败时会自己打印错误并调用一次 Usage；main 又打印「参数错误: …」+ 一份用法。
// 结果 `lscan -bogus` 输出 248 行（错误两遍、124 行用法两遍）。现在 flag 的
// 输出在 newFlagSet 里被丢弃，main 这里是唯一出口。
func TestWriteUsageErrorPrintsUsageOnce(t *testing.T) {
	var buf bytes.Buffer
	writeUsageError(&buf, errors.New("flag provided but not defined: -bogus"))
	out := buf.String()

	if n := strings.Count(out, "常用示例"); n != 1 {
		t.Fatalf("用法应只打印一次，实际 %d 次（总长 %d 字节）", n, len(out))
	}
	if n := strings.Count(out, "参数错误: "); n != 1 {
		t.Fatalf("错误行应只有一行，实际 %d 行", n)
	}
	if !strings.Contains(out, "flag provided but not defined: -bogus") {
		t.Fatalf("错误内容丢失：%q", out[:min(len(out), 80)])
	}
	// 顺序：先错误后用法
	if strings.Index(out, "参数错误: ") > strings.Index(out, "常用示例") {
		t.Fatal("应先打印错误行，再打印用法")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// TestExitCodeFor 锁住退出码语义：0 正常 / 1 扫描异常 / 3 被中断（结果不完整）。
//
// 回归背景：-gt 到点与 Ctrl-C 早先都返回 0，脚本分不出"扫干净了"和"只扫了一半"。
func TestExitCodeFor(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{nil, 0},
		{engine.ErrAborted, 3},
		{fmt.Errorf("包一层: %w", engine.ErrAborted), 3},
		{errors.New("断点文件损坏"), 1},
	}
	for _, c := range cases {
		if got := exitCodeFor(c.err); got != c.want {
			t.Errorf("exitCodeFor(%v) = %d, want %d", c.err, got, c.want)
		}
	}
}
