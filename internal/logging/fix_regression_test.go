package logging

import (
	"bytes"
	"strings"
	"testing"
)

// TestErrorSurvivesQuiet 回归：-q 只该压掉 Info/人类可读行，ERROR 必须保留。
//
// 压掉之后的表现是"进程以非 0 退出却一个字都不输出"，脚本/agent 侧连失败原因
// 都拿不到，只能靠猜。
func TestErrorSurvivesQuiet(t *testing.T) {
	var buf bytes.Buffer
	l := New(3, true, true)
	l.SetOutput(&buf)
	defer l.Close()

	l.Info("不该出现")
	l.Warning("也不该出现")
	l.Error("未知插件: nope")
	l.Success("命中一")

	out := buf.String()
	if !strings.Contains(out, "未知插件") {
		t.Fatalf("-q 下 ERROR 也必须输出，实际 %q", out)
	}
	if !strings.Contains(out, "命中一") {
		t.Fatalf("-q 下命中行必须输出，实际 %q", out)
	}
	if strings.Contains(out, "不该出现") || strings.Contains(out, "也不该出现") {
		t.Fatalf("-q 下 Info/Warning 不该输出，实际 %q", out)
	}
}

// TestErrorSurvivesZeroLevel 回归：-logl 0 同样不能把 ERROR 压掉。
func TestErrorSurvivesZeroLevel(t *testing.T) {
	var buf bytes.Buffer
	l := New(0, true, false)
	l.SetOutput(&buf)
	defer l.Close()

	l.Info("info")
	l.Error("扫描异常: boom")

	out := buf.String()
	if !strings.Contains(out, "扫描异常") {
		t.Fatalf("-logl 0 下 ERROR 必须输出，实际 %q", out)
	}
	if strings.Contains(out, "info") {
		t.Fatalf("-logl 0 下 Info 不该输出，实际 %q", out)
	}
}
