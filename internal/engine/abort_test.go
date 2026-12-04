package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestFinishVerb 锁住"中止绝不说完成"。
//
// 回归背景（v2.3.4 遗留）：-gt 到点或 Ctrl-C 之后走的是正常收尾，日志打
// 「扫描完成：命中 0 条」、CLI 返回 0。实测 -gt 2s 扫 65536 个探测只跑了 127 个，
// 自动化与写报告的人都会把半成品当成扫干净的结果。
func TestFinishVerb(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, "扫描完成"},
		{ErrAborted, "扫描中止（结果不完整）"},
		{errors.New("断点文件损坏"), "扫描中止"},
	}
	for _, c := range cases {
		if got := finishVerb(c.err); got != c.want {
			t.Errorf("finishVerb(%v) = %q, want %q", c.err, got, c.want)
		}
	}
	if strings.Contains(finishVerb(ErrAborted), "完成") {
		t.Fatal("被中止时不允许出现「完成」二字")
	}
}

// TestFinishVerbWrappedAbort 中止错误被下层包一层（%w）也必须认得。
func TestFinishVerbWrappedAbort(t *testing.T) {
	wrapped := errors.Join(errors.New("收尾"), ErrAborted)
	if got := finishVerb(wrapped); !strings.Contains(got, "不完整") {
		t.Fatalf("包裹后的中止错误应判成中止，实际 %q", got)
	}
}

// TestRunReturnsErrAborted 引擎被中止时必须返回 ErrAborted（而不是 nil）。
// 只有返回它，main 才给 rc=3、控制台才记 TaskStopped。
func TestRunReturnsErrAborted(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1")

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 一进引擎就已经是"被打断"状态

	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	select {
	case err := <-done:
		if !errors.Is(err, ErrAborted) {
			t.Fatalf("Run 返回 %v, want ErrAborted", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("ctx 已取消，Run 仍未返回（中止路径卡住了）")
	}
}

// TestAbortReason 日志里要直接说清是谁停的。
func TestAbortReason(t *testing.T) {
	if got := abortReason(context.DeadlineExceeded); !strings.Contains(got, "全局超时") {
		t.Errorf("超时应说明 -gt，实际 %q", got)
	}
	if got := abortReason(context.Canceled); !strings.Contains(got, "中断") {
		t.Errorf("取消应说明中断，实际 %q", got)
	}
}
