package logging

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func TestLevelFiltering(t *testing.T) {
	var buf bytes.Buffer
	l := New(2, true, false) // LevelInfo
	l.SetOutput(&buf)
	l.Debug("debug %d", 1)
	l.Info("info")
	l.Warning("warn")
	l.Error("err")
	out := buf.String()
	if strings.Contains(out, "debug") || strings.Contains(out, "warn") {
		t.Fatalf("低等级日志未过滤:\n%s", out)
	}
	if !strings.Contains(out, "info") || !strings.Contains(out, "err") {
		t.Fatalf("应输出 info/error:\n%s", out)
	}
}

func TestQuietOnlyResults(t *testing.T) {
	var buf bytes.Buffer
	l := New(5, true, true)
	l.SetOutput(&buf)
	l.Info("普通信息")
	l.Success("命中 %s", "x")
	l.Raw("banner")
	l.Always("表格行")
	out := buf.String()
	if strings.Contains(out, "普通信息") || strings.Contains(out, "banner") {
		t.Fatalf("quiet 模式应抑制普通输出:\n%s", out)
	}
	if !strings.Contains(out, "命中") || !strings.Contains(out, "表格行") {
		t.Fatalf("quiet 模式应保留结果:\n%s", out)
	}
}

func TestConcurrentSafety(t *testing.T) {
	var buf bytes.Buffer
	l := New(5, true, false)
	l.SetOutput(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l.Info("并发 %d", i)
			l.Success("命中 %d", i)
		}(i)
	}
	wg.Wait()
	if n := strings.Count(buf.String(), "\n"); n != 100 {
		t.Fatalf("并发写入丢行: %d", n)
	}
}

func TestClean(t *testing.T) {
	if got := Clean("\x1b[31mred\x1b[0m"); got != "red" {
		t.Fatalf("got %q", got)
	}
}
