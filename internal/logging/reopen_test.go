package logging

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// 回归：重复 OpenFile 过去会再起一个 flusher、旧 ticker 不回收，
// Close 还可能把"已关闭的 fd"留给后台 flusher 写。
func TestOpenFileTwice(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log")

	l := New(3, true, false)
	l.SetOutput(io.Discard)
	if err := l.OpenFile(a); err != nil {
		t.Fatal(err)
	}
	l.Info("first")
	if err := l.OpenFile(b); err != nil {
		t.Fatal(err)
	}
	l.Info("second")
	l.Close()
	l.Close() // 幂等

	read := func(p string) string {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if got := read(a); !strings.Contains(got, "first") {
		t.Fatalf("第一个文件缺少内容: %q", got)
	}
	gotB := read(b)
	if !strings.Contains(gotB, "second") {
		t.Fatalf("第二个文件缺少内容: %q", gotB)
	}
	if strings.Contains(gotB, "first") {
		t.Fatalf("reopen 后旧日志串进了新文件: %q", gotB)
	}
}

// 并发写 + 重开 + 关闭：主要给 -race 用，验证没有 flusher/锁竞争。
func TestConcurrentLogAndReopen(t *testing.T) {
	dir := t.TempDir()
	l := New(3, true, false)
	l.SetOutput(io.Discard)
	if err := l.OpenFile(filepath.Join(dir, "x.log")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				l.Info("g%d-%d", g, i)
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_ = l.OpenFile(filepath.Join(dir, "y.log"))
		}
	}()
	wg.Wait()
	l.Close()
}
