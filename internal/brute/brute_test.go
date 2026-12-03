package brute

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunStopsOnHit(t *testing.T) {
	e := New(nil)
	var calls int64
	res := e.Run(context.Background(), []string{"root", "admin"}, []string{"123", "admin", "root", "x", "y"},
		Options{Threads: 1}, func(ctx context.Context, c Credential) (bool, map[string]any, error) {
			atomic.AddInt64(&calls, 1)
			if c.User == "root" && c.Pass == "admin" {
				return true, map[string]any{"ok": true}, nil
			}
			return false, nil, nil
		})
	if !res.Hit {
		t.Fatal("应命中 root/admin")
	}
	if res.Cred.User != "root" || res.Cred.Pass != "admin" {
		t.Fatalf("命中凭据错误: %+v", res.Cred)
	}
	if n := atomic.LoadInt64(&calls); n >= 10 {
		t.Fatalf("命中后未中断，仍执行了 %d 次", n)
	}
}

func TestRunNoHit(t *testing.T) {
	e := New(nil)
	res := e.Run(context.Background(), []string{"a"}, []string{"1", "2", "3"}, Options{Threads: 2},
		func(ctx context.Context, c Credential) (bool, map[string]any, error) {
			return false, nil, nil
		})
	if res.Hit {
		t.Fatal("不应命中")
	}
	if res.Tried != 3 {
		t.Fatalf("Tried = %d", res.Tried)
	}
}

func TestRunConcurrent(t *testing.T) {
	e := New(nil)
	var concurrent, maxConcurrent int64
	res := e.Run(context.Background(), []string{"u"}, []string{"1", "2", "3", "4", "5", "6", "7", "8"},
		Options{Threads: 4}, func(ctx context.Context, c Credential) (bool, map[string]any, error) {
			cur := atomic.AddInt64(&concurrent, 1)
			for {
				m := atomic.LoadInt64(&maxConcurrent)
				if cur <= m || atomic.CompareAndSwapInt64(&maxConcurrent, m, cur) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			atomic.AddInt64(&concurrent, -1)
			return false, nil, nil
		})
	if res.Tried != 8 {
		t.Fatalf("Tried = %d", res.Tried)
	}
	if maxConcurrent > 4 {
		t.Fatalf("并发超过限制: %d", maxConcurrent)
	}
	if maxConcurrent < 2 {
		t.Fatalf("并发未生效: %d", maxConcurrent)
	}
}

func TestEmptyDict(t *testing.T) {
	e := New(nil)
	res := e.Run(context.Background(), nil, []string{"1"}, Options{}, nil)
	if res.Hit || res.Tried != 0 {
		t.Fatalf("空字典应直接返回: %+v", res)
	}
}

func TestDedupeNonEmpty(t *testing.T) {
	got := DedupeNonEmpty([]string{"a", "a", " ", "b", ""}, true)
	if len(got) != 3 {
		t.Fatalf("去重结果: %v", got)
	}
	got = DedupeNonEmpty([]string{"a", "", "b"}, false)
	if len(got) != 2 {
		t.Fatalf("去重结果: %v", got)
	}
}
