package brute

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestThrottleRetryBounded 锁住"一直限流也要停下来"。
//
// 回归背景：check 恒返回 Throttle 时，worker 退避后把游标退回去重试同一条凭据，
// 没有任何上限——不要 -gt 就永远不结束（实测 3 秒内打了 118 次还在跑），
// 使用者看到的是"扫描卡住"。
func TestThrottleRetryBounded(t *testing.T) {
	eng := New(nil)
	var total int64
	check := func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
		atomic.AddInt64(&total, 1) // check 在多个 worker 里并发跑
		return false, nil, Throttle(errors.New("too many connections"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	res := eng.Run(ctx, []string{"root"}, []string{"a", "b", "c", "d", "e"}, Options{
		Threads:         4,
		ThrottleBackoff: time.Millisecond, // 不真等 1s，否则单测要跑一分多钟
	}, check)
	elapsed := time.Since(start)

	if res.Hit {
		t.Fatal("一直限流不该产生命中")
	}
	// 上限 = 凭据数*3 + 64 = 79 次；留点线程余量。
	if got := atomic.LoadInt64(&total); got > 79+8 {
		t.Fatalf("限流重试打了 %d 次，超过上限（应停在上限附近）", got)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("限流重试耗时 %s：说明还在按 ctx 兜底空转，上限没生效", elapsed)
	}
}

// TestThrottleStillRetriesOnce 一次限流之后仍要把那条凭据补打一次——
// 上限不能把"退避后重试"这个正确行为一起砍掉。
func TestThrottleStillRetriesOnce(t *testing.T) {
	eng := New(nil)
	var mu sync.Mutex
	seen := map[string]int{}
	check := func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		seen[cred.Pass]++
		if seen[cred.Pass] == 1 {
			return false, nil, Throttle(errors.New("slow down"))
		}
		return cred.Pass == "hit", nil, nil
	}

	res := eng.Run(context.Background(), []string{"root"}, []string{"x", "hit"}, Options{
		Threads:         1,
		ThrottleBackoff: time.Millisecond,
	}, check)

	if !res.Hit || res.Cred.Pass != "hit" {
		t.Fatalf("退避后应重试到命中，实际 hit=%v cred=%v", res.Hit, res.Cred)
	}
	mu.Lock()
	n := seen["hit"]
	mu.Unlock()
	if n < 2 {
		t.Fatalf("被限流的凭据没有重试：hit 只打了 %d 次", n)
	}
}
