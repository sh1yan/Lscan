package brute

import (
	"context"
	"math"
	"testing"
	"time"
)

// TestWorkerPanicDoesNotCrash 一次性 check 里 panic 不能把进程带走，
// 只能算作这次尝试失败。
func TestWorkerPanicDoesNotCrash(t *testing.T) {
	e := New(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	calls := 0
	res := e.Run(ctx, []string{"root"}, []string{"a", "b", "c"}, Options{Threads: 1}, func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
		calls++
		if calls == 1 {
			panic("driver exploded")
		}
		return false, nil, nil
	})
	if res.Hit {
		t.Fatal("panic 不应被当成命中")
	}
	if calls < 2 {
		t.Fatalf("panic 之后应继续尝试剩余凭据，实际只跑了 %d 次", calls)
	}
	_ = math.MaxInt
}
