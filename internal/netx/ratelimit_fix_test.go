package netx

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

// 限速器要"说到做到"：旧实现每个 tick 只放一个令牌，实测高区间只能给到 64%~91%。
func TestLimiterAccuracy(t *testing.T) {
	if testing.Short() {
		t.Skip("耗时用例，-short 下跳过")
	}
	const rate = 5000
	l := NewLimiter(rate)
	defer l.Close()
	ctx := context.Background()

	// 先消耗掉初始突发（1 秒的量），再测稳态。
	for i := 0; i < rate; i++ {
		if err := l.Wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	for i := 0; i < rate; i++ {
		if err := l.Wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	// 稳态放行 rate 个令牌应约 1s；允许 ±20% 的调度抖动。
	if elapsed < 800*time.Millisecond || elapsed > 1200*time.Millisecond {
		t.Fatalf("rate=%d 时放行 %d 个令牌用了 %s，期望约 1s", rate, rate, elapsed.Round(time.Millisecond))
	}
}

func TestLimiterCloseIsIdempotent(t *testing.T) {
	l := NewLimiter(100)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Close()
		}()
	}
	wg.Wait()
	if err := l.Wait(context.Background()); !errors.Is(err, ErrLimiterClosed) {
		t.Fatalf("Close 之后 Wait 应返回 ErrLimiterClosed，实际 %v", err)
	}
}

func TestLimiterWaitHonorsStop(t *testing.T) {
	l := NewLimiter(1)
	// 消耗初始令牌后，下一次 Wait 必须等约 1s；Close 要能立刻把它唤醒。
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.Wait(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	l.Close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLimiterClosed) {
			t.Fatalf("期望 ErrLimiterClosed，实际 %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close 之后等待者没有被唤醒")
	}
}

func TestLimiterNilSafe(t *testing.T) {
	var l *Limiter
	if err := l.Wait(context.Background()); err != nil {
		t.Fatalf("nil Limiter 应放行: %v", err)
	}
	l.Close()
	if l.Rate() != 0 {
		t.Fatal("nil Limiter 的 Rate 应为 0")
	}
}

func TestLimiterSetRate(t *testing.T) {
	l := NewLimiter(10)
	defer l.Close()
	l.SetRate(200)
	if got := l.Rate(); got != 200 {
		t.Fatalf("SetRate 后 Rate=%d, want 200", got)
	}
	l.SetRate(0) // 误用：忽略
	if got := l.Rate(); got != 200 {
		t.Fatalf("SetRate(0) 不该改变速率，实际 %d", got)
	}
}

// IsRefused 必须跨平台成立：Windows 的 10061 错误文本里没有 "connection refused"。
func TestIsRefused(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unix 拒绝", &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}, true},
		{"windows 文案", errors.New("connectex: No connection could be made because the target machine actively refused it."), true},
		{"经典文案", errors.New("dial tcp 10.0.0.5:22: connect: connection refused"), true},
		{"windows 数值 10061", &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connectex", Err: syscall.Errno(10061)}}, true},
		{"超时不是拒绝", errors.New("i/o timeout"), false},
	}
	for _, c := range cases {
		if got := IsRefused(c.err); got != c.want {
			t.Fatalf("%s: IsRefused=%v, want %v（err=%v）", c.name, got, c.want, c.err)
		}
	}
}
