package brute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// {user} 模板要按**每个账号**渲染，而不是按全局账号表预展开。
// 这里用两个账号 × 一个模板断言实际尝试过的凭据组合。
func TestPassTemplatesRenderedPerUser(t *testing.T) {
	e := New(nil)
	var (
		mu   sync.Mutex
		seen []string
	)
	res := e.Run(context.Background(),
		[]string{"admin", "root"},
		nil,
		Options{Threads: 2, PassTemplates: []string{"{user}123", "{user}@2019"}},
		func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
			mu.Lock()
			seen = append(seen, cred.User+":"+cred.Pass)
			mu.Unlock()
			return false, nil, nil
		})
	if res.Hit {
		t.Fatal("不应命中")
	}
	want := map[string]bool{
		"admin:admin123": true, "admin:admin@2019": true,
		"root:root123": true, "root:root@2019": true,
	}
	if len(seen) != len(want) {
		t.Fatalf("尝试了 %d 次（%v），want %d 次", len(seen), seen, len(want))
	}
	for _, s := range seen {
		if !want[s] {
			t.Fatalf("出现了非预期的组合: %s（全部 %v）", s, seen)
		}
	}
}

// -upf：只验证给定凭据对，不跑笛卡尔积。
func TestFixedCredentialsSkipCartesian(t *testing.T) {
	e := New(nil)
	var seen int32
	res := e.Run(context.Background(),
		[]string{"a", "b", "c"}, []string{"1", "2", "3"},
		Options{
			Threads: 2,
			Fixed:   []Credential{{User: "svc", Pass: "P@ss"}, {User: "ops", Pass: "ops123"}},
		},
		func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
			atomic.AddInt32(&seen, 1)
			return cred.User == "ops", map[string]any{"k": "v"}, nil
		})
	if got := atomic.LoadInt32(&seen); got != 2 {
		t.Fatalf("只应尝试 2 组固定凭据，实际 %d 次（跑了笛卡尔积？）", got)
	}
	if !res.Hit || res.Cred.User != "ops" {
		t.Fatalf("命中结果不对: %+v", res)
	}
}

// 连续网络错误要熔断该 worker，别让目标挂掉后还空转把字典跑完。
func TestCircuitBreakerOnNetworkErrors(t *testing.T) {
	e := New(nil)
	var attempts int32
	// 字典放到足够大，让熔断明显减少尝试次数
	passes := make([]string, 200)
	for i := range passes {
		passes[i] = "p" + string(rune('a'+i%26))
	}
	start := time.Now()
	_ = e.Run(context.Background(), []string{"u"}, passes, Options{Threads: 1, MaxNetworkErrors: 5},
		func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
			atomic.AddInt32(&attempts, 1)
			return false, nil, Network(errors.New("i/o timeout"))
		})
	elapsed := time.Since(start)
	if got := atomic.LoadInt32(&attempts); got > 20 {
		t.Fatalf("网络错误未熔断：尝试了 %d 次", got)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("熔断后不应继续空转，耗时 %v", elapsed)
	}
}

// 服务端限流不能被当成"密码错误"计入熔断：退避后重试同一条凭据。
func TestThrottleRetriesSameCredential(t *testing.T) {
	e := New(nil)
	var calls int32
	res := e.Run(context.Background(), []string{"u"}, []string{"p1"}, Options{
		Threads:         1,
		ThrottleBackoff: 5 * time.Millisecond,
	}, func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			return false, nil, Throttle(errors.New("too many connections"))
		}
		return true, nil, nil
	})
	if !res.Hit {
		t.Fatalf("限流退避后应重试同一条凭据并命中，实际 %+v（calls=%d）", res, calls)
	}
	if res.Throttled == 0 {
		t.Fatal("Throttled 计数未统计")
	}
}

func TestClassify(t *testing.T) {
	if k := classify(nil); k != KindAuth {
		t.Fatalf("nil 应为 KindAuth，实际 %s", k)
	}
	if k := classify(Throttle(errors.New("x"))); k != KindThrottle {
		t.Fatalf("Throttle 分类错: %s", k)
	}
	if k := classify(Network(errors.New("y"))); k != KindNetwork {
		t.Fatalf("Network 分类错: %s", k)
	}
	// 认证失败（驱动返回的 Access denied 之类）不带网络信号：不能计入熔断，
	// 否则字典会被截断到 threads×5 条。
	if k := classify(errors.New("Error 1045 (28000): Access denied for user 'u'@'host'")); k != KindUnknown {
		t.Fatalf("认证失败应为 KindUnknown，实际 %s", k)
	}
	if k := classify(fmt.Errorf("ssh: handshake failed: %w", errors.New("unable to authenticate"))); k != KindUnknown {
		t.Fatalf("SSH 认证失败应为 KindUnknown，实际 %s", k)
	}
	// 真正的网络层失败仍然要熔断
	if k := classify(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}); k != KindNetwork {
		t.Fatalf("拨号失败应为 KindNetwork，实际 %s", k)
	}
	// SSH 真实的认证失败类型：x/crypto/ssh.ServerAuthError 不实现 net.Error，
	// 必须算 KindUnknown，否则每条错密码都在给目标"记过"。
	if k := classify(&ssh.ServerAuthError{Errors: []error{errors.New("unable to authenticate")}}); k != KindUnknown {
		t.Fatalf("ssh.ServerAuthError 应为 KindUnknown，实际 %s", k)
	}
	// 纯字符串没有 net.Error 标记：只能算未知，不能据它熔断整轮爆破
	if k := classify(errors.New("i/o timeout")); k != KindUnknown {
		t.Fatalf("无网络标记的错误应为 KindUnknown，实际 %s", k)
	}
	if k := classify(context.DeadlineExceeded); k != KindNetwork {
		t.Fatalf("超时应为 KindNetwork，实际 %s", k)
	}
}

// 命中后必须立刻停：剩余字典不再尝试。
func TestStopsOnHit(t *testing.T) {
	e := New(nil)
	var attempts int32
	passes := make([]string, 500)
	for i := range passes {
		passes[i] = "pw" + string(rune('a'+i%26)) + string(rune('0'+i%10))
	}
	res := e.Run(context.Background(), []string{"u"}, passes, Options{Threads: 4},
		func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
			atomic.AddInt32(&attempts, 1)
			return true, nil, nil // 第一次就命中
		})
	if !res.Hit {
		t.Fatal("应命中")
	}
	// 并发 4，允许少量在飞请求
	if got := atomic.LoadInt32(&attempts); got > 8 {
		t.Fatalf("命中后没停：尝试了 %d 次", got)
	}
}
