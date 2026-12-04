package brute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
)

// TestDictionaryNotTruncatedByAuthErrors 是本轮 P1 的回归：
//
// mysql/mssql/postgres/oracle/ssh/smb/rdp/redis 这些插件在"密码错误"时返回的是
// 驱动/协议错误（Access denied、unable to authenticate、WRONGPASS…），不是 nil。
// 早先 classify 把这类错误一律当网络错误，于是每个 worker 连错 5 次就退出，
// 200 条字典配 -t 8 只试 40 条就报"未发现弱口令"。
//
// 这里锁住两条：
//  1. 认证失败必须把字典跑完；
//  2. 只有真正的网络层失败才允许提前收工。
func TestDictionaryNotTruncatedByAuthErrors(t *testing.T) {
	const users, passes = 2, 100
	e := New(nil)
	var attempts atomic.Int64
	authErr := errors.New("Error 1045 (28000): Access denied for user 'root'@'10.0.0.1'")

	res := e.Run(context.Background(), []string{"root", "admin"}, makePasswords(passes),
		Options{Threads: 8},
		func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
			attempts.Add(1)
			return false, nil, authErr
		})

	want := int64(users * passes)
	if got := attempts.Load(); got != want {
		t.Fatalf("字典被截断：应尝试 %d 次，实际 %d 次（认证失败被当成了网络错误）", want, got)
	}
	if res.Hit {
		t.Fatal("不应命中")
	}
	if res.NetErrors != 0 {
		t.Fatalf("认证失败不应计入网络错误，实际 NetErrors=%d", res.NetErrors)
	}
}

// TestNetworkErrorStillBreaksCircuit 确认修复没有把熔断一起关掉：
// 目标真的不可达时，worker 仍然要尽快收工，而不是把上千条字典空转完。
func TestNetworkErrorStillBreaksCircuit(t *testing.T) {
	e := New(nil)
	var attempts, netErrs atomic.Int64
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}

	_ = e.Run(context.Background(), []string{"root"}, makePasswords(500),
		Options{Threads: 8},
		func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
			attempts.Add(1)
			netErrs.Add(1)
			return false, nil, refused
		})

	if got := attempts.Load(); got > 8*5 {
		t.Fatalf("拨号失败未熔断：尝试了 %d 次（上限应为 并发×5=40）", got)
	}
}

// TestAuthErrorsResetCircuit 认证失败要清零"连续网络错误"计数：
// 目标能正常应答认证请求，就说明它没挂，不该被前面几次超时连带熔断。
func TestAuthErrorsResetCircuit(t *testing.T) {
	e := New(nil)
	var (
		attempts atomic.Int64
		seq      atomic.Int64
	)
	netErr := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}
	authErr := errors.New("authentication failed")

	_ = e.Run(context.Background(), []string{"root"}, makePasswords(100),
		Options{Threads: 1, MaxNetworkErrors: 5},
		func(ctx context.Context, cred Credential) (bool, map[string]any, error) {
			attempts.Add(1)
			// 网络错误 / 认证失败交替：永远不该凑满 5 次连续网络错误
			if seq.Add(1)%2 == 0 {
				return false, nil, authErr
			}
			return false, nil, netErr
		})

	if got := attempts.Load(); got != 100 {
		t.Fatalf("交替出现认证失败时不应熔断，应尝试 100 次，实际 %d 次", got)
	}
}

func makePasswords(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("pw%03d", i)
	}
	return out
}
