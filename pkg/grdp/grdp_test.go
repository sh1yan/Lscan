package grdp

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestLoginWithDialerUsesHook 验证 LoginWithDialer 的 TCP 建连走注入的 dial
func TestLoginWithDialerUsesHook(t *testing.T) {
	var addrs []string
	hookErr := errors.New("hooked dial failure")
	dial := func(addr string) (net.Conn, error) {
		addrs = append(addrs, addr)
		return nil, hookErr
	}
	err := LoginWithDialer("10.0.0.9:3389", "", "administrator", "P@ssw0rd", dial)
	if err == nil {
		t.Fatal("注入拨号失败时应返回错误")
	}
	if len(addrs) == 0 {
		t.Fatal("注入的拨号函数未被调用")
	}
	if addrs[0] != "10.0.0.9:3389" {
		t.Fatalf("拨号地址错误: %q", addrs[0])
	}
}

// TestLoginWithDialerContextCancelsHalfOpen 服务端接受连接后不响应（半开），
// context 到期必须能关闭底层连接并返回，而不是永久阻塞在库内事件等待上。
func TestLoginWithDialerContextCancelsHalfOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// 只接受，不读不写：制造半开连接
			go func() { time.Sleep(30 * time.Second); _ = c.Close() }()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- LoginWithDialerContext(ctx, ln.Addr().String(), "", "u", "p",
			func(addr string) (net.Conn, error) {
				return net.DialTimeout("tcp", addr, time.Second)
			})
	}()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("取消后仍等待了 %s", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("半开连接下未能在超时后返回（goroutine 泄漏）")
	}
}

// TestLoginWithDialerBothProtocolsDial 验证 SSL / RDP 两条登录路径都经由注入的 dial。
//
// 注意：这里不对"真实连接"做完整握手测试——grdp 在服务端半开连接时可能阻塞在内部
// 事件等待上（库自身无 context）。生产路径由 rdp 插件的超时闸门兜底，
// 因此测试只断言"拨号钩子被调用且地址正确"，不依赖库的握手行为。
func TestLoginWithDialerBothProtocolsDial(t *testing.T) {
	var addrs []string
	dial := func(addr string) (net.Conn, error) {
		addrs = append(addrs, addr)
		return nil, errors.New("hooked dial failure")
	}
	start := time.Now()
	_ = LoginWithDialer("192.0.2.10:13389", "CORP", "admin", "P@ss", dial)
	if len(addrs) < 1 {
		t.Fatal("DialFunc 未被调用")
	}
	for _, a := range addrs {
		if a != "192.0.2.10:13389" {
			t.Fatalf("拨号地址应保持 ip:port，实际 %q", a)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("拨号失败应立即返回，实际耗时 %s", elapsed)
	}
}
