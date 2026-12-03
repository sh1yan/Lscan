package smb

import (
	"errors"
	"net"
	"testing"
	"time"
)

// TestDialFuncInjected 验证 NewSession 会使用外部注入的拨号函数
func TestDialFuncInjected(t *testing.T) {
	var gotAddr string
	wantErr := errors.New("dial hook called")
	opt := Options{
		Host: "10.1.2.3",
		Port: 445,
		User: "administrator",
		DialFunc: func(addr string) (net.Conn, error) {
			gotAddr = addr
			return nil, wantErr
		},
	}
	_, err := NewSession(opt, false)
	if !errors.Is(err, wantErr) {
		t.Fatalf("应返回注入拨号器的错误, got %v", err)
	}
	if gotAddr != "10.1.2.3:445" {
		t.Fatalf("拨号地址错误: %q", gotAddr)
	}
}

// TestDialFuncUsedForHandshake 注入一个真实连接，验证协议握手确实走该连接
func TestDialFuncUsedForHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- struct{}{}
		// 发一个非 SMB 的垃圾数据，让握手失败；这里只关心"连接被用上了"
		_, _ = c.Write([]byte("not-smb-negotiate-response"))
		time.Sleep(50 * time.Millisecond)
		_ = c.Close()
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmtSscan(portStr, &port)

	var dialed bool
	opt := Options{
		Host: host,
		Port: port,
		DialFunc: func(addr string) (net.Conn, error) {
			dialed = true
			return net.DialTimeout("tcp", addr, time.Second)
		},
	}
	_, _ = NewSession(opt, false) // 握手必然失败，忽略错误
	if !dialed {
		t.Fatal("DialFunc 未被调用")
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("注入的连接未真正建立到监听端")
	}
}

// fmtSscan 避免为一行转换引入 fmt 依赖噪声
func fmtSscan(s string, out *int) (int, error) {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int(r-'0')
	}
	*out = n
	return 1, nil
}
