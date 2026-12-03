package netx

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSocks5 极简 SOCKS5 服务端：支持无认证 / 用户名密码，CONNECT 与 UDP ASSOCIATE。
// UDP 关联后由一个中继 goroutine 把数据报原样回显（头部保留），用于验证客户端封装正确性。
type fakeSocks5 struct {
	tcpLn       net.Listener
	udpRelay    *net.UDPConn
	requireAuth bool
	user, pass  string
	connectHit  atomic.Int64
	udpHit      atomic.Int64
}

func startFakeSocks(t *testing.T, requireAuth bool, user, pass string) *fakeSocks5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSocks5{tcpLn: ln, udpRelay: relay, requireAuth: requireAuth, user: user, pass: pass}
	go f.serveTCP()
	go f.serveUDP()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = relay.Close()
	})
	return f
}

func (f *fakeSocks5) addr() string { return f.tcpLn.Addr().String() }

func (f *fakeSocks5) serveTCP() {
	for {
		c, err := f.tcpLn.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSocks5) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	// 认证协商
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if f.requireAuth {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		// 用户名密码子协商
		ver := make([]byte, 2)
		if _, err := io.ReadFull(c, ver); err != nil {
			return
		}
		user := make([]byte, int(ver[1]))
		if _, err := io.ReadFull(c, user); err != nil {
			return
		}
		pl := make([]byte, 1)
		if _, err := io.ReadFull(c, pl); err != nil {
			return
		}
		pass := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, pass); err != nil {
			return
		}
		if string(user) != f.user || string(pass) != f.pass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	// 请求
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var rest int
	switch req[3] {
	case 0x01:
		rest = 4 + 2
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return
		}
		rest = int(lb[0]) + 2
	case 0x04:
		rest = 16 + 2
	default:
		return
	}
	if _, err := io.ReadFull(c, make([]byte, rest)); err != nil {
		return
	}

	switch req[1] {
	case 0x01: // CONNECT：直接回成功，不做真实转发（测试只关心"是否被拒绝/是否走代理"）
		f.connectHit.Add(1)
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90})
		// 保持连接，直到客户端关闭
		_, _ = io.Copy(io.Discard, c)
	case 0x03: // UDP ASSOCIATE
		f.udpHit.Add(1)
		port := f.udpRelay.LocalAddr().(*net.UDPAddr).Port
		resp := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
		_, _ = c.Write(resp)
		// 控制连接保持打开：读到客户端关闭为止
		_, _ = io.Copy(io.Discard, c)
	}
}

// serveUDP 中继：把收到的数据报原样（含 SOCKS5 UDP 头）回给来源
func (f *fakeSocks5) serveUDP() {
	buf := make([]byte, 64*1024)
	for {
		n, src, err := f.udpRelay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _ = f.udpRelay.WriteToUDP(buf[:n], src)
	}
}

func newSocksDialer(t *testing.T, socksAddr string) *Dialer {
	t.Helper()
	d, err := NewDialer(2*time.Second, "socks5://"+socksAddr, 0)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSocks5UDPAssociate(t *testing.T) {
	f := startFakeSocks(t, false, "", "")
	d := newSocksDialer(t, f.addr())

	conn, err := d.DialUDP("10.255.255.1:9999", time.Second)
	if err != nil {
		t.Fatalf("UDP ASSOCIATE 失败: %v", err)
	}
	defer conn.Close()
	if f.udpHit.Load() != 1 {
		t.Fatalf("代理未收到 UDP ASSOCIATE 请求: %d", f.udpHit.Load())
	}

	payload := []byte("snmp-get-request")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("读取回显失败: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("回显内容不一致: %q", buf[:n])
	}
	if conn.RemoteAddr().String() != "10.255.255.1:9999" {
		t.Fatalf("RemoteAddr 应为逻辑目标: %s", conn.RemoteAddr())
	}
}

func TestSocks5UDPWithAuth(t *testing.T) {
	f := startFakeSocks(t, true, "u1", "p1")

	// 正确凭据
	d, err := NewDialer(time.Second, "socks5://u1:p1@"+f.addr(), 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialUDP("1.2.3.4:161", time.Second)
	if err != nil {
		t.Fatalf("带认证的 UDP ASSOCIATE 失败: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	// 错误凭据：应失败
	bad, err := NewDialer(time.Second, "socks5://u1:wrong@"+f.addr(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.DialUDP("1.2.3.4:161", time.Second); err == nil {
		t.Fatal("错误密码应认证失败")
	}
}

func TestSocks5TCPConnect(t *testing.T) {
	f := startFakeSocks(t, false, "", "")
	d := newSocksDialer(t, f.addr())
	conn, err := d.Dial("1.2.3.4:445", time.Second)
	if err != nil {
		t.Fatalf("socks5 CONNECT 失败: %v", err)
	}
	_ = conn.Close()
	if f.connectHit.Load() != 1 {
		t.Fatalf("代理未收到 CONNECT: %d", f.connectHit.Load())
	}
	// 确保 TCP 路径没有被误路由到 UDP 中继
	if f.udpHit.Load() != 0 {
		t.Fatalf("TCP 请求不应触发 UDP ASSOCIATE: %d", f.udpHit.Load())
	}
}

func TestUDPHeaderParsing(t *testing.T) {
	// IPv4
	pkt := append([]byte{0, 0, 0, 1, 10, 0, 0, 1, 0, 161}, []byte("data")...)
	if payload, ok := parseSocksUDPHeader(pkt); !ok || string(payload) != "data" {
		t.Fatalf("IPv4 头解析失败: %q %v", payload, ok)
	}
	// 分片帧应被丢弃
	bad := append([]byte{0, 0, 1, 1, 10, 0, 0, 1, 0, 161}, []byte("data")...)
	if _, ok := parseSocksUDPHeader(bad); ok {
		t.Fatal("分片帧不应被接受")
	}
	// 域名
	dom := append([]byte{0, 0, 0, 3, 3, 'a', 'b', 'c', 0, 161}, []byte("d")...)
	if payload, ok := parseSocksUDPHeader(dom); !ok || string(payload) != "d" {
		t.Fatalf("域名头解析失败: %q %v", payload, ok)
	}
	// 截断
	if _, ok := parseSocksUDPHeader([]byte{0, 0, 0, 1}); ok {
		t.Fatal("截断数据报应被拒绝")
	}
}

func TestSocks5UDPRateLimit(t *testing.T) {
	f := startFakeSocks(t, false, "", "")
	d, err := NewDialer(time.Second, "socks5://"+f.addr(), 20) // 20/s
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 40; i++ {
		conn, err := d.DialUDP("1.1.1.1:"+strconv.Itoa(1000+i), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Fatalf("UDP 建链未受限速约束: %s", elapsed)
	}
	_ = context.Background()
	_ = binary.BigEndian
}
