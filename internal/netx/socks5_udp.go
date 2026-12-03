package netx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// SOCKS5 UDP ASSOCIATE 实现。
//
// 背景：golang.org/x/net/proxy 只实现了 CONNECT（TCP），SNMP 这类 UDP 协议没法直接套用。
// 这里按 RFC 1928 第 7 章自己实现一份，把「已连接的 UDP」语义包装成 net.Conn，
// 于是所有插件都能用同一个 Dialer，socks5 对 SNMP 也真正生效（而不是回退直连）。
//
// 协议流程：
//  1. TCP 连接代理，协商认证方式（0x00 无认证 / 0x02 用户名密码）；
//  2. 发送 UDP ASSOCIATE 请求（CMD=0x03），拿到中继地址 BND.ADDR:BND.PORT；
//  3. 本地建一个到中继的 UDP socket，每个数据报加 10 字节 SOCKS5 UDP 头（IPv4）；
//  4. 读时校验并剥离头部，写时补上目标地址头。

const (
	socks5Version = 0x05

	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5MethodNoAuth   = 0x00
	socks5MethodUserPass = 0x02
)

// socksAuth SOCKS5 用户名密码认证信息
type socksAuth struct {
	User string
	Pass string
}

// socksUDPConn 已连接语义的 SOCKS5 UDP 连接
type socksUDPConn struct {
	ctrl   net.Conn     // TCP 控制连接，必须保持打开，关闭即销毁关联
	udp    *net.UDPConn // 到中继的 UDP socket
	relay  *net.UDPAddr
	target *net.UDPAddr

	readBuf []byte
	closeMu sync.Mutex
	closed  bool
}

// dialSocksUDP 通过 socks5 代理建立到 addr 的 UDP 通道
func (d *Dialer) dialSocksUDP(addr string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = d.timeout
	}
	target, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("socks5 udp: 解析目标地址失败: %w", err)
	}
	if target.IP == nil || target.IP.To4() == nil {
		return nil, errors.New("socks5 udp: 当前仅支持 IPv4 目标")
	}
	proxyHost, _, err := net.SplitHostPort(d.socksAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 udp: 代理地址非法 %q: %w", d.socksAddr, err)
	}

	// 1) TCP 控制连接 + 认证协商
	ctrl, err := d.base.Dial("tcp", d.socksAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 udp: 连接代理失败: %w", err)
	}
	_ = ctrl.SetDeadline(time.Now().Add(timeout))
	if err := socks5Handshake(ctrl, d.socksAuth); err != nil {
		_ = ctrl.Close()
		return nil, err
	}

	// 2) UDP ASSOCIATE
	relay, err := socks5UDPAssociate(ctrl, proxyHost)
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}

	// 3) 本地 UDP socket 连到中继
	udp, err := net.DialUDP("udp4", nil, relay)
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("socks5 udp: 建立中继 socket 失败: %w", err)
	}
	_ = ctrl.SetDeadline(time.Time{})
	_ = udp.SetDeadline(time.Now().Add(timeout))

	return &socksUDPConn{
		ctrl:    ctrl,
		udp:     udp,
		relay:   relay,
		target:  target,
		readBuf: make([]byte, 64*1024),
	}, nil
}

func socks5Handshake(ctrl net.Conn, auth *socksAuth) error {
	methods := []byte{socks5MethodNoAuth}
	if auth != nil {
		methods = []byte{socks5MethodUserPass, socks5MethodNoAuth}
	}
	req := append([]byte{socks5Version, byte(len(methods))}, methods...)
	if _, err := ctrl.Write(req); err != nil {
		return fmt.Errorf("socks5 udp: 发送认证方式失败: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, resp); err != nil {
		return fmt.Errorf("socks5 udp: 读取认证方式失败: %w", err)
	}
	if resp[0] != socks5Version {
		return fmt.Errorf("socks5 udp: 代理版本不支持: 0x%02x", resp[0])
	}
	switch resp[1] {
	case socks5MethodNoAuth:
		return nil
	case socks5MethodUserPass:
		if auth == nil {
			return errors.New("socks5 udp: 代理要求用户名密码，但未配置")
		}
		return socks5UserPassAuth(ctrl, auth)
	default:
		return fmt.Errorf("socks5 udp: 代理拒绝认证方式: 0x%02x", resp[1])
	}
}

func socks5UserPassAuth(ctrl net.Conn, auth *socksAuth) error {
	if len(auth.User) > 255 || len(auth.Pass) > 255 {
		return errors.New("socks5 udp: 用户名或密码过长")
	}
	buf := make([]byte, 0, 3+len(auth.User)+len(auth.Pass))
	buf = append(buf, 0x01, byte(len(auth.User)))
	buf = append(buf, auth.User...)
	buf = append(buf, byte(len(auth.Pass)))
	buf = append(buf, auth.Pass...)
	if _, err := ctrl.Write(buf); err != nil {
		return fmt.Errorf("socks5 udp: 发送认证信息失败: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, resp); err != nil {
		return fmt.Errorf("socks5 udp: 读取认证结果失败: %w", err)
	}
	if resp[1] != 0x00 {
		return errors.New("socks5 udp: 用户名密码认证失败")
	}
	return nil
}

// socks5UDPAssociate 发送 UDP ASSOCIATE 并解析中继地址
func socks5UDPAssociate(ctrl net.Conn, proxyHost string) (*net.UDPAddr, error) {
	// 请求：0.0.0.0:0 表示"由你自己决定从哪个地址发给我"
	req := []byte{socks5Version, socks5CmdUDPAssociate, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := ctrl.Write(req); err != nil {
		return nil, fmt.Errorf("socks5 udp: 发送 UDP ASSOCIATE 失败: %w", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(ctrl, head); err != nil {
		return nil, fmt.Errorf("socks5 udp: 读取应答头失败: %w", err)
	}
	if head[0] != socks5Version {
		return nil, fmt.Errorf("socks5 udp: 应答版本非法 0x%02x", head[0])
	}
	if head[1] != 0x00 {
		return nil, fmt.Errorf("socks5 udp: UDP ASSOCIATE 被拒绝，REP=0x%02x", head[1])
	}
	var ip net.IP
	switch head[3] {
	case socks5AtypIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(ctrl, b); err != nil {
			return nil, err
		}
		ip = net.IP(b)
	case socks5AtypIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(ctrl, b); err != nil {
			return nil, err
		}
		ip = net.IP(b)
	case socks5AtypDomain:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(ctrl, lb); err != nil {
			return nil, err
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(ctrl, b); err != nil {
			return nil, err
		}
		addrs, err := net.LookupIP(string(b))
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("socks5 udp: 解析中继域名失败: %s", string(b))
		}
		ip = addrs[0]
	default:
		return nil, fmt.Errorf("socks5 udp: 未知地址类型 0x%02x", head[3])
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(ctrl, pb); err != nil {
		return nil, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	if port == 0 {
		return nil, errors.New("socks5 udp: 代理返回的中继端口为 0")
	}
	// 有的代理返回 0.0.0.0，此时用代理自身地址
	if ip.IsUnspecified() {
		ips, err := net.LookupIP(proxyHost)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("socks5 udp: 代理未给出可用中继地址（%s）", proxyHost)
		}
		ip = ips[0]
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

// Read 从一个数据报中剥离 SOCKS5 UDP 头后返回负载
func (c *socksUDPConn) Read(b []byte) (int, error) {
	for {
		n, err := c.udp.Read(c.readBuf)
		if err != nil {
			return 0, err
		}
		payload, ok := parseSocksUDPHeader(c.readBuf[:n])
		if !ok {
			continue // 非法/分片数据报直接丢弃
		}
		copied := copy(b, payload)
		return copied, nil
	}
}

// Write 给负载加 SOCKS5 UDP 头后发往中继
func (c *socksUDPConn) Write(b []byte) (int, error) {
	hdr := make([]byte, 0, 10)
	hdr = append(hdr, 0x00, 0x00, 0x00, socks5AtypIPv4)
	hdr = append(hdr, c.target.IP.To4()...)
	hdr = append(hdr, byte(c.target.Port>>8), byte(c.target.Port))
	pkt := append(hdr, b...)
	if _, err := c.udp.Write(pkt); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *socksUDPConn) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	err := c.udp.Close()
	if cerr := c.ctrl.Close(); err == nil {
		err = cerr
	}
	return err
}

func (c *socksUDPConn) LocalAddr() net.Addr  { return c.udp.LocalAddr() }
func (c *socksUDPConn) RemoteAddr() net.Addr { return c.target }

func (c *socksUDPConn) SetDeadline(t time.Time) error {
	if err := c.udp.SetDeadline(t); err != nil {
		return err
	}
	return c.ctrl.SetDeadline(t)
}

func (c *socksUDPConn) SetReadDeadline(t time.Time) error {
	if err := c.udp.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ctrl.SetReadDeadline(t)
}

func (c *socksUDPConn) SetWriteDeadline(t time.Time) error {
	if err := c.udp.SetWriteDeadline(t); err != nil {
		return err
	}
	return c.ctrl.SetWriteDeadline(t)
}

// parseSocksUDPHeader 解析并剥离 SOCKS5 UDP 头
func parseSocksUDPHeader(pkt []byte) ([]byte, bool) {
	if len(pkt) < 10 {
		return nil, false
	}
	if pkt[2] != 0x00 { // FRAG 必须为 0（不支持分片）
		return nil, false
	}
	switch pkt[3] {
	case socks5AtypIPv4:
		if len(pkt) < 10 {
			return nil, false
		}
		return pkt[10:], true
	case socks5AtypIPv6:
		if len(pkt) < 22 {
			return nil, false
		}
		return pkt[22:], true
	case socks5AtypDomain:
		if len(pkt) < 5 {
			return nil, false
		}
		dlen := int(pkt[4])
		if len(pkt) < 5+dlen+2 {
			return nil, false
		}
		return pkt[5+dlen+2:], true
	default:
		return nil, false
	}
}

// 便于测试与日志展示
func (c *socksUDPConn) String() string {
	return "socks5-udp:" + c.target.String() + " via " + net.JoinHostPort(c.relay.IP.String(), strconv.Itoa(c.relay.Port))
}
