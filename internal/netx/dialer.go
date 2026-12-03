// Package netx 封装扫描所需的网络原语：带代理/超时的拨号器、HTTP 客户端、
// 高速端口扫描、主机存活探测与全局限速。
//
// 与老版本的差异：老版本的代理只对少数函数生效（README 里明确写了"只有
// PortCheck/portscan/findnet/zookeeper/memcached 走代理"），这里所有插件
// 都用同一个 Dialer，因此代理对全流量生效。
package netx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// Dialer 统一拨号器：直连 / socks5 / http 代理
type Dialer struct {
	timeout   time.Duration
	socksAddr string
	limiter   *Limiter

	// 直连基础 dialer（复用，避免每次分配）
	base *net.Dialer
	// socks5 dialer（首次使用时构建）
	socksDialer xproxy.Dialer
	socksAuth   *socksAuth
}

// NewDialer 构造拨号器。socks5 形如 socks5://user:pass@127.0.0.1:1080。
func NewDialer(timeout time.Duration, socks5 string, rate int) (*Dialer, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	d := &Dialer{
		timeout: timeout,
		base:    &net.Dialer{Timeout: timeout, KeepAlive: 0},
		limiter: NewLimiter(rate),
	}
	if socks5 == "" {
		return d, nil
	}
	u, err := url.Parse(socks5)
	if err != nil {
		return nil, fmt.Errorf("socks5 地址解析失败: %w", err)
	}
	if strings.ToLower(u.Scheme) != "socks5" {
		return nil, errors.New("socks5 代理必须以 socks5:// 开头")
	}
	d.socksAddr = u.Host
	var auth *xproxy.Auth
	if u.User != nil {
		pwd, _ := u.User.Password()
		auth = &xproxy.Auth{User: u.User.Username(), Password: pwd}
		d.socksAuth = &socksAuth{User: u.User.Username(), Pass: pwd}
	}
	sd, err := xproxy.SOCKS5("tcp", d.socksAddr, auth, d.base)
	if err != nil {
		return nil, fmt.Errorf("socks5 初始化失败: %w", err)
	}
	d.socksDialer = sd
	return d, nil
}

// Limiter 暴露全局限速器
func (d *Dialer) Limiter() *Limiter { return d.limiter }

// Timeout 默认超时
func (d *Dialer) Timeout() time.Duration { return d.timeout }

// UsingSocks 是否走 socks5
func (d *Dialer) UsingSocks() bool { return d.socksDialer != nil }

// Dial 拨号，timeout<=0 时使用默认超时。
//
// 没有 ctx 参数的版本只用于确实拿不到调用方 ctx 的边缘路径；插件/引擎里
// 请用 DialCtx，否则 Ctrl-C 取消不了已经在拨的连接，只能等超时。
func (d *Dialer) Dial(addr string, timeout time.Duration) (net.Conn, error) {
	return d.DialCtx(context.Background(), addr, timeout)
}

// DialCtx 带调用方 ctx 的拨号：ctx 取消会立刻中断拨号（含限速排队）。
func (d *Dialer) DialCtx(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = d.timeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return d.DialContext(cctx, "tcp", addr)
}

// DialContext 携带 context 的拨号，支持全局限速
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := d.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	return d.dialTransport(ctx, network, addr)
}

// dialTransport 只做传输层拨号，不碰限速器。
//
// 拆出来的原因是端口扫描的超时预算不能包含「排队等令牌」的时间：低速率下
// 排队几秒会被误判成 filtered。扫描内核自己先 Wait 拿令牌，再对拨号计时。
func (d *Dialer) dialTransport(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.socksDialer != nil {
		// x/net/proxy 不支持 context，用独立 goroutine 兜底超时
		type result struct {
			c   net.Conn
			err error
		}
		ch := make(chan result, 1)
		go func() {
			c, err := d.socksDialer.Dial(network, addr)
			ch <- result{c, err}
		}()
		select {
		case r := <-ch:
			return r.c, r.err
		case <-ctx.Done():
			go func() {
				if r := <-ch; r.c != nil {
					_ = r.c.Close()
				}
			}()
			return nil, ctx.Err()
		}
	}
	return d.base.DialContext(ctx, network, addr)
}

// DialUDP 建立 UDP 连接（NetBIOS 137 / SNMP 161 等）。
//
// 配置了 socks5 时走 UDP ASSOCIATE（RFC 1928 §7），由代理转发数据报；
// 未配置时等价于 net.DialTimeout("udp", ...)。两种模式都受全局限速约束。
func (d *Dialer) DialUDP(addr string, timeout time.Duration) (net.Conn, error) {
	return d.DialUDPCtx(context.Background(), addr, timeout)
}

// DialUDPCtx 带调用方 ctx 的 UDP 拨号（ctx 取消同样中断限速排队与拨号）。
func (d *Dialer) DialUDPCtx(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = d.timeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := d.limiter.Wait(cctx); err != nil {
		return nil, err
	}
	if d.socksDialer != nil {
		return d.dialSocksUDP(addr, timeout)
	}
	var nd net.Dialer
	return nd.DialContext(cctx, "udp", addr)
}

// DialFunc 返回适合 exploit 包使用的函数签名
func (d *Dialer) DialFunc() func(addr string, timeout time.Duration) (net.Conn, error) {
	return d.Dial
}

// Probe 探测端口是否开放（连接成功即关闭）
func (d *Dialer) Probe(addr string, timeout time.Duration) error {
	c, err := d.Dial(addr, timeout)
	if err != nil {
		return err
	}
	return c.Close()
}

// TLSProbe 判断端口是否 TLS（也用于 http/https 协议识别）
func (d *Dialer) TLSProbe(addr string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = d.timeout
	}
	raw, err := d.Dial(addr, timeout)
	if err != nil {
		return false
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: hostOnly(addr)})
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn.Handshake() == nil
}

func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// HostPort 拼装 host:port，IPv6 自动加括号
func HostPort(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

// IsTimeout 判断错误是否为超时（用于重试策略）
func IsTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return ne.Timeout()
	}
	return false
}

// IsRefused 判断是否连接被拒绝（拒绝 = 端口关闭，不必重试）。
//
// 只靠字符串匹配是不成立的：Windows 的 WSAECONNREFUSED(10061) 由 FormatMessage
// 给出 "No connection could be made because the target machine actively refused it."，
// 里面并没有 "connection refused" 这个子串，于是所有关闭端口都会落到 unknown。
// 三路判定：errors.Is（类 Unix）→ 10061 数值（Windows）→ 文本兜底。
func IsRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	// Windows 上 syscall.ECONNREFUSED 是 Go 的合成码（APPLICATION_ERROR+idx），
	// 真实 socket 错误是 10061，两个值不相等，只能按数值比。
	var errno syscall.Errno
	if errors.As(err, &errno) && uintptr(errno) == wsaConnRefused {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection refused") || strings.Contains(s, "actively refused")
}

// wsaConnRefused 即 Windows 的 WSAECONNREFUSED。
// 不引 golang.org/x/sys/windows 只为一个常量，直接写字面值。
const wsaConnRefused = 10061
