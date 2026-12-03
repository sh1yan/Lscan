package netx

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Pinger ICMP 回声探测。
//
// 设计：
//   - 优先使用 Linux 的 unprivileged ICMP（"udp4"），普通用户即可扫活；
//   - 不可用时退回 "ip4:icmp"（需要 root/管理员）；
//   - 单连接 + 单读协程 + seq 分发，避免老版本"每主机一个 raw socket"的 fd 爆炸。
type Pinger struct {
	conn    *icmp.PacketConn
	network string
	id      int

	mu      sync.Mutex
	waiters map[int]chan net.IP
	seq     atomic.Int32

	closeOnce sync.Once
}

// NewPinger 创建 ICMP 探测器
func NewPinger() (*Pinger, error) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	network := "udp4"
	if err != nil {
		conn, err = icmp.ListenPacket("ip4:icmp", "0.0.0.0")
		network = "ip4:icmp"
	}
	if err != nil {
		return nil, err
	}
	p := &Pinger{
		conn:    conn,
		network: network,
		id:      int(time.Now().UnixNano() & 0xffff),
		waiters: make(map[int]chan net.IP, 256),
	}
	go p.readLoop()
	return p, nil
}

// Mode 返回底层模式，便于日志展示
func (p *Pinger) Mode() string {
	if p == nil {
		return "none"
	}
	return p.network
}

func (p *Pinger) readLoop() {
	buf := make([]byte, 1500)
	for {
		n, peer, err := p.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		p.handlePacket(buf[:n], peer)
	}
}

// handlePacket 处理一条 ICMP 报文。
//
// 必须同时校验 ID 与来源：只按 Seq 匹配时，同机其它进程（或另一个扫描器）
// 的 echo reply 只要 Seq 撞上，就能把死主机判成存活；而 udp4 模式下内核
// 也可能把来源不可信的回包递上来。
func (p *Pinger) handlePacket(b []byte, peer net.Addr) {
	msg, err := icmp.ParseMessage(1, b) // 1 = ICMPv4
	if err != nil {
		return
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok {
		return
	}
	// 只校验来源 + 序列号，ID 仅在 raw socket 下可信：
	// Linux 的 ping socket（udp4）会把 echo ID 改写成套接字自己的标识，
	// 拿我们填的 ID 去比对会把所有回包都丢掉（存活探测直接全灭）。
	// raw socket（ip4:icmp）下 ID 是我们自己填的，必须严格校验。
	if p.network != "udp4" && p.network != "udp6" && echo.ID != p.id {
		return // 不是本进程发出的探测
	}
	var ip net.IP
	if addr, ok := peer.(*net.IPAddr); ok {
		ip = addr.IP
	}
	p.mu.Lock()
	ch := p.waiters[echo.Seq]
	delete(p.waiters, echo.Seq)
	p.mu.Unlock()
	if ch != nil {
		select {
		case ch <- ip:
		default:
		}
	}
}

// Ping 对单个 IP 做一次 ICMP 探测
func (p *Pinger) Ping(ctx context.Context, host string, timeout time.Duration) bool {
	if p == nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		// 域名先解析
		addr, err := net.ResolveIPAddr("ip4", host)
		if err != nil {
			return false
		}
		ip = addr.IP
	}
	seq := int(p.seq.Add(1)) & 0xffff
	ch := make(chan net.IP, 1)
	p.mu.Lock()
	p.waiters[seq] = ch
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiters, seq)
		p.mu.Unlock()
	}()

	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   p.id,
			Seq:  seq,
			Data: []byte("lscan-ping"),
		},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return false
	}
	if _, err := p.conn.WriteTo(b, &net.IPAddr{IP: ip}); err != nil {
		return false
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	select {
	case src := <-ch:
		// 必须是「我们发的那个目标」回包：早先的 src.To4() != nil 对任何
		// IPv4 回包恒真，等于放弃了来源校验。
		return src != nil && src.Equal(ip)
	case <-deadline.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// Close 关闭底层连接
func (p *Pinger) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() { _ = p.conn.Close() })
}

// SurvivalOptions 存活探测参数
type SurvivalOptions struct {
	Threads     int
	Timeout     time.Duration
	TCPPorts    []int // ICMP 不通时的 TCP 兜底探测端口
	FallbackTCP bool  // 是否启用 TCP 兜底（默认 true）
	// Logf 需要用户注意的提示（可为 nil）。ICMP 起不来时这里会说明
	// “已经退化成 TCP 兜底”，而不是让用户以为在发 ICMP。
	Logf func(format string, args ...any)
}

// DefaultTCPPingPorts ICMP 被拦截时的兜底端口
var DefaultTCPPingPorts = []int{445, 139, 80, 443, 22, 3389, 135, 8080}

// SurvivalScan 主机存活扫描，返回存活主机列表（保持输入顺序）。
//
// 相比老版本：不再 fork 系统 ping（一台一个进程，/24 段要跑几十秒），
// 改为共享 ICMP 连接 + 并发 + TCP 兜底。
func (d *Dialer) SurvivalScan(ctx context.Context, hosts []string, opt SurvivalOptions, onAlive func(host string)) []string {
	if len(hosts) == 0 {
		return nil
	}
	if opt.Threads <= 0 {
		opt.Threads = 500
	}
	if opt.Timeout <= 0 {
		opt.Timeout = d.timeout
	}
	if opt.TCPPorts == nil {
		opt.TCPPorts = DefaultTCPPingPorts
	}

	pinger, pErr := NewPinger()
	if pinger != nil {
		defer pinger.Close()
	} else if opt.FallbackTCP && opt.Logf != nil {
		// 非 root / 无 raw socket 权限时 ICMP 起不来，全部退化到 TCP 握手：
		// 代价是每台主机要多打 len(TCPPorts) 次 connect，必须让用户知道。
		opt.Logf("ICMP 不可用（%v），存活探测退化为 TCP 握手（每台主机最多 %d 个端口）", pErr, len(opt.TCPPorts))
	}

	alive := make([]atomic.Bool, len(hosts))
	sem := make(chan struct{}, opt.Threads)
	// TCP 兜底的并发上限：sem 只限制“在飞主机数”，每台主机还要再打
	// len(TCPPorts) 个 connect，不额外限流的话峰值是 Threads×8。
	portSem := make(chan struct{}, opt.Threads)
	var wg sync.WaitGroup

	for i, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			ok := false
			if pinger != nil {
				ok = pinger.Ping(ctx, host, opt.Timeout)
			}
			if !ok && opt.FallbackTCP {
				ok = d.tcpPing(ctx, host, opt.TCPPorts, opt.Timeout, portSem)
			}
			if ok {
				alive[i].Store(true)
				if onAlive != nil {
					onAlive(host)
				}
			}
		}(i, h)
	}
	wg.Wait()

	out := make([]string, 0, len(hosts))
	for i, h := range hosts {
		if alive[i].Load() {
			out = append(out, h)
		}
	}
	return out
}

// tcpPing 用 TCP 握手判断主机存活（任一端口可连即视为存活）。
// sem 是进程内共享的连接并发上限（nil 表示不限）。
func (d *Dialer) tcpPing(ctx context.Context, host string, ports []int, timeout time.Duration, sem chan struct{}) bool {
	if len(ports) == 0 {
		return false
	}
	type res struct{ ok bool }
	ch := make(chan res, len(ports))
	sub, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, p := range ports {
		go func(port int) {
			if sem != nil {
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-sub.Done():
					ch <- res{false}
					return
				}
			}
			c, err := d.DialContext(sub, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
			if err == nil {
				_ = c.Close()
				ch <- res{true}
				return
			}
			ch <- res{false}
		}(p)
	}
	for i := 0; i < len(ports); i++ {
		if (<-ch).ok {
			cancel()
			return true
		}
	}
	return false
}
