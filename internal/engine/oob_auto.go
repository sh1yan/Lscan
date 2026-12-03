package engine

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"Lscan/internal/config"
	"Lscan/internal/oob"
)

// 自动反连（-oob-auto）：让 `-satt` 不带任何 -oob-* 参数时也能做盲打验证。
//
// 这里解决三件容易做错的事：
//  1. 监听端口被占用：默认端口一试就失败，用户会以为"反连默认没了"。按顺序退让到
//     相邻端口，实在不行交给内核分配（:0），把最终地址打进日志。
//  2. 写进模板的地址必须"目标能连回来"：监听在 0.0.0.0 时不能把 0.0.0.0 塞给目标，
//     也不能一律写 127.0.0.1（那只对同机目标成立）。做法是按本次扫描的第一个目标
//     探测本机出口 IP，探测失败再退到网卡枚举。
//  3. 收尾：自动起来的监听在引擎关闭时一定要关掉（见 shutdownOOB 调用点）。

// oobAutoPortFallbacks 默认端口不可用时的候选端口（按顺序尝试）。
var oobAutoPortFallbacks = []int{9999, 9998, 9997, 9996, 9995}

// listenOOBWithFallback 在候选端口上依次尝试监听，全部失败则用 :0 让内核分配。
//
// 返回的 server 还没开始 Serve，调用方负责起 goroutine。
func listenOOBWithFallback(host string) (*oob.Server, net.Listener, int, error) {
	var lastErr error
	for _, port := range oobAutoPortFallbacks {
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		srv := oob.NewServer(oob.ServerOptions{Listen: addr})
		ln, err := srv.Listen()
		if err == nil {
			return srv, ln, port, nil
		}
		lastErr = err
	}
	// 端口全被占：交给内核挑一个空闲端口，端口号从 ln.Addr() 里读回来
	addr := net.JoinHostPort(host, "0")
	srv := oob.NewServer(oob.ServerOptions{Listen: addr})
	ln, err := srv.Listen()
	if err != nil {
		if lastErr != nil {
			return nil, nil, 0, fmt.Errorf("自动反连启动失败：%v（最后尝试 %s: %v）", lastErr, addr, err)
		}
		return nil, nil, 0, err
	}
	port := 0
	if _, p, perr := net.SplitHostPort(ln.Addr().String()); perr == nil {
		port, _ = strconv.Atoi(p)
	}
	return srv, ln, port, nil
}

// detectOOBAdvertiseHost 选一个目标能连回来的主机名/IP，写进 {{oob.URL}}。
//
// 优先级：-oob-advertise > 显式监听的具体地址 > 按目标探测出口 IP > 网卡枚举 > 127.0.0.1。
func (e *Engine) detectOOBAdvertiseHost(listenAddr string) string {
	if adv := strings.TrimSpace(e.cfg.OOBAdvertise); adv != "" {
		return stripScheme(adv)
	}
	if host, _, err := net.SplitHostPort(listenAddr); err == nil {
		if h := strings.Trim(host, "[]"); h != "" && !isWildcardHost(h) {
			if net.ParseIP(h) != nil {
				return h
			}
			return h // 显式写了主机名，用户知道自己要什么
		}
	}
	if ip := e.outboundIP(); ip != "" {
		return ip
	}
	if ip := firstLocalIPv4(); ip != "" {
		return ip
	}
	return "127.0.0.1"
}

// outboundIP 用"到目标的 UDP 连接"问内核：本机用哪个源地址访问它。
//
// UDP 不握手，Dial 不发包，因此这是纯本地路由查询——不会给目标添任何流量，
// 也就能在扫描开始前确定一个目标可达的本机地址。
func (e *Engine) outboundIP() string {
	hint := firstTargetHost(e.cfg)
	if hint == "" {
		return ""
	}
	c, err := net.Dial("udp", net.JoinHostPort(hint, "9"))
	if err != nil {
		return ""
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP == nil || ua.IP.IsLoopback() || ua.IP.IsUnspecified() {
		return ""
	}
	return ua.IP.String()
}

// firstTargetHost 从 -h / -hf / -u 里取一个"能当路由提示"的主机地址。
//
// CIDR 取网络里第一个可用地址，段（1.2.3.1-255）取下界；域名原样返回。
func firstTargetHost(cfg *config.Config) string {
	raw := strings.TrimSpace(cfg.Host)
	if raw == "" {
		raw = strings.TrimSpace(cfg.URL)
		if raw == "" {
			return ""
		}
	}
	tok := strings.TrimSpace(strings.Split(raw, ",")[0])
	if tok == "" {
		return ""
	}
	if strings.Contains(tok, "://") {
		if h := stripScheme(tok); h != "" {
			return strings.Split(h, "/")[0]
		}
		return ""
	}
	if strings.Contains(tok, "/") {
		if _, ipnet, err := net.ParseCIDR(tok); err == nil {
			base := ipnet.IP.To4()
			if base == nil {
				return ""
			}
			base[3]++
			return base.String()
		}
	}
	if i := strings.Index(tok, "-"); i > 0 && net.ParseIP(tok[:i]) != nil {
		return tok[:i]
	}
	return tok
}

// firstLocalIPv4 网卡枚举兜底：取第一个 up 的、非回环的私有 IPv4。
func firstLocalIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var fallback string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
				(ip[0] == 192 && ip[1] == 168) {
				return ip.String()
			}
			if fallback == "" {
				fallback = ip.String()
			}
		}
	}
	return fallback
}

// isWildcardHost 是否是"任意地址"写法。
func isWildcardHost(h string) bool {
	switch strings.Trim(h, "[]") {
	case "", "0.0.0.0", "::", "::0":
		return true
	}
	return false
}

// stripScheme 去掉 http(s):// 前缀与尾部路径，只留 host[:port] 或域名。
func stripScheme(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
