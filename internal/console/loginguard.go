package console

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 登录限速。
//
// 控制台默认密码是 24 位随机串，但 `-web-pass` 允许用户自己设弱口令，
// 而 `-web-addr 0.0.0.0:8899` 又允许它对着整个局域网开。这两件事凑一起时，
// 没有任何限速的 /api/login 就是一个可以被慢慢撞开的入口。
//
// 策略（按来源 IP）：
//   - 连续失败 < loginFreeRetries 次：正常返回 401，不惩罚（防手滑）；
//   - 达到阈值后进入退避：30s 起步，每多失败一次翻倍，封顶 10min；
//   - 登录成功立刻清零；
//   - 空闲超过 loginEntryTTL 的记账自动回收，且记账表有硬上限，避免被伪造来源撑爆内存。

const (
	loginFreeRetries = 5
	loginBaseBackoff = 30 * time.Second
	loginMaxBackoff  = 10 * time.Minute
	loginEntryTTL    = 30 * time.Minute
	loginMaxEntries  = 4096
)

type loginAttempt struct {
	fails    int
	until    time.Time // 退避截止时间
	lastSeen time.Time
}

// loginGuard 按来源 IP 记账
type loginGuard struct {
	mu   sync.Mutex
	byIP map[string]*loginAttempt
	now  func() time.Time // 测试可注入
}

func newLoginGuard() *loginGuard {
	return &loginGuard{byIP: make(map[string]*loginAttempt, 16), now: time.Now}
}

// clientIP 取来源 IP（不含端口）。IPv6 的 zone 也一并去掉。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = r.RemoteAddr
	}
	if i := strings.IndexByte(host, '%'); i > 0 { // fe80::1%en0
		host = host[:i]
	}
	if host == "" {
		host = "unknown"
	}
	return host
}

// clientKey 把来源地址归一成记账键：IPv4 按 /24、IPv6 按 /64。
//
// 按单个地址记账时，一个 IPv6 /64 就有 2^64 个可用地址，换地址就能把
// 退避记录挤掉（或者把 4096 条表项占满）。按子网记账后，同网段的
// 连续尝试共享同一份失败计数。
func clientKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// evictOldestLocked 淘汰最久没出现的一条记账（调用方已持锁）。
// 处于退避期的条目 lastSeen 是最近的失败时间，天然比陈旧的更"新"，不会被优先淘汰。
func (g *loginGuard) evictOldestLocked() {
	var (
		oldestKey string
		oldest    time.Time
	)
	for k, a := range g.byIP {
		if oldestKey == "" || a.lastSeen.Before(oldest) {
			oldestKey, oldest = k, a.lastSeen
		}
	}
	if oldestKey != "" {
		delete(g.byIP, oldestKey)
	}
}

// blocked 判断该 IP 当前是否处于退避期，返回剩余时长。
func (g *loginGuard) blocked(ip string) (time.Duration, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.byIP[ip]
	if a == nil {
		return 0, false
	}
	now := g.now()
	if now.Before(a.until) {
		return a.until.Sub(now), true
	}
	return 0, false
}

// fail 记一次失败，返回是否进入退避以及退避时长。
func (g *loginGuard) fail(ip string) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.gcLocked(now)

	a := g.byIP[ip]
	if a == nil {
		// 记账表有硬上限：记满时只淘汰最久没动静的一条，绝不整表清空——
		// 整表清空会让攻击者用一批新来源把自己的退避记录一起抹掉。
		if len(g.byIP) >= loginMaxEntries {
			g.evictOldestLocked()
		}
		a = &loginAttempt{}
		g.byIP[ip] = a
	}
	a.fails++
	a.lastSeen = now
	if a.fails < loginFreeRetries {
		return false, 0
	}
	backoff := loginBaseBackoff << uint(a.fails-loginFreeRetries)
	if backoff > loginMaxBackoff || backoff <= 0 {
		backoff = loginMaxBackoff
	}
	a.until = now.Add(backoff)
	return true, backoff
}

// reset 登录成功后清零
func (g *loginGuard) reset(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.byIP, ip)
}

// gcLocked 回收长期没动的记账（调用方已持锁）
func (g *loginGuard) gcLocked(now time.Time) {
	if len(g.byIP) < 64 { // 表很小时不值得遍历
		return
	}
	for ip, a := range g.byIP {
		if now.Sub(a.lastSeen) > loginEntryTTL && now.After(a.until) {
			delete(g.byIP, ip)
		}
	}
}

// writeLoginBlocked 返回 429 + Retry-After
func writeLoginBlocked(w http.ResponseWriter, wait time.Duration) {
	secs := int(wait.Seconds() + 0.999)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeErr(w, http.StatusTooManyRequests,
		"登录失败次数过多，请 "+strconv.Itoa(secs)+" 秒后再试")
}
