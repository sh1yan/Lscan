// Package brute 提供插件共享的口令爆破引擎。
//
// 老版本每个服务插件都自己写一遍 "for user { for pwd { dial } }"，问题有三：
//  1. 串行执行，一个 SSH 目标 60 个密码要几十秒；
//  2. 成功后不中断，继续把剩余字典跑完（还可能触发账户锁定）；
//  3. 每个插件各自打印进度条/日志，互相打架。
//
// 这里统一成：并发执行 + 命中即停 + 全局限速 + 统一进度。
package brute

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"Lscan/internal/netx"
)

// safeCheck 给单次认证尝试加 panic 隔离。
//
// 插件依赖的第三方驱动并不都是"返回 error"风格：go-mssqldb 在配置缺协议时
// 会返回 (nil, nil) 并在第一次写包时空指针崩溃。那个 panic 发生在 worker
// goroutine 里，engine 层的 recover 覆盖不到，整轮扫描会直接退出。
// 这里兜住任何 panic，把它降级成一次普通的失败尝试。
func safeCheck(check CheckFunc, ctx context.Context, cred Credential) (ok bool, data map[string]any, err error) {
	defer func() {
		if r := recover(); r != nil {
			ok, data = false, nil
			err = fmt.Errorf("凭据检查 panic: %v", r)
		}
	}()
	return check(ctx, cred)
}

// Credential 一组账号密码
type Credential struct {
	User string
	Pass string
}

// CheckFunc 单次认证尝试。ok=true 表示命中。
//
// err 的语义被细化了：返回 nil 表示"服务正常应答、这是认证失败"；
// 返回网络类错误表示"这次尝试没得到结论"；返回 Throttle 表示"服务端在限流"。
// 三者对爆破策略的影响完全不同，见 classify。
type CheckFunc func(ctx context.Context, cred Credential) (ok bool, data map[string]any, err error)

// ErrKind 认证尝试的错误分类。
//
// 为什么要分：早先所有错误一视同仁，于是
//   - 目标被 30 个并发打崩（too many connections / slow down）时，
//     每一条都被当成"密码错误"继续猛打，越打越慢还容易被 WAF 拉黑；
//   - 目标下线后所有 worker 还在空转，等到字典跑完才知道白跑了。
//
// 分开之后：限流退避（不计入熔断），网络错误计入熔断，认证失败才算正常失败。
type ErrKind int

const (
	// KindAuth 服务正常应答、凭据不对（默认语义，err 为 nil 时也是这个）
	KindAuth ErrKind = iota
	// KindNetwork 网络层没拿到结论：超时、连接重置、目标不可达
	KindNetwork
	// KindThrottle 服务端明确在限流/拒绝服务：too many connections、slow down 之类
	KindThrottle
	// KindUnknown 其它（协议解析失败等），按认证失败处理但不重试
	KindUnknown
)

func (k ErrKind) String() string {
	switch k {
	case KindNetwork:
		return "network"
	case KindThrottle:
		return "throttle"
	case KindUnknown:
		return "unknown"
	default:
		return "auth"
	}
}

// ClassifiedError 携带分类的错误
type ClassifiedError struct {
	Kind ErrKind
	Err  error
}

func (e *ClassifiedError) Error() string { return e.Kind.String() + ": " + e.Err.Error() }
func (e *ClassifiedError) Unwrap() error { return e.Err }

// Network 把错误标记为网络类（计入熔断）
func Network(err error) error {
	if err == nil {
		return nil
	}
	return &ClassifiedError{Kind: KindNetwork, Err: err}
}

// Throttle 把错误标记为服务端限流（退避但不计入熔断）
//
// 插件里判断这类错误的典型文案：too many connections / too many attempts /
// slow down / try again later / connection limit / rate limit。
func Throttle(err error) error {
	if err == nil {
		return nil
	}
	return &ClassifiedError{Kind: KindThrottle, Err: err}
}

// classify 提取错误分类。
//
// 默认值是 KindUnknown，**不是** KindNetwork。早先的写法把"没分类的错误"一律
// 当网络错误，于是 mysql/mssql/postgres/oracle/ssh/smb/rdp/redis 这些插件返回的
// "密码错误"（驱动/协议层的认证失败）也被计入熔断：每个 worker 连错 5 次就退出，
// 200 条字典配 -t 8 时只试了 40 条就报"未发现弱口令"。现在只有真正的网络层
// 失败才熔断。
func classify(err error) ErrKind {
	if err == nil {
		return KindAuth
	}
	var ce *ClassifiedError
	if errors.As(err, &ce) {
		return ce.Kind
	}
	if isNetworkErr(err) {
		return KindNetwork
	}
	return KindUnknown
}

// isNetworkErr 判断错误是否属于"这次尝试没拿到结论"的网络层失败。
//
// 只认这些信号：上下文取消/超时、net.Error（拨号失败、读写超时、DNS 解析失败
// 都是它的不同形态）、对端半关（io.EOF）、以及 errno 级别的连接错误。
// 认证失败（Access denied / 1045 / WRONGPASS / unable to authenticate…）不带
// 这些信号，会落到 KindUnknown，由调用方按"正常失败"处理、不参与熔断。
func isNetworkErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	for _, target := range []error{
		syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE,
		syscall.ETIMEDOUT, syscall.EHOSTUNREACH, syscall.ENETUNREACH,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// Options 爆破参数
type Options struct {
	// Threads 并发数
	Threads int
	// Progress 进度回调（tried/total），每 8 次尝试回调一次
	Progress func(tried, total int)
	// PassTemplates 含 {user} 占位符的密码模板，按每个账号实时渲染。
	//
	// 为什么放在这一层：账号字典是每个插件不同的（ftp 用 ftp/admin/www…，
	// mssql 用 sa/sql），在字典加载阶段展开只能用全局账号列表，要么用错账号、
	// 要么退化成"全局账号 × 模板"多打一圈无效尝试。
	PassTemplates []string
	// Fixed 固定的 user:pass 对（来自 -upf）。非空时不跑笛卡尔积。
	// 这些是"已知可能有效"的凭据，混着字典一起打只会更快触发锁定。
	Fixed []Credential
	// MaxNetworkErrors 同一 worker 连续多少次网络错误后退出（0 = 用默认 5）
	MaxNetworkErrors int
	// ThrottleBackoff 服务端限流后的退避时长（0 = 用默认 1s）
	ThrottleBackoff time.Duration
}

// Engine 爆破引擎（并发安全，可被多个插件共享）
type Engine struct {
	limiter *netx.Limiter
}

// New 创建爆破引擎
func New(limiter *netx.Limiter) *Engine { return &Engine{limiter: limiter} }

// Limiter 暴露限速器
func (e *Engine) Limiter() *netx.Limiter {
	if e == nil {
		return nil
	}
	return e.limiter
}

// Result 爆破结果
type Result struct {
	Hit   bool
	Cred  Credential
	Data  map[string]any
	Tried int
	// Throttled 被服务端限流的次数（诊断用：次数高说明并发或速率对该目标过高）
	Throttled int
	// NetErrors 网络层失败的次数（诊断用：高说明目标不稳或已被打挂）
	NetErrors int
}

// Run 执行爆破。users/passes 为空时直接返回。
// 命中后立即取消剩余任务，避免无谓的账号锁定风险。
func (e *Engine) Run(ctx context.Context, users, passes []string, opt Options, check CheckFunc) Result {
	// -upf：只验证已知凭据，不跑笛卡尔积
	if len(opt.Fixed) > 0 {
		return e.runFixed(ctx, opt, check)
	}

	users = DedupeNonEmpty(users, true)
	passes = DedupeNonEmpty(passes, true)
	tmpl := dedupeTemplates(opt.PassTemplates)
	if len(users) == 0 || (len(passes) == 0 && len(tmpl) == 0) {
		return Result{}
	}
	threads := opt.Threads
	if threads <= 0 {
		threads = 1
	}

	// 不预展开 users×passes：两个上万行的字典会展开成上亿个 Credential
	// （GB 级内存，直接 OOM）。总数用乘法算，取第 i 个账号密码用下标整除/取余。
	//
	// {user} 模板按"每个账号追加 len(tmpl) 个变体"计入总数，同样不预展开：
	// 渲染发生在 credAt 里，只对真正要试的那一条做字符串替换。
	usersN, passesN, tmplN := int64(len(users)), int64(len(passes)), int64(len(tmpl))
	perUser := passesN + tmplN
	total := usersN * perUser
	credAt := func(i int64) Credential {
		user := users[i/perUser]
		slot := i % perUser
		if slot < passesN {
			return Credential{User: user, Pass: passes[slot]}
		}
		return Credential{User: user, Pass: renderTemplate(tmpl[slot-passesN], user)}
	}
	if threads > int(total) {
		threads = int(total)
	}

	maxNetErr := opt.MaxNetworkErrors
	if maxNetErr <= 0 {
		maxNetErr = 5
	}
	backoff := opt.ThrottleBackoff
	if backoff <= 0 {
		backoff = time.Second
	}
	// 限流重试的总次数上限。服务端一直限流（too many connections / slow down）时，
	// 退避后把游标回退重试会让 worker 永远打同一批凭据——只要没给 -gt 就再也
	// 不结束，表现成"卡住不动"。给条凭据 3 次机会 + 64 次余量就够了：真限流的
	// 目标在退避几轮之后要么放行、要么判成不可达（走网络熔断）。
	maxThrottle := int64(total)*3 + 64

	sub, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		cursor atomic.Int64
		tried  atomic.Int64
		// netErrs 连续网络错误数 / throttled 被限流次数，仅用于诊断
		netErrs   atomic.Int64
		throttled atomic.Int64
		hitMu     sync.Mutex
		hit       Result
	)
	workers := func() {
		consecNetErr := 0
		for {
			if sub.Err() != nil {
				return
			}
			idx := cursor.Add(1) - 1
			if idx >= total {
				return
			}
			if err := e.limiter.Wait(sub); err != nil {
				return
			}
			cred := credAt(idx)
			ok, data, err := safeCheck(check, sub, cred)
			n := int(tried.Add(1))
			if opt.Progress != nil && n%8 == 0 {
				opt.Progress(n, int(total))
			}
			if !ok {
				// 分类处理：限流退避但不熔断；网络错误计入熔断
				switch classify(err) {
				case KindThrottle:
					if throttled.Add(1) > maxThrottle {
						// 限流已经重试到上限：继续退避重试只是空转，直接收工。
						return
					}
					select {
					case <-time.After(backoff):
					case <-sub.Done():
						return
					}
					// 限流是一次"没打成"，不计入成功也不惩罚 worker，
					// 但要把游标退回去让这条凭据重试——退避之后大概率能成功。
					cursor.Add(-1)
					continue
				case KindNetwork:
					consecNetErr++
					netErrs.Add(1)
					if consecNetErr >= maxNetErr {
						// 目标基本可以判定为不可用了，别让这个 worker 继续空转。
						// 其它 worker 各自独立计数，不会因为一个 worker 熔断就整体停摆。
						return
					}
					continue
				}
				consecNetErr = 0
				continue
			}
			hitMu.Lock()
			if !hit.Hit {
				hit = Result{Hit: true, Cred: cred, Data: data, Tried: n}
				cancel() // 命中即停
			}
			hitMu.Unlock()
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(threads)
	for i := 0; i < threads; i++ {
		go func() {
			defer wg.Done()
			workers()
		}()
	}
	// 有界等待：字典里有插件自己的阻塞读时，不能无限等下去
	waitGroupBounded(&wg, sub, threads)
	if opt.Progress != nil {
		opt.Progress(int(total), int(total))
	}

	hitMu.Lock()
	defer hitMu.Unlock()
	// 诊断计数无论命中与否都要带出去：
	// "命中了但被限流 30 次"说明这次是运气好，换个目标可能就爆不出来，
	// 用户需要这个信号来调整 -t / -rate。
	if n := throttled.Load(); n > 0 {
		hit.Throttled = int(n)
	}
	if n := netErrs.Load(); n > 0 {
		hit.NetErrors = int(n)
	}
	if !hit.Hit {
		hit.Tried = int(tried.Load())
	}
	return hit
}

// runFixed 只验证给定的 user:pass 对。
func (e *Engine) runFixed(ctx context.Context, opt Options, check CheckFunc) Result {
	creds := opt.Fixed
	threads := opt.Threads
	if threads <= 0 {
		threads = 1
	}
	if threads > len(creds) {
		threads = len(creds)
	}

	sub, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		cursor atomic.Int64
		tried  atomic.Int64
		hitMu  sync.Mutex
		hit    Result
		total  = int64(len(creds))
	)
	if opt.Progress != nil {
		opt.Progress(0, int(total))
	}
	workers := func() {
		for {
			if sub.Err() != nil {
				return
			}
			idx := cursor.Add(1) - 1
			if idx >= total {
				return
			}
			if err := e.limiter.Wait(sub); err != nil {
				return
			}
			cred := creds[idx]
			ok, data, _ := safeCheck(check, sub, cred)
			n := int(tried.Add(1))
			if opt.Progress != nil && n%8 == 0 {
				opt.Progress(n, int(total))
			}
			if !ok {
				continue
			}
			hitMu.Lock()
			if !hit.Hit {
				hit = Result{Hit: true, Cred: cred, Data: data, Tried: n}
				cancel()
			}
			hitMu.Unlock()
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(threads)
	for i := 0; i < threads; i++ {
		go func() {
			defer wg.Done()
			workers()
		}()
	}
	waitGroupBounded(&wg, sub, threads)
	if opt.Progress != nil {
		opt.Progress(int(total), int(total))
	}
	hitMu.Lock()
	defer hitMu.Unlock()
	if !hit.Hit {
		hit.Tried = int(tried.Load())
	}
	return hit
}

// waitGroupBounded 等待 worker 退出；ctx 取消后最多再等 2 秒。
//
// 与 engine.waitBounded 的动机相同：若某个 check 内部卡在不受 ctx 控制的读上，
// 无限等待会让 Ctrl-C 失效。爆破阶段的结果早已通过回调上报，这里放弃等待
// 不会丢已命中的凭据。
func waitGroupBounded(wg *sync.WaitGroup, ctx context.Context, _ int) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-ctx.Done():
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// renderTemplate 把 {user} 占位符替换成实际账号
func renderTemplate(tmpl, user string) string {
	return strings.ReplaceAll(tmpl, "{user}", user)
}

// dedupeTemplates 模板去重（保留顺序）
func dedupeTemplates(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// DedupeNonEmpty 去重（keepEmpty 为真时保留空字符串，用于匿名访问测试）
func DedupeNonEmpty(in []string, keepEmpty bool) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" && !keepEmpty {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}
