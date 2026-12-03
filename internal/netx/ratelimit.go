package netx

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

// ErrLimiterClosed 限速器已 Close：还在等待的调用方立即返回这个错误。
var ErrLimiterClosed = errors.New("限速器已关闭")

// Limiter 令牌桶限速器。零值/nil 表示不限速（所有方法对 nil 安全）。
//
// 实现要点（旧版是"每个 tick 从 channel 里塞一个令牌"）：
//  1. 按流逝时间批量补充令牌（tokens += elapsed*rate），而不是依赖定时器精度。
//     旧版在 rate=100k 时实测只能到 ~64k/s（-36%），因为 10µs 一个的定时循环
//     根本追不上，而 -rate、拥塞控制的 AIMD 全都建立在这个失真值上；
//  2. 预留式等待（reserve）：并发等待者各自拿到一个未来的时间点并形成"债务"，
//     不会出现"goroutine 全部同时醒来抢一个令牌"的惊群；
//  3. Close 用 sync.Once（旧版两个 goroutine 同时 Close 会 close 已关闭的
//     channel 直接 panic），Wait 也感知 stop，不再依赖调用方 ctx。
type Limiter struct {
	mu     sync.Mutex
	rate   float64   // 每秒令牌数
	burst  float64   // 桶容量（创建时固定）
	tokens float64   // 当前令牌数，可为负（负债 = 已预约到未来）
	last   time.Time // 上一次结算时间

	stop chan struct{}
	once sync.Once
}

// maxLimiterRate 速率上限：再高也只是自欺（单个令牌的等待时间会退到纳秒级）。
const maxLimiterRate = 5_000_000

// NewLimiter 每秒放行 perSec 个请求；perSec<=0 返回 nil（不限速）
func NewLimiter(perSec int) *Limiter {
	if perSec <= 0 {
		return nil
	}
	if perSec > maxLimiterRate {
		perSec = maxLimiterRate
	}
	return &Limiter{
		rate:   float64(perSec),
		burst:  float64(perSec), // 允许 1 秒的突发，与旧版"初始给满桶"一致
		tokens: float64(perSec),
		last:   time.Now(),
		stop:   make(chan struct{}),
	}
}

// Rate 返回当前每秒放行数；nil 或无限制返回 0
func (l *Limiter) Rate() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return int(math.Round(l.rate))
}

// SetRate 运行时调整每秒放行数（并发安全）。perSec<=0 视为「不要限速」的误用，
// 直接忽略：把限速器改成不限速会让 Wait 永远放行，但调用方拿到的仍是旧对象，
// 语义上无法回退到「没有限速器」，因此这里不做降级。
//
// 注意：已经在等待中的调用方不会被提前唤醒（它们各自持有自己的预留时间），
// 新速率对之后的调用立即生效——拥塞控制本来就是逐步调整，这个语义足够。
func (l *Limiter) SetRate(perSec int) {
	if l == nil || perSec <= 0 {
		return
	}
	if perSec > maxLimiterRate {
		perSec = maxLimiterRate
	}
	l.mu.Lock()
	l.rate = float64(perSec)
	l.mu.Unlock()
}

// reserve 结算并预约一个令牌，返回需要等待的时长。
//
// 允许 tokens 为负：负数代表"这个请求已经排到未来"，后续请求会排得更远，
// 于是并发等待者天然形成队列，而不是同时醒来抢同一个令牌。
func (l *Limiter) reserve(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Before(l.last) {
		now = l.last
	}
	elapsed := now.Sub(l.last).Seconds()
	if elapsed > 0 {
		l.tokens = math.Min(l.burst, l.tokens+elapsed*l.rate)
		l.last = now
	}
	l.tokens--
	if l.tokens >= 0 {
		return 0
	}
	// 债务上限：最多允许排 60 秒的队，避免极端并发下等待时间溢出成负数。
	const maxDebt = 60
	debt := -l.tokens
	if debt > maxDebt*l.rate {
		debt = maxDebt * l.rate
		l.tokens = -debt
	}
	wait := debt / l.rate
	if wait < 0 {
		wait = 0
	}
	return time.Duration(wait * float64(time.Second))
}

// Wait 阻塞直到拿到令牌、ctx 结束或限速器关闭
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	select {
	case <-l.stop:
		return ErrLimiterClosed
	default:
	}

	delay := l.reserve(time.Now())
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-l.stop:
		return ErrLimiterClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close 停止限速器（幂等、并发安全）
func (l *Limiter) Close() {
	if l == nil {
		return
	}
	l.once.Do(func() { close(l.stop) })
}
