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
	"strings"
	"sync"
	"sync/atomic"

	"Lscan/internal/netx"
)

// Credential 一组账号密码
type Credential struct {
	User string
	Pass string
}

// CheckFunc 单次认证尝试。ok=true 表示命中。
type CheckFunc func(ctx context.Context, cred Credential) (ok bool, data map[string]any, err error)

// Options 爆破参数
type Options struct {
	// Threads 并发数
	Threads int
	// Progress 进度回调（tried/total），每 8 次尝试回调一次
	Progress func(tried, total int)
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
}

// Run 执行爆破。users/passes 为空时直接返回。
// 命中后立即取消剩余任务，避免无谓的账号锁定风险。
func (e *Engine) Run(ctx context.Context, users, passes []string, opt Options, check CheckFunc) Result {
	users = DedupeNonEmpty(users, true)
	passes = DedupeNonEmpty(passes, true)
	if len(users) == 0 || len(passes) == 0 {
		return Result{}
	}
	threads := opt.Threads
	if threads <= 0 {
		threads = 1
	}

	// 不预展开 users×passes：两个上万行的字典会展开成上亿个 Credential
	// （GB 级内存，直接 OOM）。总数用乘法算，取第 i 个账号密码用下标整除/取余。
	usersN, passesN := int64(len(users)), int64(len(passes))
	total := usersN * passesN
	credAt := func(i int64) Credential {
		return Credential{User: users[i/passesN], Pass: passes[i%passesN]}
	}
	if threads > int(total) {
		threads = int(total)
	}

	sub, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		cursor atomic.Int64
		tried  atomic.Int64
		hitMu  sync.Mutex
		hit    Result
	)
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
			cred := credAt(idx)
			ok, data, _ := check(sub, cred)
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
	wg.Wait()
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
