package engine

import (
	"context"
	"sync"
	"time"
)

// shutdownGrace 取消之后的宽限期：给插件一点时间自己收尾（关连接、写回结果）。
//
// 取 3 秒的理由：够正常插件跑完 defer 链，又不至于让"有一个 goroutine 卡死"
// 变成"整个进程卡死"。超时后直接放弃等待，由进程退出带走残余 goroutine。
const shutdownGrace = 3 * time.Second

// waitBounded 等待 WaitGroup，但在 ctx 结束（Ctrl-C / -gt 到点）之后最多再等
// shutdownGrace 就返回。
//
// 为什么不能直接用 wg.Wait()：插件内部的阻塞式读写（等 banner、等某个第三方库
// 自己实现的超时、等 TLS 握手）不受 ctx 控制。只要有一个这样的 goroutine，
// wg.Wait() 就永远不返回，用户看到的是"按了 Ctrl-C 没反应"。
//
// 这里的取舍很明确：**报告完整性 > goroutine 整洁**。调用方在 waitBounded
// 返回后会走 finish() 把已产生的报告落盘；漏掉的那几条由用户重跑一次补。
func (e *Engine) waitBounded(ctx context.Context, wg *sync.WaitGroup, stage string) {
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
		e.log.Debug("%s：取消后在宽限期内正常收尾", stage)
	case <-time.After(shutdownGrace):
		e.log.Warning("%s：取消后仍有插件 goroutine 未退出（已等 %s，放弃等待以保证进程可退出）",
			stage, shutdownGrace)
	}
}
