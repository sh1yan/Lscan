package engine

import (
	"context"
	"testing"
	"time"
)

// TestProgressDuringRun 控制台会每 3s 轮询一次 Progress()，而 Run() 同时在推进
// 统计。早期版本 Stats 是"半锁半裸"（只有 PluginsRan 加锁，HostsTotal /
// HostsAlive / PortsOpen / start 都是裸写），这条用例在 -race 下会直接报数据竞争。
//
// 注意：这不是"顺手测一下"，而是唯一能卡住该竞争的路径——只读代码或只在 Run
// 返回后调 Progress()（旧测试的写法）都发现不了。
func TestProgressDuringRun(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1-400", "-np", "-q")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = eng.Run(ctx)
	}()

	// 与 console 的 ticker 等价：在扫描进行中反复取快照。
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			p := eng.Progress()
			if p.Findings < 0 {
				t.Fatalf("进度快照异常: %+v", p)
			}
			return
		case <-tick.C:
			_ = eng.Progress()
		case <-ctx.Done():
			t.Fatal("扫描未在超时内结束")
		}
	}
}
