package console

import (
	"testing"
	"time"

	"Lscan/internal/ledger"
)

// TestStopImmediatelyAfterStart 任务刚创建（引擎还在构造：加载模板、起反连收集器）
// 时点"停止"必须真的停下来。
//
// 早期版本把 ctx/cancel 的创建放在 execute() 里、engine.New 之后；而 runner 早已
// 登记进 runs，于是 Stop 拿到的 cancel 是 nil —— 返回 {"ok":true}，任务却继续跑完。
// 这里在 Start 返回后立刻 Stop，要求最终状态是 stopped。
func TestStopImmediatelyAfterStart(t *testing.T) {
	srv, db := newTestServer(t)

	task, err := srv.mgr.Start(ScanRequest{
		Targets: "127.0.0.1",
		Ports:   "1-300",
		Mode:    "info",
		NoProbe: true,
	})
	if err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	if err := srv.mgr.Stop(task.ID); err != nil {
		t.Fatalf("停止任务失败: %v", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if !srv.mgr.IsRunning(task.ID) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if srv.mgr.IsRunning(task.ID) {
		t.Fatal("停止后任务仍在运行")
	}
	got, err := db.Task(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != ledger.TaskStopped {
		t.Fatalf("任务状态 = %s，want stopped（开始前的 stop 被忽略了）", got.Status)
	}
}
