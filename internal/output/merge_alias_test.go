package output

import (
	"fmt"
	"sync"
	"testing"

	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

// TestMergeDoesNotAliasPublishedData 是本轮 P1 的回归：
//
// 合并必须复制 Data 再写。修复前 mergeResult 直接往 old.Data（与
// records[idx].Data 是同一个 map）里补键，而 Records() 交出去的是浅拷贝，
// 读者（报告生成、台账落库）在锁外遍历同一个 map。
func TestMergeDoesNotAliasPublishedData(t *testing.T) {
	s := newTestSink(t)

	first := plugin.Result{
		Target: "10.0.0.1:80", Port: 80, Plugin: "webtitle", Title: "WebTitle",
		Severity: plugin.SeverityInfo,
		Data:     map[string]any{"title": "demo"},
	}
	s.Emit(first)

	// 读者拿到的快照（模拟报告生成时在锁外读）
	snapshot := s.Records()
	if len(snapshot) != 1 {
		t.Fatalf("快照条数 = %d", len(snapshot))
	}
	before := len(snapshot[0].Data)

	// 同一 Key 的第二条记录：合并会往 Data 里补键
	second := first
	second.Data = map[string]any{"tech": "nginx"}
	s.Emit(second)

	if got := len(snapshot[0].Data); got != before {
		t.Fatalf("合并改写了已发布的 Data map：快照键数 %d → %d（应保持 %d）", before, got, before)
	}
	if _, ok := snapshot[0].Data["tech"]; ok {
		t.Fatal("读者手里的旧快照出现了合并后的新键，说明 map 被就地改写")
	}

	// 新快照应包含合并结果
	fresh := s.Records()
	if _, ok := fresh[0].Data["tech"]; !ok {
		t.Fatalf("合并后的记录缺少新键: %+v", fresh[0].Data)
	}
}

// TestMergeUnderParallelReaders 让合并与读取并行跑，配合 -race 抓数据竞争。
func TestMergeUnderParallelReaders(t *testing.T) {
	s := newTestSink(t)
	base := plugin.Result{
		Target: "10.0.0.2:80", Port: 80, Plugin: "webtitle", Title: "WebTitle",
		Severity: plugin.SeverityInfo,
		Data:     map[string]any{"title": "demo"},
	}
	s.Emit(base)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			extra := base
			extra.Data = map[string]any{"k" + fmt.Sprint(i): i}
			s.Emit(extra)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			for _, r := range s.Records() {
				for k, v := range r.Data {
					_, _ = k, v
				}
			}
		}
	}()
	wg.Wait()
}

// newTestSink 造一个不落盘的 Sink（只验内存侧行为）。
func newTestSink(t *testing.T) *Sink {
	t.Helper()
	log := logging.New(0, true, true)
	s, err := NewWithOptions(log, Options{Quiet: true, FlushEvery: 1})
	if err != nil {
		t.Fatalf("创建 Sink 失败: %v", err)
	}
	t.Cleanup(func() {
		_ = s.Close()
		log.Close()
	})
	return s
}
