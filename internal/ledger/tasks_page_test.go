package ledger

import (
	"testing"
	"time"
)

// TestTasksPagePaginationAndKeyword 回归：任务列表必须能真正分页 + 服务端关键字过滤，
// 且"总数"与列表口径一致（早先前端写死 limit=200、自己数当前页）。
func TestTasksPagePaginationAndKeyword(t *testing.T) {
	db := openTestDB(t)
	for i := 0; i < 7; i++ {
		name := "巡检任务"
		if i%2 == 0 {
			name = "应急扫描"
		}
		if _, err := db.CreateTask(name, "lscan -h 10.0.0.5", "10.0.0.5", "info"); err != nil {
			t.Fatalf("建任务失败: %v", err)
		}
	}

	// 第 1 页（size=3）：最新的 3 条
	page1, err := db.TasksPage(0, "", 3, 0)
	if err != nil {
		t.Fatalf("TasksPage: %v", err)
	}
	if len(page1) != 3 {
		t.Fatalf("第一页应有 3 条，实际 %d", len(page1))
	}
	// 第 3 页：只剩 1 条
	page3, err := db.TasksPage(0, "", 3, 6)
	if err != nil {
		t.Fatalf("TasksPage: %v", err)
	}
	if len(page3) != 1 {
		t.Fatalf("第三页应有 1 条，实际 %d", len(page3))
	}
	total, err := db.CountTasksFiltered(0, "")
	if err != nil || total != 7 {
		t.Fatalf("总数应为 7，实际 %d（%v）", total, err)
	}

	// 关键字在服务端过滤：列表与总数必须同源一致
	kwList, err := db.TasksPage(0, "应急", 3, 0)
	if err != nil {
		t.Fatalf("TasksPage: %v", err)
	}
	kwTotal, err := db.CountTasksFiltered(0, "应急")
	if err != nil {
		t.Fatalf("CountTasksFiltered: %v", err)
	}
	if kwTotal != 4 {
		t.Fatalf("关键字过滤后总数应为 4，实际 %d", kwTotal)
	}
	if len(kwList) != 3 {
		t.Fatalf("关键字过滤 + size=3 应返回 3 条，实际 %d", len(kwList))
	}
	// LIKE 通配符要转义：搜 "%" 不能命中任何任务名
	if n, err := db.CountTasksFiltered(0, "%"); err != nil || n != 0 {
		t.Fatalf("通配符应被转义（命中 0 条），实际 %d（%v）", n, err)
	}
}

// TestCreateDisabledScheduleHasNoNextRun 回归：创建时就停用的计划不能带未来的
// next_run_at（toggle / 手动执行两条路径早先已修，创建这条漏了）。
func TestCreateDisabledScheduleHasNoNextRun(t *testing.T) {
	db := openTestDB(t)
	off, err := db.CreateSchedule(Schedule{Name: "停用计划", IntervalSec: 3600, Enabled: false})
	if err != nil {
		t.Fatalf("建计划失败: %v", err)
	}
	if !off.NextRunAt.IsZero() {
		t.Fatalf("停用计划不该有 next_run_at，实际 %s", off.NextRunAt.Format(time.RFC3339))
	}
	on, err := db.CreateSchedule(Schedule{Name: "启用计划", IntervalSec: 3600, Enabled: true})
	if err != nil {
		t.Fatalf("建计划失败: %v", err)
	}
	if on.NextRunAt.IsZero() {
		t.Fatal("启用的计划必须有 next_run_at")
	}
}
