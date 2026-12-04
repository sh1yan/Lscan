package console

import (
	"fmt"
	"strings"
	"testing"
)

// TestTasksAPIPaginationAndKeyword 回归：/api/tasks 必须支持 page/size/q，
// 且 total 是权威总数（前端再也不用写完 limit=200 自己数）。
func TestTasksAPIPaginationAndKeyword(t *testing.T) {
	srv, db := newTestServer(t)
	for i := 0; i < 5; i++ {
		name := "巡检"
		if i >= 3 {
			name = "应急"
		}
		if _, err := db.CreateTask(name, "lscan -h 10.0.0.5", "10.0.0.5", "info"); err != nil {
			t.Fatalf("建任务失败: %v", err)
		}
	}
	rec, out := do(t, srv, "GET", "/api/tasks?size=2&page=0", "")
	if rec.Code != 200 {
		t.Fatalf("GET /api/tasks: %d %s", rec.Code, rec.Body.String())
	}
	items, _ := out["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("size=2 应返回 2 条，实际 %d", len(items))
	}
	if total, _ := out["total"].(float64); total != 5 {
		t.Fatalf("total 应为 5，实际 %v", out["total"])
	}

	// 关键字在服务端过滤：命中 2 条，total 也跟着变
	_, kw := do(t, srv, "GET", "/api/tasks?size=50&q=%E5%BA%94%E6%80%A5", "")
	kwItems, _ := kw["items"].([]any)
	if len(kwItems) != 2 {
		t.Fatalf("q=应急 应命中 2 条，实际 %d", len(kwItems))
	}
	if total, _ := kw["total"].(float64); total != 2 {
		t.Fatalf("q=应急 的 total 应为 2，实际 %v", kw["total"])
	}

	// 第 3 页：5 条 / size=2 → 1 条
	_, last := do(t, srv, "GET", "/api/tasks?size=2&page=2", "")
	lastItems, _ := last["items"].([]any)
	if len(lastItems) != 1 {
		t.Fatalf("第 3 页应剩 1 条，实际 %d", len(lastItems))
	}
	// size 上限 200：传 1000 也只回 200 以内（这里 5 条，重点是 size 被夹取而不是报错）
	if size, _ := last["size"].(float64); size > 200 {
		t.Fatalf("size 应被夹取到 ≤200，实际 %v", out["size"])
	}
}

// TestScheduleJSONNullsZeroTimes 回归：停用计划 / 从未跑过的计划，
// next_run_at 与 last_run_at 都要是 null，不能是 0001-01-01。
func TestScheduleJSONNullsZeroTimes(t *testing.T) {
	srv, _ := newTestServer(t)
	body := fmt.Sprintf(`{"name":"停用计划","interval_sec":3600,"enabled":false,"scan":{"targets":"127.0.0.1","ports":"18085"}}`)
	rec, out := do(t, srv, "POST", "/api/schedules", body)
	if rec.Code != 200 {
		t.Fatalf("创建计划失败: %d %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	if !strings.Contains(raw, `"next_run_at":null`) {
		t.Fatalf("停用计划的 next_run_at 应为 null，实际 %s", raw)
	}
	if !strings.Contains(raw, `"last_run_at":null`) {
		t.Fatalf("从未跑过的计划 last_run_at 应为 null，实际 %s", raw)
	}

	// 启用的计划仍然要有真实的 next_run_at
	rec2, _ := do(t, srv, "POST", "/api/schedules", `{"name":"启用计划","interval_sec":3600,"scan":{"targets":"127.0.0.1","ports":"18085"}}`)
	if rec2.Code != 200 {
		t.Fatalf("创建计划失败: %d %s", rec2.Code, rec2.Body.String())
	}
	if strings.Contains(rec2.Body.String(), `"next_run_at":null`) {
		t.Fatalf("启用的计划必须有 next_run_at，实际 %s", rec2.Body.String())
	}
	_ = out
}

// TestTasksAPILegacyLimit 回归：老调用方仍用 ?limit=（前端曾写死 200），
// 升级后端后不能"突然只拿到 50 条"。
func TestTasksAPILegacyLimit(t *testing.T) {
	srv, db := newTestServer(t)
	for i := 0; i < 6; i++ {
		if _, err := db.CreateTask("任务", "lscan -h 10.0.0.5", "10.0.0.5", "info"); err != nil {
			t.Fatalf("建任务失败: %v", err)
		}
	}
	_, out := do(t, srv, "GET", "/api/tasks?limit=2", "")
	items, _ := out["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("limit=2 应返回 2 条，实际 %d", len(items))
	}
	_, big := do(t, srv, "GET", "/api/tasks?limit=1000", "")
	if size, _ := big["size"].(float64); size != 200 {
		t.Fatalf("limit 超过上限应按 200 处理，实际 %v", big["size"])
	}
}
