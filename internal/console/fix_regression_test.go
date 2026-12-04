package console

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"Lscan/internal/ledger"
	"Lscan/internal/plugin"
)

// TestExtractorsFormatNumbers 回归：favicon mmh3 这类 6 位以上的整数被
// fmt.Sprint 打成 "5.84400791e+08"，复制到台账里就再也对不上。
func TestExtractorsFormatNumbers(t *testing.T) {
	r := plugin.Result{Data: map[string]any{
		"favicon": float64(584400791),  // JSON 往返后是 float64
		"neg":     float64(-168445994), // mmh3 常见负值
		"len":     float64(76),
		"ratio":   float64(1.5),
		"title":   "QA",
		"tls":     true,
		"count":   7,                   // 原生 int 仍按原样
		"num":     json.Number("1234"), // json.Number 原样
	}}
	got := extractorsOf(r)
	want := map[string]string{
		"favicon": "584400791",
		"neg":     "-168445994",
		"len":     "76",
		"ratio":   "1.5",
		"title":   "QA",
		"tls":     "true",
		"count":   "7",
		"num":     "1234",
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("extract[%s] = %q，期望 %q", k, got[k], v)
		}
	}
	for k, v := range got {
		// 指数格式的特征是 "e+NN" / "e-NN"；布尔值 "true" 里也有 e，不能一概而论
		if strings.Contains(v, "e+") || strings.Contains(v, "E+") {
			t.Fatalf("extract[%s] = %q 仍是指数格式", k, v)
		}
	}
}

// TestSeverityFilterRejectsUnknown 回归：?severity=hig 这类笔误返回空列表 + 200，
// 看起来像"没有数据"。CLI 对 -pocsev 是报错的，两边要一致。
func TestSeverityFilterRejectsUnknown(t *testing.T) {
	srv, db := newTestServer(t)
	seed(t, db)
	for _, path := range []string{
		"/api/occurrences?severity=hig",
		"/api/findings?severity=hig",
		"/api/findings/export.csv?severity=hig",
		"/api/pocs?severity=hig",
	} {
		rec, out := do(t, srv, http.MethodGet, path, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 应 400，实际 %d %+v", path, rec.Code, out)
		}
		if msg, _ := out["error"].(string); !strings.Contains(msg, "未知级别") {
			t.Fatalf("%s 错误文案应说明级别非法: %+v", path, out)
		}
	}
	// 合法级别照常
	if rec, _ := do(t, srv, http.MethodGet, "/api/occurrences?severity=critical,high", ""); rec.Code != http.StatusOK {
		t.Fatalf("合法级别应 200，实际 %d", rec.Code)
	}
}

// TestTaskListHasTotal 回归：/api/tasks 没有 total，前端只能自己数当前页。
func TestTaskListHasTotal(t *testing.T) {
	srv, db := newTestServer(t)
	seed(t, db)
	rec, out := do(t, srv, http.MethodGet, "/api/tasks", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("任务列表 %d", rec.Code)
	}
	total, ok := out["total"].(float64)
	if !ok {
		t.Fatalf("响应缺少 total: %+v", out)
	}
	items, _ := out["items"].([]any)
	if int(total) != len(items) {
		t.Fatalf("total=%v 与 items=%d 不一致", total, len(items))
	}
}

// TestTaskNameTooLong 回归：300 个字符的任务名会把列表撑变形。
func TestTaskNameTooLong(t *testing.T) {
	srv, _ := newTestServer(t)
	long := strings.Repeat("A", 300)
	body := `{"targets":"127.0.0.1","ports":"1","name":` + strconv.Quote(long) + `}`
	rec, out := do(t, srv, http.MethodPost, "/api/tasks", body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("超长任务名应 400，实际 %d %+v", rec.Code, out)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "60") {
		t.Fatalf("错误文案应说明上限: %+v", out)
	}
	// 60 个字符以内照常
	ok := `{"targets":"127.0.0.1","ports":"1","name":"` + strings.Repeat("A", 60) + `"}`
	if rec, out := do(t, srv, http.MethodPost, "/api/tasks", ok); rec.Code != http.StatusOK {
		t.Fatalf("60 字符任务名应 200，实际 %d %+v", rec.Code, out)
	}
}

// TestScheduleNameTooLong 回归：计划名同样没有长度上限。
func TestScheduleNameTooLong(t *testing.T) {
	srv, _ := newTestServer(t)
	long := strings.Repeat("B", 300)
	body := `{"name":` + strconv.Quote(long) + `,"interval_sec":3600,"scan":{"targets":"127.0.0.1","ports":"1"}}`
	rec, out := do(t, srv, http.MethodPost, "/api/schedules", body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("超长计划名应 400，实际 %d %+v", rec.Code, out)
	}
}

// TestDisabledScheduleNextRunIsNull 回归：停用计划的 next_run_at 返回
// "0001-01-01T00:00:00Z"（零值时间），按 API 消费的脚本会拿到一个假日期。
func TestDisabledScheduleNextRunIsNull(t *testing.T) {
	srv, _ := newTestServer(t)
	body := `{"name":"巡检","interval_sec":3600,"scan":{"targets":"127.0.0.1","ports":"1"}}`
	rec, out := do(t, srv, http.MethodPost, "/api/schedules", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("建计划失败 %d %+v", rec.Code, out)
	}
	sid := int64(out["id"].(float64))
	if out["next_run_at"] == nil {
		t.Fatalf("新建计划应有 next_run_at: %+v", out)
	}
	rec, out = do(t, srv, http.MethodPost, "/api/schedules/"+strconv.FormatInt(sid, 10)+"/toggle", `{"enabled":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("停用失败 %d", rec.Code)
	}
	if out["next_run_at"] != nil {
		t.Fatalf("停用后 next_run_at 应为 null，实际 %v", out["next_run_at"])
	}
}

// TestLedgerCountTasksMatchesTasksBy 确认统计口径与列表过滤一致。
func TestLedgerCountTasksMatchesTasksBy(t *testing.T) {
	_, db := newTestServer(t)
	p, err := db.CreateProject("内网", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateTask("a", "lscan", "10.0.0.1", "info"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateTaskIn(p.ID, "b", "lscan", "10.0.0.2", "info"); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ project int64 }{{0}, {p.ID}, {-1}}
	for _, c := range cases {
		list, err := db.TasksBy(c.project, 50)
		if err != nil {
			t.Fatal(err)
		}
		n, err := db.CountTasks(c.project)
		if err != nil {
			t.Fatal(err)
		}
		if n != len(list) {
			t.Fatalf("project=%d: CountTasks=%d 与列表 %d 不一致", c.project, n, len(list))
		}
	}
	_ = ledger.Task{}
}
