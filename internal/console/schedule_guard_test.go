package console

import (
	"strconv"
	"testing"
	"time"
)

// 回归：run_now 失败时计划已经落库，留下一条永远不会成功执行的孤儿。
func TestScheduleRunNowFailureRollsBack(t *testing.T) {
	srv, _ := newTestServer(t)
	body := `{"name":"坏端口","scan":{"targets":"127.0.0.1","ports":"70000"},"run_now":true}`
	rec, _ := do(t, srv, "POST", "/api/schedules", body)
	if rec.Code == 200 {
		t.Fatalf("非法端口的计划不该创建成功: %s", rec.Body.String())
	}
	_, payload := do(t, srv, "GET", "/api/schedules", "")
	if items, _ := payload["items"].([]any); len(items) != 0 {
		t.Fatalf("触发失败后仍有 %d 条计划残留", len(items))
	}
}

// 回归：同一计划在手上一轮还没跑完时再次触发，会同时起两轮扫描。
func TestScheduleSkipsWhilePreviousRunning(t *testing.T) {
	srv, db := newTestServer(t)
	body := `{"name":"长扫描","scan":{"targets":"127.0.0.1","ports":"1-3000","mode":"info","np":true},"run_now":true}`
	rec, payload := do(t, srv, "POST", "/api/schedules", body)
	if rec.Code != 200 {
		t.Fatalf("创建计划失败: %s", rec.Body.String())
	}
	idv, ok := payload["id"].(float64)
	if !ok {
		t.Fatalf("创建响应里没有计划 id: %v", payload)
	}
	id := int64(idv)
	defer func() {
		if list, err := db.Schedules(); err == nil {
			for _, sc := range list {
				if sc.ID == id && sc.LastTaskID > 0 {
					_ = srv.mgr.StopAndWait(sc.LastTaskID, 5*time.Second)
				}
			}
		}
	}()

	rec2, _ := do(t, srv, "POST", "/api/schedules/"+strconv.FormatInt(id, 10)+"/run", "")
	if rec2.Code == 200 {
		t.Fatal("上一轮仍在运行时，第二次触发应被拒绝")
	}
}
