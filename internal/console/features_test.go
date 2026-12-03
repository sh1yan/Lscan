package console

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"Lscan/internal/ledger"
	"Lscan/internal/plugin"
)

// 项目接口：建、列、校验重复名、任务挂载与迁移、删项目后任务退回未分组
func TestProjectsAPI(t *testing.T) {
	srv, db := newTestServer(t)

	rec, out := do(t, srv, http.MethodGet, "/api/projects", "")
	if rec.Code != http.StatusOK || out["total"].(float64) != 0 {
		t.Fatalf("初始项目列表应为空: %d %+v", rec.Code, out)
	}

	rec, out = do(t, srv, http.MethodPost, "/api/projects",
		`{"name":"办公网","note":"张三","targets":"10.0.0.0/24"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("建项目失败: %d %+v", rec.Code, out)
	}
	pid := int64(out["id"].(float64))

	// 重名 409；空名 400
	rec, _ = do(t, srv, http.MethodPost, "/api/projects", `{"name":"办公网"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("重名应 409，实际 %d", rec.Code)
	}
	rec, _ = do(t, srv, http.MethodPost, "/api/projects", `{"name":"  "}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("空名应 400，实际 %d", rec.Code)
	}

	task, err := db.CreateTaskIn(pid, "扫办公网", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if _, _, err := db.Record(task.ID, plugin.Result{Target: "10.0.0.5", Port: 80, Plugin: "webtitle",
		Kind: plugin.KindDiscovery, Severity: plugin.SeverityInfo, Title: "nginx"}); err != nil {
		t.Fatalf("记录失败: %v", err)
	}

	// 列表带统计
	rec, out = do(t, srv, http.MethodGet, "/api/projects", "")
	items := out["items"].([]any)
	if rec.Code != http.StatusOK || len(items) != 1 {
		t.Fatalf("项目列表应有 1 条: %+v", out)
	}
	p := items[0].(map[string]any)
	if p["tasks"].(float64) != 1 || p["findings"].(float64) != 1 {
		t.Fatalf("项目统计不对: %+v", p)
	}

	// 任务列表按项目过滤 + 带项目名
	rec, out = do(t, srv, http.MethodGet, "/api/tasks?project="+itoa(pid), "")
	list := out["items"].([]any)
	if rec.Code != http.StatusOK || len(list) != 1 {
		t.Fatalf("按项目过滤应命中 1 条: %+v", out)
	}
	if list[0].(map[string]any)["project_name"] != "办公网" {
		t.Fatalf("任务应带项目名: %+v", list[0])
	}
	_, out = do(t, srv, http.MethodGet, "/api/tasks?project=-1", "")
	if len(out["items"].([]any)) != 0 {
		t.Fatalf("未分组不应有任务: %+v", out)
	}

	// 改挂项目
	rec, out = do(t, srv, http.MethodPost, "/api/tasks/"+itoa(task.ID)+"/project", `{"project_id":0}`)
	if rec.Code != http.StatusOK || out["project_id"].(float64) != 0 {
		t.Fatalf("改挂项目失败: %d %+v", rec.Code, out)
	}

	// 项目详情
	rec, out = do(t, srv, http.MethodGet, "/api/projects/"+itoa(pid), "")
	if rec.Code != http.StatusOK || out["project"].(map[string]any)["name"] != "办公网" {
		t.Fatalf("项目详情失败: %d %+v", rec.Code, out)
	}

	// 删项目：任务退回未分组
	rec, _ = do(t, srv, http.MethodDelete, "/api/projects/"+itoa(pid), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("删项目失败: %d", rec.Code)
	}
	task, err = db.Task(task.ID)
	if err != nil || task.ProjectID != 0 {
		t.Fatalf("任务应退回未分组: %v %+v", err, task)
	}
	rec, _ = do(t, srv, http.MethodGet, "/api/projects/"+itoa(pid), "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("删掉的项目应 404，实际 %d", rec.Code)
	}
}

// 删除任务：接口删掉任务行与出现记录，台账身份仍在别的任务引用时保留
func TestTaskDeleteAPI(t *testing.T) {
	srv, db := newTestServer(t)

	task, err := db.CreateTask("待删任务", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if _, _, err := db.Record(task.ID, plugin.Result{Target: "10.0.0.5", Port: 22, Plugin: "ssh",
		Kind: plugin.KindAuth, Severity: plugin.SeverityHigh, Title: "SSH 弱口令"}); err != nil {
		t.Fatalf("记录失败: %v", err)
	}

	rec, out := do(t, srv, http.MethodDelete, "/api/tasks/"+itoa(task.ID), "")
	if rec.Code != http.StatusOK || out["ok"] != true {
		t.Fatalf("删任务失败: %d %+v", rec.Code, out)
	}
	rec, _ = do(t, srv, http.MethodGet, "/api/tasks/"+itoa(task.ID), "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("删掉的任务应 404，实际 %d", rec.Code)
	}
	rec, out = do(t, srv, http.MethodGet, "/api/findings", "")
	if rec.Code != http.StatusOK || out["total"].(float64) != 0 {
		t.Fatalf("没被引用的台账行应一起删除: %+v", out)
	}

	// 删不存在的任务
	rec, _ = do(t, srv, http.MethodDelete, "/api/tasks/9999", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("删除不存在的任务应 404，实际 %d", rec.Code)
	}
}

// 计划扫描：参数落库、目标回退到项目默认、启停、立即执行、删除
func TestSchedulesAPI(t *testing.T) {
	srv, db := newTestServer(t)

	p, err := db.CreateProject("内网", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("建项目失败: %v", err)
	}

	body := `{"name":"每日巡检","project_id":` + itoa(p.ID) + `,"interval_sec":3600,
		"scan":{"targets":"","ports":"1","mode":"info"}}`
	rec, out := do(t, srv, http.MethodPost, "/api/schedules", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("建计划失败: %d %+v", rec.Code, out)
	}
	sid := int64(out["id"].(float64))
	scan := out["scan"].(map[string]any)
	if scan["targets"] != "127.0.0.1" {
		t.Fatalf("目标应回退到项目默认: %+v", scan)
	}
	if out["project_name"] != "内网" {
		t.Fatalf("计划应带项目名: %+v", out)
	}
	if out["enabled"] != true || out["next_run_at"] == nil {
		t.Fatalf("计划应默认启用并排好下一次: %+v", out)
	}

	// 没项目、没目标 → 400
	rec, _ = do(t, srv, http.MethodPost, "/api/schedules", `{"name":"空计划","interval_sec":3600,"scan":{}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("无目标的计划应 400，实际 %d", rec.Code)
	}

	// 停用 / 启用
	rec, out = do(t, srv, http.MethodPost, "/api/schedules/"+itoa(sid)+"/toggle", `{"enabled":false}`)
	if rec.Code != http.StatusOK || out["enabled"] != false {
		t.Fatalf("停用计划失败: %d %+v", rec.Code, out)
	}
	rec, out = do(t, srv, http.MethodPost, "/api/schedules/"+itoa(sid)+"/toggle", `{"enabled":null}`)
	if rec.Code != http.StatusOK || out["enabled"] != true {
		t.Fatalf("启用计划失败: %d %+v", rec.Code, out)
	}

	// 立即执行一次：应建出一条挂在该项目下的任务
	rec, out = do(t, srv, http.MethodPost, "/api/schedules/"+itoa(sid)+"/run", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("立即执行失败: %d %+v", rec.Code, out)
	}
	taskID := int64(out["task_id"].(float64))
	if taskID <= 0 {
		t.Fatalf("应返回任务 ID: %+v", out)
	}
	task, err := db.Task(taskID)
	if err != nil {
		t.Fatalf("计划任务应落库: %v", err)
	}
	if task.ProjectID != p.ID {
		t.Fatalf("计划任务应挂在项目 %d，实际 %d", p.ID, task.ProjectID)
	}
	// 收尾：停掉这次真跑起来的扫描，避免测试残留
	_, _ = do(t, srv, http.MethodPost, "/api/tasks/"+itoa(taskID)+"/stop", "")

	rec, out = do(t, srv, http.MethodGet, "/api/schedules", "")
	list := out["items"].([]any)
	if rec.Code != http.StatusOK || len(list) != 1 {
		t.Fatalf("计划列表应有 1 条: %+v", out)
	}
	item := list[0].(map[string]any)
	if item["runs"].(float64) != 1 || item["last_task_id"].(float64) != float64(taskID) {
		t.Fatalf("执行记录不对: %+v", item)
	}

	rec, _ = do(t, srv, http.MethodDelete, "/api/schedules/"+itoa(sid), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("删计划失败: %d", rec.Code)
	}
	if _, err := db.Schedule(sid); err == nil {
		t.Fatal("计划应已删除")
	}
}

// 调度器 tick：到点的计划自动触发任务
func TestSchedulerTick(t *testing.T) {
	srv, db := newTestServer(t)

	p, err := db.CreateProject("巡检", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("建项目失败: %v", err)
	}
	sc, err := db.CreateSchedule(ledger.Schedule{
		Name:        "tick 测试",
		ProjectID:   p.ID,
		Payload:     `{"targets":"127.0.0.1","ports":"1","mode":"info"}`,
		IntervalSec: 3600,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("建计划失败: %v", err)
	}
	if err := db.TouchScheduleNext(sc.ID, time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("改下一次时间失败: %v", err)
	}

	srv.schedulerTick()

	got, err := db.Schedule(sc.ID)
	if err != nil {
		t.Fatalf("读计划失败: %v", err)
	}
	if got.Runs != 1 || got.LastTaskID <= 0 {
		t.Fatalf("tick 应触发一次并记录任务: %+v", got)
	}
	if !got.NextRunAt.After(time.Now()) {
		t.Fatalf("下一次执行时间应已顺延: %+v", got.NextRunAt)
	}
	if _, err := db.Task(got.LastTaskID); err != nil {
		t.Fatalf("触发的任务应落库: %v", err)
	}
	_, _ = do(t, srv, http.MethodPost, "/api/tasks/"+itoa(got.LastTaskID)+"/stop", "")
}

// 并发不设上限：同时起多个任务不应被拒
func TestNoConcurrencyLimit(t *testing.T) {
	srv, _ := newTestServer(t)
	ids := make([]int64, 0, 6)
	for i := 0; i < 6; i++ {
		rec, out := do(t, srv, http.MethodPost, "/api/tasks",
			`{"targets":"127.0.0.1","ports":"1","mode":"info","name":"并发测试"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 个任务被拒: %d %+v", i+1, rec.Code, out)
		}
		ids = append(ids, int64(out["id"].(float64)))
	}
	rec, out := do(t, srv, http.MethodGet, "/api/tasks?limit=20", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("任务列表失败: %d", rec.Code)
	}
	running := out["running_tasks"].(float64)
	if running < 1 {
		t.Fatalf("应有任务在跑，实际 %v", running)
	}
	if _, ok := out["max"]; ok {
		t.Fatal("任务列表不应再暴露并发上限")
	}
	for _, id := range ids {
		_, _ = do(t, srv, http.MethodPost, "/api/tasks/"+itoa(id)+"/stop", "")
	}
}

// 资产发现接口：列表/概览/过滤/导出，任务详情与概览页同步带上
func TestAssetsAPI(t *testing.T) {
	srv, db := newTestServer(t)

	p, err := db.CreateProject("办公网", "", "10.0.0.0/24")
	if err != nil {
		t.Fatalf("建项目失败: %v", err)
	}
	task, err := db.CreateTaskIn(p.ID, "扫办公网", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if err := db.RecordAsset(task.ID, "10.0.0.5", 22, "ssh", ""); err != nil {
		t.Fatalf("写资产失败: %v", err)
	}
	if err := db.RecordAsset(task.ID, "10.0.0.5", 8080, "http", "后台管理登录"); err != nil {
		t.Fatalf("写资产失败: %v", err)
	}

	rec, out := do(t, srv, http.MethodGet, "/api/assets", "")
	if rec.Code != http.StatusOK || out["total"].(float64) != 2 {
		t.Fatalf("资产列表异常: %d %+v", rec.Code, out)
	}
	items := out["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("应返回 2 条资产: %+v", items)
	}
	first := items[0].(map[string]any)
	for _, k := range []string{"host", "port", "service", "title", "first_seen", "last_seen", "last_task_id"} {
		if _, ok := first[k]; !ok {
			t.Fatalf("资产字段缺少 %s: %+v", k, first)
		}
	}
	if first["project_name"] != "办公网" {
		t.Fatalf("资产应带项目名: %+v", first)
	}
	sum := out["summary"].(map[string]any)
	if sum["total"].(float64) != 2 || sum["hosts"].(float64) != 1 || sum["ports"].(float64) != 2 {
		t.Fatalf("资产概览不对: %+v", sum)
	}

	// 关键字 + 项目过滤
	rec, out = do(t, srv, http.MethodGet, "/api/assets?q="+url.QueryEscape("后台"), "")
	if rec.Code != http.StatusOK || out["total"].(float64) != 1 {
		t.Fatalf("关键字过滤失败: %d %+v", rec.Code, out)
	}
	rec, out = do(t, srv, http.MethodGet, "/api/assets?project="+itoa(p.ID), "")
	if rec.Code != http.StatusOK || out["total"].(float64) != 2 {
		t.Fatalf("项目过滤失败: %d %+v", rec.Code, out)
	}
	rec, out = do(t, srv, http.MethodGet, "/api/assets?project=-1", "")
	if rec.Code != http.StatusOK || out["total"].(float64) != 0 {
		t.Fatalf("未分组过滤失败: %d %+v", rec.Code, out)
	}
	rec, out = do(t, srv, http.MethodGet, "/api/assets?sort=port&task="+itoa(task.ID), "")
	if rec.Code != http.StatusOK || out["total"].(float64) != 2 {
		t.Fatalf("按任务过滤失败: %d %+v", rec.Code, out)
	}

	// CSV 导出
	rec, _ = do(t, srv, http.MethodGet, "/api/assets/export.csv?sort=port", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "10.0.0.5") ||
		!strings.Contains(rec.Body.String(), "后台管理登录") {
		t.Fatalf("资产导出异常: %d %s", rec.Code, rec.Body.String())
	}

	// 任务详情带本次资产
	rec, out = do(t, srv, http.MethodGet, "/api/tasks/"+itoa(task.ID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("任务详情失败: %d", rec.Code)
	}
	if got := out["assets"].([]any); len(got) != 2 {
		t.Fatalf("任务详情应带 2 条资产: %+v", out["assets"])
	}

	// 概览带资产概览
	rec, out = do(t, srv, http.MethodGet, "/api/overview", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("概览失败: %d", rec.Code)
	}
	ov := out["assets"].(map[string]any)
	if ov["total"].(float64) != 2 || ov["hosts"].(float64) != 1 {
		t.Fatalf("概览资产统计不对: %+v", ov)
	}

	// 只读接口
	rec, _ = do(t, srv, http.MethodPost, "/api/assets", `{}`)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("资产接口应只支持 GET，实际 %d", rec.Code)
	}
}
