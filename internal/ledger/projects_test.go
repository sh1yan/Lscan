package ledger

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"Lscan/internal/plugin"
)

// 删除任务：只清掉这次扫描的出现记录；台账行若还被别的任务引用则保留并重算命中次数
func TestDeleteTaskPrunesOccurrences(t *testing.T) {
	db := openTestDB(t)
	first, err := db.CreateTask("first", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	second, err := db.CreateTask("second", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	res := plugin.Result{
		Target: "10.0.0.5", Port: 22, Plugin: "ssh", Kind: plugin.KindAuth,
		Severity: plugin.SeverityHigh, Title: "SSH 弱口令", Detail: "root/123456",
	}
	if _, _, err := db.Record(first.ID, res); err != nil {
		t.Fatalf("记录失败: %v", err)
	}
	if _, _, err := db.Record(second.ID, res); err != nil {
		t.Fatalf("记录失败: %v", err)
	}
	findings, total, err := db.Findings(Filter{})
	if err != nil || total != 1 || len(findings) != 1 {
		t.Fatalf("应只有一条台账身份: %v %d", err, total)
	}
	if findings[0].Hits != 2 {
		t.Fatalf("命中次数应为 2，实际 %d", findings[0].Hits)
	}

	if err := db.DeleteTask(first.ID); err != nil {
		t.Fatalf("删除任务失败: %v", err)
	}
	if _, err := db.Task(first.ID); err == nil {
		t.Fatal("任务应已删除")
	}
	if _, err := db.Occurrences(first.ID); err != nil {
		t.Fatalf("出现记录查询失败: %v", err)
	}
	occ, _ := db.Occurrences(first.ID)
	if len(occ) != 0 {
		t.Fatalf("被删任务不应留下出现记录: %d", len(occ))
	}
	f, _, err := db.Finding(findings[0].ID)
	if err != nil {
		t.Fatalf("台账行应保留: %v", err)
	}
	if f.Hits != 1 || f.LastTaskID != second.ID || f.FirstTaskID != second.ID {
		t.Fatalf("台账行应重算到剩下那次任务: %+v", f)
	}

	// 删掉最后一个引用后，台账行一起清掉
	if err := db.DeleteTask(second.ID); err != nil {
		t.Fatalf("删除任务失败: %v", err)
	}
	if _, _, err := db.Finding(findings[0].ID); err == nil {
		t.Fatal("没有出现记录的台账行应被清除")
	}
	if _, total, _ := db.Findings(Filter{}); total != 0 {
		t.Fatalf("台账应为空，实际 %d 条", total)
	}
}

// 项目：任务挂载、统计、删项目后任务退回未分组
func TestProjectLifecycle(t *testing.T) {
	db := openTestDB(t)
	p, err := db.CreateProject("办公网", "负责: 张三", "10.0.0.0/24")
	if err != nil {
		t.Fatalf("建项目失败: %v", err)
	}
	if _, err := db.CreateProject("办公网", "", ""); err != ErrProjectExists {
		t.Fatalf("重名应报 ErrProjectExists，实际 %v", err)
	}
	if _, err := db.CreateProject("  ", "", ""); err != ErrProjectName {
		t.Fatalf("空名应报 ErrProjectName，实际 %v", err)
	}

	task, err := db.CreateTaskIn(p.ID, "扫办公网", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if task.ProjectID != p.ID {
		t.Fatalf("任务应挂到项目 %d，实际 %d", p.ID, task.ProjectID)
	}
	if _, _, err := db.Record(task.ID, plugin.Result{Target: "10.0.0.5", Port: 80, Plugin: "webtitle",
		Kind: plugin.KindDiscovery, Severity: plugin.SeverityInfo, Title: "nginx"}); err != nil {
		t.Fatalf("记录失败: %v", err)
	}

	got, err := db.Project(p.ID)
	if err != nil {
		t.Fatalf("读项目失败: %v", err)
	}
	if got.Tasks != 1 || got.Findings != 1 || got.LastStatus != TaskPending {
		t.Fatalf("项目统计不对: %+v", got)
	}
	if list, err := db.TasksBy(p.ID, 10); err != nil || len(list) != 1 {
		t.Fatalf("按项目过滤任务失败: %v %d", err, len(list))
	}
	if list, err := db.TasksBy(-1, 10); err != nil || len(list) != 0 {
		t.Fatalf("未分组应为空: %v %d", err, len(list))
	}

	if err := db.DeleteProject(p.ID); err != nil {
		t.Fatalf("删项目失败: %v", err)
	}
	after, err := db.Task(task.ID)
	if err != nil {
		t.Fatalf("任务不应被删: %v", err)
	}
	if after.ProjectID != 0 {
		t.Fatalf("删项目后任务应退回未分组，实际 %d", after.ProjectID)
	}
	if n, _ := db.UnfiledTasks(); n != 1 {
		t.Fatalf("未分组任务数应为 1，实际 %d", n)
	}
}

// 计划扫描：到点判定、启停、下一次时间
func TestScheduleLifecycle(t *testing.T) {
	db := openTestDB(t)
	sc, err := db.CreateSchedule(Schedule{
		Name: "每日巡检", ProjectID: 0, Payload: `{"targets":"10.0.0.5"}`,
		IntervalSec: 3600, Enabled: true,
	})
	if err != nil {
		t.Fatalf("建计划失败: %v", err)
	}
	if sc.NextRunAt.IsZero() {
		t.Fatal("计划应自动排出下一次执行时间")
	}
	if due, _ := db.DueSchedules(time.Now()); len(due) != 0 {
		t.Fatalf("刚建的计划不应立即到期: %d", len(due))
	}
	// 手动把下一次时间拨到过去，模拟"到点了"
	past := sc.NextRunAt.Add(-2 * time.Hour)
	if err := db.TouchScheduleNext(sc.ID, past); err != nil {
		t.Fatalf("改下一次时间失败: %v", err)
	}
	due, err := db.DueSchedules(time.Now())
	if err != nil {
		t.Fatalf("读到点计划失败: %v", err)
	}
	if len(due) != 1 || due[0].ID != sc.ID {
		t.Fatalf("应读到 1 条到期计划: %+v", due)
	}

	if err := db.MarkScheduleRun(sc.ID, 42, past.Add(time.Hour), "已触发"); err != nil {
		t.Fatalf("记录执行失败: %v", err)
	}
	got, _ := db.Schedule(sc.ID)
	if got.Runs != 1 || got.LastTaskID != 42 || got.LastStatus != "已触发" {
		t.Fatalf("执行记录不对: %+v", got)
	}

	off, err := db.SetScheduleEnabled(sc.ID, false)
	if err != nil || off.Enabled || !off.NextRunAt.IsZero() {
		t.Fatalf("停用后不应有下一次时间: %v %+v", err, off)
	}
	if due, _ := db.DueSchedules(time.Now()); len(due) != 0 {
		t.Fatalf("停用的计划不应到期: %d", len(due))
	}

	if _, err := db.CreateSchedule(Schedule{Name: "坏节奏", IntervalSec: 5}); err != ErrScheduleInterval {
		t.Fatalf("过短间隔应报错，实际 %v", err)
	}
	if err := db.DeleteSchedule(sc.ID); err != nil {
		t.Fatalf("删计划失败: %v", err)
	}
	if _, err := db.Schedule(sc.ID); err == nil {
		t.Fatal("计划应已删除")
	}
}

// 老台账（没有 project_id 列）打开时应自动补列，老任务落到"未分组"
func TestOpenMigratesOldTasksTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open(driverName, "file:"+path)
	if err != nil {
		t.Fatalf("建老库失败: %v", err)
	}
	_, err = raw.Exec(`
CREATE TABLE tasks (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	name        TEXT    NOT NULL DEFAULT '',
	command     TEXT    NOT NULL DEFAULT '',
	targets     TEXT    NOT NULL DEFAULT '',
	mode        TEXT    NOT NULL DEFAULT '',
	status      TEXT    NOT NULL DEFAULT 'pending',
	error       TEXT    NOT NULL DEFAULT '',
	hosts       INTEGER NOT NULL DEFAULT 0,
	alive       INTEGER NOT NULL DEFAULT 0,
	ports       INTEGER NOT NULL DEFAULT 0,
	findings    INTEGER NOT NULL DEFAULT 0,
	log         TEXT    NOT NULL DEFAULT '',
	started_at  TEXT    NOT NULL DEFAULT '',
	finished_at TEXT    NOT NULL DEFAULT ''
);
INSERT INTO tasks(name,command,targets,mode,status,started_at) VALUES('老任务','lscan -h 10.0.0.5','10.0.0.5','info','done','2026-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatalf("建老表失败: %v", err)
	}
	_ = raw.Close()

	db, err := Open(path)
	if err != nil {
		t.Fatalf("打开老库应自动升级: %v", err)
	}
	defer db.Close()

	list, err := db.TasksBy(-1, 10)
	if err != nil {
		t.Fatalf("老任务应为未分组: %v", err)
	}
	if len(list) != 1 || list[0].ProjectID != 0 || list[0].Name != "老任务" {
		t.Fatalf("老任务读取不对: %+v", list)
	}
	if _, err := db.CreateProject("升级后项目", "", ""); err != nil {
		t.Fatalf("升级后应能建项目: %v", err)
	}
}
