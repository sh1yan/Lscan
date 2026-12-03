package ledger

import (
	"path/filepath"
	"testing"
	"time"

	"Lscan/internal/plugin"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "lscan-test.db"))
	if err != nil {
		t.Fatalf("打开台账失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func sampleResult(target, pluginName, title, sev string) plugin.Result {
	return plugin.Result{
		Target:   target,
		Port:     80,
		Plugin:   pluginName,
		Kind:     plugin.KindVuln,
		Severity: plugin.Severity(sev),
		Title:    title,
		Detail:   "证据: GET / -> 200",
		Data:     map[string]any{"request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK"},
		Time:     time.Now(),
	}
}

func TestRecordDedupesByIdentity(t *testing.T) {
	db := openTestDB(t)

	task1, err := db.CreateTask("一次扫描", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	task2, err := db.CreateTask("二次扫描", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}

	r := sampleResult("10.0.0.5", "poc", "Git 配置泄露", "high")
	fid1, isNew, err := db.Record(task1.ID, r)
	if err != nil || !isNew {
		t.Fatalf("首次写入应新增: fid=%d new=%v err=%v", fid1, isNew, err)
	}
	// 同一个身份（target/port/plugin/title）第二次出现：不新增台账行，只 +1 次出现
	r.Detail = "证据变了：这次状态码 403"
	fid2, isNew, err := db.Record(task2.ID, r)
	if err != nil || isNew {
		t.Fatalf("重复写入不应新增: fid=%d new=%v err=%v", fid2, isNew, err)
	}
	if fid1 != fid2 {
		t.Fatalf("身份应复用同一行: %d != %d", fid1, fid2)
	}

	occ, err := db.Occurrences(task2.ID)
	if err != nil || len(occ) != 1 {
		t.Fatalf("第二次扫描应有 1 条出现记录: %v %d", err, len(occ))
	}
	if occ[0].Data["request"] == "" {
		t.Fatalf("出现记录应保留证据 data")
	}
	if occ[0].Result.Title != "Git 配置泄露" {
		t.Fatalf("出现记录应保留完整 Result，实际 %+v", occ[0].Result)
	}

	f, _, err := db.Finding(fid1)
	if err != nil {
		t.Fatalf("读台账失败: %v", err)
	}
	if f.Hits != 2 {
		t.Fatalf("hits 应为 2，实际 %d", f.Hits)
	}
	if f.LastTaskID != task2.ID || f.FirstTaskID != task1.ID {
		t.Fatalf("首末任务 ID 不对: first=%d last=%d", f.FirstTaskID, f.LastTaskID)
	}
	if f.Status != StatusPending {
		t.Fatalf("新命中默认应为待确认，实际 %s", f.Status)
	}
	if f.Detail != "证据变了：这次状态码 403" {
		t.Fatalf("detail 应更新为最近一次，实际 %q", f.Detail)
	}
}

func TestStatusFlowAndFilter(t *testing.T) {
	db := openTestDB(t)
	task, err := db.CreateTask("t", "lscan -h 10.0.0.6", "10.0.0.6", "attack")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	fid, _, err := db.Record(task.ID, sampleResult("10.0.0.6", "ssh", "SSH 弱口令", "critical"))
	if err != nil {
		t.Fatalf("写台账失败: %v", err)
	}
	if _, _, err := db.Record(task.ID, sampleResult("10.0.0.7", "redis", "Redis 未授权", "high")); err != nil {
		t.Fatalf("写台账失败: %v", err)
	}

	if err := db.SetStatus(fid, StatusFixed, "已打补丁"); err != nil {
		t.Fatalf("改状态失败: %v", err)
	}
	if err := db.SetStatus(fid, "bogus", ""); err == nil {
		t.Fatal("非法状态应报错")
	}

	list, total, err := db.Findings(Filter{Statuses: []string{StatusFixed}})
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("按状态过滤失败: total=%d len=%d err=%v", total, len(list), err)
	}
	if list[0].Note != "已打补丁" {
		t.Fatalf("备注未保存: %q", list[0].Note)
	}

	list, total, err = db.Findings(Filter{Severities: []string{"high"}})
	if err != nil || total != 1 || list[0].Plugin != "redis" {
		t.Fatalf("按级别过滤失败: %v", err)
	}

	_, total, err = db.Findings(Filter{Query: "redis"})
	if err != nil || total != 1 {
		t.Fatalf("关键字过滤失败: total=%d err=%v", total, err)
	}

	// 任务维度：两次写入都算任务 1 的命中
	list, err = db.TaskFindings(task.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("任务命中应为 2 条: len=%d err=%v", len(list), err)
	}
}

func TestStatsAndCloseStale(t *testing.T) {
	db := openTestDB(t)
	task, err := db.CreateTask("t", "lscan -h 10.0.0.9", "10.0.0.9", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if err := db.StartTask(task.ID); err != nil {
		t.Fatalf("置运行中失败: %v", err)
	}
	if _, _, err := db.Record(task.ID, sampleResult("10.0.0.9", "poc", "Swagger 暴露", "medium")); err != nil {
		t.Fatalf("写台账失败: %v", err)
	}

	st, err := db.Stats()
	if err != nil {
		t.Fatalf("统计失败: %v", err)
	}
	if st.Tasks != 1 || st.Findings != 1 || st.Occurrences != 1 || st.Running != 1 {
		t.Fatalf("统计不对: %+v", st)
	}
	if st.BySeverity["medium"] != 1 || st.ByStatus[StatusPending] != 1 {
		t.Fatalf("分布不对: %+v %+v", st.BySeverity, st.ByStatus)
	}
	if len(st.ByPlugin) != 1 || st.ByPlugin[0].Name != "poc" {
		t.Fatalf("插件分布不对: %+v", st.ByPlugin)
	}

	// 模拟进程重启：遗留的 running 任务被收尾
	n, err := db.CloseStale("重启清理")
	if err != nil || n != 1 {
		t.Fatalf("清理遗留任务失败: n=%d err=%v", n, err)
	}
	got, err := db.Task(task.ID)
	if err != nil {
		t.Fatalf("读任务失败: %v", err)
	}
	if got.Status != TaskStopped || got.Error != "重启清理" {
		t.Fatalf("遗留任务状态不对: %+v", got)
	}
	if got.FinishedAt.IsZero() {
		t.Fatal("收尾任务应有结束时间")
	}
}

func TestTaskLifecycle(t *testing.T) {
	db := openTestDB(t)
	task, err := db.CreateTask("生命周期", "lscan -h 1.2.3.4", "1.2.3.4", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if task.Status != TaskPending {
		t.Fatalf("新任务应为 pending: %s", task.Status)
	}
	if err := db.UpdateProgress(task.ID, 4, 3, 12, 2); err != nil {
		t.Fatalf("更新进度失败: %v", err)
	}
	if err := db.FinishTask(task.ID, TaskDone, "", 4, 3, 12, 2); err != nil {
		t.Fatalf("收尾失败: %v", err)
	}
	got, err := db.Task(task.ID)
	if err != nil {
		t.Fatalf("读任务失败: %v", err)
	}
	if got.Status != TaskDone || got.Hosts != 4 || got.Ports != 12 || got.Findings != 2 {
		t.Fatalf("任务字段不对: %+v", got)
	}
	if got.Duration() <= 0 {
		t.Fatal("耗时应大于 0")
	}
	if err := db.SaveTaskLog(task.ID, "line1\nline2"); err != nil {
		t.Fatalf("保存日志失败: %v", err)
	}
	got, err = db.Task(task.ID)
	if err != nil {
		t.Fatalf("读任务失败: %v", err)
	}
	if got.Log != "line1\nline2" {
		t.Fatalf("日志未保存: %q", got.Log)
	}
	list, err := db.Tasks(10)
	if err != nil || len(list) != 1 {
		t.Fatalf("任务列表不对: %v %d", err, len(list))
	}
}
