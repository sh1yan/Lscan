package ledger

import (
	"path/filepath"
	"testing"
)

// 控制台的进度 ticker 可能晚于收尾：状态已 done 之后，UpdateProgress 必须无效。
func TestUpdateProgressIgnoredAfterFinish(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("t", "lscan", "10.0.0.1", "info")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.StartTask(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateProgress(task.ID, 5, 5, 5, 5); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishTask(task.ID, TaskDone, "", 10, 10, 20, 3); err != nil {
		t.Fatal(err)
	}
	// 晚到的旧进度：不应覆盖收尾值
	if err := d.UpdateProgress(task.ID, 4, 4, 4, 4); err != nil {
		t.Fatal(err)
	}
	got, err := d.Task(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hosts != 10 || got.Alive != 10 || got.Ports != 20 || got.Findings != 3 {
		t.Fatalf("收尾值被晚到的进度覆盖: hosts=%d alive=%d ports=%d findings=%d",
			got.Hosts, got.Alive, got.Ports, got.Findings)
	}
	if got.Status != TaskDone {
		t.Fatalf("状态被改动: %s", got.Status)
	}
}
