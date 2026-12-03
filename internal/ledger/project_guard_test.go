package ledger

import (
	"path/filepath"
	"testing"
)

// 回归：foreign_keys=off 时 CreateTaskIn 过去不校验 project_id，
// 能写进指向不存在项目的任务（页面显示未分组，按项目过滤又能查出来）。
func TestCreateTaskRejectsMissingProject(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.CreateTaskIn(999999, "悬空", "lscan -h 10.0.0.1", "10.0.0.1", "info"); err == nil {
		t.Fatal("不存在的 project_id 应报错")
	}
	if _, err := db.CreateTaskIn(0, "未分组", "lscan -h 10.0.0.1", "10.0.0.1", "info"); err != nil {
		t.Fatalf("未分组任务不应受影响: %v", err)
	}
	p, err := db.CreateProject("项目", "", "10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateTaskIn(p.ID, "合法项目", "lscan -h 10.0.0.1", "10.0.0.1", "info"); err != nil {
		t.Fatalf("合法项目应能建任务: %v", err)
	}
}
