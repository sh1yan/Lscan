package console

import (
	"strings"
	"testing"
	"time"

	"Lscan/internal/ledger"
)

// TestScheduleTaskNameFitsLimit 回归：计划名 + 项目名 + 时间戳拼出来的任务名
// 必须落在 maxNameRunes 内，否则 tasks.Start 会拒绝，计划永远触发不了。
func TestScheduleTaskNameFitsLimit(t *testing.T) {
	srv, db := newTestServer(t)
	proj, err := db.CreateProject("QA项目", "备注", "127.0.0.1")
	if err != nil {
		t.Fatalf("建项目失败: %v", err)
	}
	now := time.Date(2026, 12, 4, 15, 42, 0, 0, time.Local)
	suffix := " " + now.Format("01-02 15:04") // 12 字

	cases := []struct {
		label   string
		project int64
		name    string
	}{
		{"短名挂项目", proj.ID, "每日巡检"},
		{"不挂项目·48 字", 0, strings.Repeat("长", 48)},
		{"不挂项目·49 字", 0, strings.Repeat("长", 49)},
		{"不挂项目·60 字", 0, strings.Repeat("长", 60)},
		{"挂项目·43 字", proj.ID, strings.Repeat("长", 43)},
		{"挂项目·44 字", proj.ID, strings.Repeat("长", 44)},
		{"挂项目·60 字", proj.ID, strings.Repeat("长", 60)},
		{"超长项目名", proj.ID, strings.Repeat("长", 60)},
	}
	for _, c := range cases {
		sc := ledger.Schedule{ID: 1, Name: c.name, ProjectID: c.project}
		name := srv.scheduleTaskName(sc, now)
		if n := len([]rune(name)); n > maxNameRunes {
			t.Fatalf("%s：任务名 %d 字，超过上限 %d：%q", c.label, n, maxNameRunes, name)
		}
		if !strings.HasSuffix(name, suffix) {
			t.Fatalf("%s：任务名丢了时间戳后缀：%q", c.label, name)
		}
		if name == "" {
			t.Fatalf("%s：任务名为空", c.label)
		}
	}
}

// TestScheduleTaskNameKeepsNameWhenProjectLong 极端情况（60 字项目名）下，
// 优先保住计划名，而不是把计划名整段裁掉。
func TestScheduleTaskNameKeepsNameWhenProjectLong(t *testing.T) {
	srv, db := newTestServer(t)
	long := strings.Repeat("项", 60)
	proj, err := db.CreateProject(long, "", "127.0.0.1")
	if err != nil {
		t.Fatalf("建项目失败: %v", err)
	}
	now := time.Date(2026, 12, 4, 15, 42, 0, 0, time.Local)
	name := srv.scheduleTaskName(ledger.Schedule{ID: 1, Name: "巡检", ProjectID: proj.ID}, now)
	if !strings.Contains(name, "巡检") {
		t.Fatalf("长项目名下计划名被吞掉：%q", name)
	}
	if n := len([]rune(name)); n > maxNameRunes {
		t.Fatalf("任务名 %d 字，超过上限 %d：%q", n, maxNameRunes, name)
	}
}
