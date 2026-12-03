package console

import (
	"fmt"
	"strings"
	"testing"

	"Lscan/internal/plugin"
)

// TestAssetsExportCSVNotTruncated 导出必须拿到全量，不能只拿列表查询的首页。
//
// 台账的 Assets/Findings 列表查询把 limit 钳在 500，导出过去直接传 Limit:5000
// 会被钳成 100 —— 导出文件 HTTP 200、文件名正常、只有前 100 行，用户无感。
// 这里造 150 条资产，要求 CSV 至少 150 行。
func TestAssetsExportCSVNotTruncated(t *testing.T) {
	srv, db := newTestServer(t)

	task, err := db.CreateTask("导出回归", "lscan -h 10.0.0.0/24", "10.0.0.0/24", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	const total = 150
	for i := 1; i <= total; i++ {
		if err := db.RecordAsset(task.ID, fmt.Sprintf("10.0.0.%d", i), 8000+i, "http", fmt.Sprintf("t%d", i)); err != nil {
			t.Fatalf("写资产失败: %v", err)
		}
	}

	rec, _ := do(t, srv, "GET", "/api/assets/export.csv", "")
	if rec.Code != 200 {
		t.Fatalf("导出失败: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	// BOM + 表头 + 150 行数据
	lines := strings.Count(body, "\r\n")
	if lines < total {
		t.Fatalf("导出只有 %d 行数据（应为 %d）：导出被 limit 钳制截断了", lines, total)
	}
	if !strings.Contains(body, "10.0.0.1,") || !strings.Contains(body, "10.0.0.150,") {
		t.Fatal("导出的首尾记录缺失，分页拼接不完整")
	}
}

// TestFindingsExportCSVNotTruncated 漏洞台账导出同样不能截断。
func TestFindingsExportCSVNotTruncated(t *testing.T) {
	srv, db := newTestServer(t)

	task, err := db.CreateTask("导出台账回归", "lscan -h 10.0.0.0/24", "10.0.0.0/24", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	const total = 120
	for i := 1; i <= total; i++ {
		if _, _, err := db.Record(task.ID, plugin.Result{
			Target:   fmt.Sprintf("10.0.1.%d", i),
			Port:     80,
			Plugin:   "webtitle",
			Title:    fmt.Sprintf("hit-%d", i),
			Severity: plugin.SeverityInfo,
		}); err != nil {
			t.Fatalf("写命中失败: %v", err)
		}
	}

	rec, _ := do(t, srv, "GET", "/api/findings/export.csv", "")
	if rec.Code != 200 {
		t.Fatalf("导出失败: %d %s", rec.Code, rec.Body.String())
	}
	if lines := strings.Count(rec.Body.String(), "\r\n"); lines < total {
		t.Fatalf("台账导出只有 %d 行数据（应为 %d）", lines, total)
	}
}
