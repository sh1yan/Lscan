package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"Lscan/internal/plugin"
)

// 回归：?size=600 时后端把 limit 钳到 100，offset 却按 600 步进，
// 第 2 页开始永远为空（中间 500 条被静默丢掉）。
func TestFindingsPageSizeClamped(t *testing.T) {
	srv, db := newTestServer(t)
	task, err := db.CreateTask("分页回归", "lscan -h 10.1.0.0/24", "10.1.0.0/24", "info")
	if err != nil {
		t.Fatal(err)
	}
	const total = 700
	for i := 0; i < total; i++ {
		if _, _, err := db.Record(task.ID, plugin.Result{
			Target:   fmt.Sprintf("10.1.%d.%d", i/250, i%250),
			Port:     80,
			Plugin:   "webtitle",
			Title:    fmt.Sprintf("hit-%d", i),
			Severity: plugin.SeverityInfo,
		}); err != nil {
			t.Fatal(err)
		}
	}

	page := func(p int) (n int, size int) {
		rec, _ := do(t, srv, "GET", fmt.Sprintf("/api/findings?size=600&page=%d", p), "")
		var payload struct {
			Items []json.RawMessage `json:"items"`
			Size  int               `json:"size"`
			Total int               `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("响应不是 JSON: %v", err)
		}
		if payload.Total != total {
			t.Fatalf("total=%d, want %d", payload.Total, total)
		}
		return len(payload.Items), payload.Size
	}

	if n, size := page(0); n != 500 || size != 500 {
		t.Fatalf("第 0 页 items=%d size=%d, want 500/500（size 应夹到 500）", n, size)
	}
	if n, _ := page(1); n != total-500 {
		t.Fatalf("第 1 页 items=%d, want %d（offset 必须按夹后的 size 计算）", n, total-500)
	}
}

// 漏洞库分页：与其它列表接口一样从 0 开始，page=0/1/2 各自返回不同条目。
func TestPocsPageBaseZero(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		src := fmt.Sprintf(`id: page-test-%d
info:
  name: page-test-%d
  severity: info
rules:
  r0:
    request:
      method: GET
      path: /p%d
    expression: response.status == 200
expression: r0()`, i, i, i)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("p%d.yaml", i)), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srv, _ := newTestServerWithPocs(t, dir)
	seen := map[string]bool{}
	for page := 0; page < 3; page++ {
		_, list := do(t, srv, http.MethodGet, fmt.Sprintf("/api/pocs?size=1&page=%d", page), "")
		items, _ := list["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("page=%d 返回 %d 条，期望 1 条", page, len(items))
		}
		id := fmt.Sprint(items[0].(map[string]any)["id"])
		if id == "" || strings.HasPrefix(id, "<nil>") {
			t.Fatalf("page=%d 的条目没有 id", page)
		}
		if seen[id] {
			t.Fatalf("page=%d 返回了重复条目 %s（页码基准没生效）", page, id)
		}
		seen[id] = true
	}
}

// 回归：/api/occurrences 的 size 之前没有夹取，而 ledger 侧把 >500 归成 50，
// 于是 ?size=600&page=1 会跳过 600 条却只回 50 行——中间整段静默丢失。
func TestOccurrencesPageSizeClamped(t *testing.T) {
	srv, db := newTestServer(t)
	task, err := db.CreateTask("命中分页回归", "lscan -h 10.2.0.0/24", "10.2.0.0/24", "info")
	if err != nil {
		t.Fatal(err)
	}
	const total = 700
	for i := 0; i < total; i++ {
		if _, _, err := db.Record(task.ID, plugin.Result{
			Target:   fmt.Sprintf("10.2.%d.%d", i/250, i%250),
			Port:     80,
			Plugin:   "webtitle",
			Title:    fmt.Sprintf("occ-%d", i),
			Detail:   fmt.Sprintf("detail-%d", i),
			Severity: plugin.SeverityInfo,
		}); err != nil {
			t.Fatal(err)
		}
	}

	page := func(p int) (n int) {
		rec, _ := do(t, srv, "GET", fmt.Sprintf("/api/occurrences?size=600&page=%d", p), "")
		var payload struct {
			Items []json.RawMessage `json:"items"`
			Total int               `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("响应不是 JSON: %v", err)
		}
		if payload.Total != total {
			t.Fatalf("total=%d, want %d", payload.Total, total)
		}
		return len(payload.Items)
	}

	if n := page(0); n != 500 {
		t.Fatalf("第 0 页返回 %d 条，期望夹取到 500", n)
	}
	if n := page(1); n != 200 {
		t.Fatalf("第 1 页返回 %d 条，期望 200（700-500）", n)
	}
}
