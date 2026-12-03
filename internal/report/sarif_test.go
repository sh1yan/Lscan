package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"Lscan/internal/plugin"
)

func TestBuildSARIF(t *testing.T) {
	recs := []plugin.Result{
		{Target: "10.0.0.5", Port: 80, Plugin: "poc", Title: "Git 配置泄露", Detail: "/.git/config 可读",
			Severity: plugin.SeverityHigh, Kind: plugin.KindVuln, Data: map[string]any{"url": "http://10.0.0.5/.git/config"}},
		{Target: "10.0.0.6", Port: 3306, Plugin: "mysql", Title: "MySQL 口令命中",
			Severity: plugin.SeverityCritical, Kind: plugin.KindAuth},
		{Target: "10.0.0.7", Port: 443, Plugin: "webtitle", Title: "WebTitle",
			Severity: plugin.SeverityInfo, Kind: plugin.KindDiscovery},
	}
	doc := BuildSARIF(recs, Meta{Version: "9.9.9"})
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("SARIF 文档结构不对: %+v", doc)
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Name != "Lscan" || run.Tool.Driver.Version != "9.9.9" {
		t.Fatalf("driver 信息不对: %+v", run.Tool.Driver)
	}
	if len(run.Results) != 3 {
		t.Fatalf("results=%d, want 3", len(run.Results))
	}
	// 级别映射
	levels := map[string]string{}
	for _, r := range run.Results {
		levels[r.RuleID] = r.Level
		if r.Message.Text == "" || len(r.Locations) != 1 {
			t.Fatalf("result 字段不全: %+v", r)
		}
		if r.PartialFingerprints["lscan/v1"] == "" {
			t.Fatalf("缺少指纹: %+v", r)
		}
		if loc := r.Locations[0].PhysicalLocation.ArtifactLocation.URI; loc == "" {
			t.Fatalf("缺少 location: %+v", r)
		}
	}
	if levels["poc/Git-配置泄露"] != "error" || levels["mysql/MySQL-口令命中"] != "error" || levels["webtitle/WebTitle"] != "note" {
		t.Fatalf("级别映射不对: %+v", levels)
	}
	if len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("rules=%d, want 3（按 ruleId 去重）", len(run.Tool.Driver.Rules))
	}
}

func TestWriteSARIF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	if err := WriteSARIF(path, []plugin.Result{{Target: "10.0.0.5", Port: 80, Plugin: "poc", Title: "x", Severity: plugin.SeverityMedium}}, Meta{Version: "1"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("输出不是合法 JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("version=%v", doc["version"])
	}
}
