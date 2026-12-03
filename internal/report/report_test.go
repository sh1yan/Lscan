package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"Lscan/internal/plugin"
)

func testMeta() Meta {
	start := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	return Meta{
		Version:   "v1.2.3",
		Command:   "lscan -i 10.0.0.0/24 -m all",
		Mode:      "attack",
		StartedAt: start,
		EndedAt:   start.Add(90 * time.Second),
		Hosts:     12,
		Ports:     345,
		Extra:     map[string]string{"open_ports": "37", "alive_hosts": "9"},
	}
}

func sampleResults() []plugin.Result {
	ts := time.Date(2026, 3, 1, 10, 1, 0, 0, time.UTC)
	return []plugin.Result{
		{Target: "10.0.0.9", Port: 80, Plugin: "http-title", Kind: plugin.KindDiscovery,
			Severity: plugin.SeverityInfo, Title: "web 指纹", Detail: "nginx/1.24", Time: ts,
			Data: map[string]any{"server": "nginx", "title": "Welcome"}},
		{Target: "10.0.0.2", Port: 445, Plugin: "smb", Kind: plugin.KindVuln,
			Severity: plugin.SeverityCritical, Title: "MS17-010", Detail: "可远程执行代码", Time: ts,
			Data: map[string]any{"b": 2, "a": 1}},
		{Target: "10.0.0.5", Port: 6379, Plugin: "redis", Kind: plugin.KindAuth,
			Severity: plugin.SeverityLow, Title: "未授权访问", Detail: "redis 无密码", Time: ts},
		{Target: "10.0.0.3", Port: 22, Plugin: "ssh", Kind: plugin.KindAuth,
			Severity: plugin.SeverityHigh, Title: "弱口令", Detail: "root/123456", Time: ts},
		{Target: "10.0.0.4", Port: 8080, Plugin: "tomcat", Kind: plugin.KindVuln,
			Severity: plugin.SeverityMedium, Title: "后台弱口令", Detail: "manager/admin", Time: ts},
	}
}

func titles(recs []plugin.Result) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.Title)
	}
	return out
}

func TestSeverityWeight(t *testing.T) {
	cases := map[plugin.Severity]int{
		plugin.SeverityCritical:  5,
		plugin.SeverityHigh:      4,
		plugin.SeverityMedium:    3,
		plugin.SeverityLow:       2,
		plugin.SeverityInfo:      1,
		plugin.Severity("bogus"): 0,
		plugin.Severity(""):      0,
	}
	for s, want := range cases {
		if got := SeverityWeight(s); got != want {
			t.Fatalf("SeverityWeight(%q) = %d, want %d", s, got, want)
		}
	}
}

func TestBuildSummary(t *testing.T) {
	s := BuildSummary(sampleResults())
	want := Summary{Total: 5, Critical: 1, High: 1, Medium: 1, Low: 1, Info: 1}
	if s != want {
		t.Fatalf("BuildSummary = %+v, want %+v", s, want)
	}
	if empty := BuildSummary(nil); empty != (Summary{}) {
		t.Fatalf("空输入应得零值 Summary，实得 %+v", empty)
	}
}

// HTML 必须转义标签，且不能出现原生 <script>。
func TestWriteHTMLEscapes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "escape.html")
	recs := []plugin.Result{{
		Target:   "10.0.0.7",
		Port:     80,
		Plugin:   "xss-probe",
		Kind:     plugin.KindVuln,
		Severity: plugin.SeverityHigh,
		Title:    `<script>alert(1)</script>`,
		Detail:   `<img src=x onerror=alert(2)>`,
		Time:     time.Now(),
		Data:     map[string]any{"payload": `<script>alert(3)</script>`},
	}}
	if err := WriteHTML(path, recs, testMeta()); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取报告: %v", err)
	}
	html := string(b)
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("标题未被转义，输出片段:\n%s", snippet(html))
	}
	lower := strings.ToLower(html)
	if strings.Contains(lower, "<script") {
		t.Fatalf("输出中出现了原生 script 标签:\n%s", snippet(html))
	}
	if !strings.Contains(html, "&lt;img src=x onerror=alert(2)&gt;") {
		t.Fatalf("详情未被完整转义:\n%s", snippet(html))
	}
}

func TestWriteHTMLSeverityOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "order.html")
	recs := sampleResults()
	before := titles(recs)

	if err := WriteHTML(path, recs, testMeta()); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	if after := titles(recs); strings.Join(after, "|") != strings.Join(before, "|") {
		t.Fatalf("入参切片顺序被修改: before=%v after=%v", before, after)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取报告: %v", err)
	}
	html := string(b)

	want := []string{"MS17-010", "弱口令", "后台弱口令", "未授权访问", "web 指纹"}
	last := -1
	for _, title := range want {
		idx := strings.Index(html, title)
		if idx < 0 {
			t.Fatalf("报告中缺少 %q", title)
		}
		if idx <= last {
			t.Fatalf("排序错误：%q 出现在错误位置", title)
		}
		last = idx
	}

	// 卡片顺序与统计正确。
	if !strings.Contains(html, ">5<") {
		t.Fatalf("缺少总数卡片 5:\n%s", snippet(html))
	}
	// data 键稳定排序且被渲染：a 在 b 之前。
	ai, bi := strings.Index(html, "<dt>a</dt>"), strings.Index(html, "<dt>b</dt>")
	if ai < 0 || bi < 0 || ai > bi {
		t.Fatalf("data 键未按字典序渲染 (a=%d b=%d):\n%s", ai, bi, snippet(html))
	}
}

func TestWriteHTMLEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.html")
	if err := WriteHTML(path, nil, testMeta()); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取报告: %v", err)
	}
	html := string(b)
	if !strings.Contains(html, "无命中") {
		t.Fatalf("空结果缺少无命中提示:\n%s", snippet(html))
	}
	if strings.Contains(html, "<table>") {
		t.Fatalf("空结果不应渲染结果表:\n%s", snippet(html))
	}
}

func TestWriteJSONRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")
	recs := sampleResults()
	before := titles(recs)
	if err := WriteJSON(path, recs, testMeta()); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if after := titles(recs); strings.Join(after, "|") != strings.Join(before, "|") {
		t.Fatalf("入参切片顺序被修改: before=%v after=%v", before, after)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 JSON: %v", err)
	}

	var doc struct {
		Meta struct {
			Version   string            `json:"version"`
			Command   string            `json:"command"`
			Mode      string            `json:"mode"`
			StartedAt string            `json:"started_at"`
			EndedAt   string            `json:"ended_at"`
			Hosts     int               `json:"hosts"`
			Ports     int               `json:"ports"`
			Extra     map[string]string `json:"extra"`
		} `json:"meta"`
		Summary Summary `json:"summary"`
		Results []struct {
			Target   string          `json:"target"`
			Port     int             `json:"port"`
			Plugin   string          `json:"plugin"`
			Kind     plugin.Kind     `json:"kind"`
			Severity plugin.Severity `json:"severity"`
			Title    string          `json:"title"`
			Detail   string          `json:"detail"`
			Time     string          `json:"time"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("JSON 反序列化失败: %v\n%s", err, snippet(string(b)))
	}
	if doc.Meta.Version != "v1.2.3" || doc.Meta.Hosts != 12 || doc.Meta.Ports != 345 {
		t.Fatalf("meta 不正确: %+v", doc.Meta)
	}
	if doc.Meta.Extra["open_ports"] != "37" {
		t.Fatalf("meta.extra 丢失: %+v", doc.Meta.Extra)
	}
	if _, err := time.Parse(time.RFC3339, doc.Meta.StartedAt); err != nil {
		t.Fatalf("meta.started_at 不是 RFC3339: %q", doc.Meta.StartedAt)
	}
	want := Summary{Total: 5, Critical: 1, High: 1, Medium: 1, Low: 1, Info: 1}
	if doc.Summary != want {
		t.Fatalf("summary = %+v, want %+v", doc.Summary, want)
	}
	if len(doc.Results) != 5 {
		t.Fatalf("results 条数 = %d, want 5", len(doc.Results))
	}
	if doc.Results[0].Severity != plugin.SeverityCritical || doc.Results[4].Severity != plugin.SeverityInfo {
		t.Fatalf("results 未按级别降序: first=%v last=%v",
			doc.Results[0].Severity, doc.Results[4].Severity)
	}
	for _, r := range doc.Results {
		if _, err := time.Parse(time.RFC3339, r.Time); err != nil {
			t.Fatalf("results.time 不是 RFC3339: %q", r.Time)
		}
	}
	if !bytes.Contains(b, []byte(`"critical"`)) {
		t.Fatalf("JSON 未包含 critical 结果:\n%s", snippet(string(b)))
	}
}

func TestWriteJSONEmptyResultsIsArray(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.json")
	if err := WriteJSON(path, nil, Meta{}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取 JSON: %v", err)
	}
	if !bytes.Contains(b, []byte(`"results": []`)) {
		t.Fatalf("空结果应序列化为 []，实得:\n%s", string(b))
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err != nil {
		t.Fatalf("JSON 非法: %v", err)
	}
	for _, k := range []string{"meta", "summary", "results"} {
		if _, ok := probe[k]; !ok {
			t.Fatalf("缺少顶层字段 %q", k)
		}
	}
}

// 路径为 "-" 时必须写到 stdout。
func TestWriteToStdout(t *testing.T) {
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	var buf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf.ReadFrom(r)
	}()

	err = WriteHTML("-", sampleResults(), testMeta())
	if err == nil {
		err = WriteJSON("-", sampleResults(), testMeta())
	}
	w.Close()
	os.Stdout = orig
	wg.Wait()

	if err != nil {
		t.Fatalf("写到 stdout 失败: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Lscan 扫描报告") {
		t.Fatalf("stdout 缺少 HTML 报告内容")
	}
	if !strings.Contains(out, `"summary"`) {
		t.Fatalf("stdout 缺少 JSON 报告内容")
	}
}

func TestWriteCreatesParentDir(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "a", "b", "c", "report.html")
	if err := WriteHTML(path, sampleResults(), testMeta()); err != nil {
		t.Fatalf("WriteHTML 未自动创建目录: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Fatalf("报告文件不存在或为空: %v", err)
	}

	jpath := filepath.Join(base, "x", "y", "report.json")
	if err := WriteJSON(jpath, nil, testMeta()); err != nil {
		t.Fatalf("WriteJSON 未自动创建目录: %v", err)
	}
	if _, err := os.Stat(jpath); err != nil {
		t.Fatalf("JSON 文件不存在: %v", err)
	}
}

// TestTruncateDataValue 校验单值截断上限 300 字符。
func TestTruncateDataValue(t *testing.T) {
	long := strings.Repeat("啊", 400)
	got := formatDataValue(long)
	if n := len([]rune(got)); n != maxValueLen+1 {
		t.Fatalf("截断后长度 = %d rune, want %d", n, maxValueLen+1)
	}
	if short := formatDataValue("ok"); short != "ok" {
		t.Fatalf("短值不应被改动: %q", short)
	}
	if nested := formatDataValue(map[string]any{"k": []int{1, 2}}); nested != `{"k":[1,2]}` {
		t.Fatalf("嵌套值序列化异常: %q", nested)
	}
}

func snippet(s string) string {
	const limit = 600
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "...(截断)"
}
