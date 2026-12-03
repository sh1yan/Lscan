// Package report 生成自包含的扫描报告产物（HTML / JSON），只依赖标准库。
//
// 设计要点：
//   - HTML 单文件、完全离线可开：CSS 全部内联，不引用 CDN / 字体 / 外部 JS，不使用 JS。
//   - 全部经 html/template 渲染，自动转义，不拼字符串。
//   - 结果排序稳定：权重降序，同权重按 Target、Plugin、Title 字典序；
//     排序在副本上进行，不修改调用方切片。
//   - 路径为 "-" 时写标准输出，便于 `> report.html` 之类管道用法。
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"Lscan/internal/plugin"
)

// maxValueLen 单个 data 值的最大展示字符数（按 rune 计）。
const maxValueLen = 300

// Meta 报告元信息
type Meta struct {
	Version   string
	Command   string
	Mode      string
	StartedAt time.Time
	EndedAt   time.Time
	Hosts     int
	Ports     int
	Extra     map[string]string // 任意附加统计（如 "open_ports":"37"）
}

// Summary 按级别统计
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// SeverityWeight 返回严重级别的排序权重：critical=5 high=4 medium=3 low=2 info=1 其它=0。
func SeverityWeight(s plugin.Severity) int {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case string(plugin.SeverityCritical), "crit":
		return 5
	case string(plugin.SeverityHigh):
		return 4
	case string(plugin.SeverityMedium):
		return 3
	case string(plugin.SeverityLow):
		return 2
	case string(plugin.SeverityInfo):
		return 1
	default:
		return 0
	}
}

// BuildSummary 统计各级别命中数，Total 为所有结果条数（含未知级别）。
func BuildSummary(recs []plugin.Result) Summary {
	var s Summary
	for _, r := range recs {
		s.Total++
		switch SeverityWeight(r.Severity) {
		case 5:
			s.Critical++
		case 4:
			s.High++
		case 3:
			s.Medium++
		case 2:
			s.Low++
		case 1:
			s.Info++
		}
	}
	return s
}

// sortedResults 返回排序后的副本，绝不改动入参顺序。
func sortedResults(recs []plugin.Result) []plugin.Result {
	out := make([]plugin.Result, len(recs))
	copy(out, recs)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		wa, wb := SeverityWeight(a.Severity), SeverityWeight(b.Severity)
		if wa != wb {
			return wa > wb
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.Plugin != b.Plugin {
			return a.Plugin < b.Plugin
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return false
	})
	return out
}

// ---------------------------------------------------------------- HTML 视图模型

type kv struct {
	Key   string
	Value string
}

type htmlRow struct {
	Index     int
	Severity  string // 展示用级别文案
	SeverityC string // CSS class 后缀：crit/high/med/low/info/unknown
	Target    string
	Plugin    string
	Title     string
	Detail    string
	Data      []kv
}

type htmlView struct {
	Title     string
	Version   string
	Command   string
	Mode      string
	StartedAt string
	EndedAt   string
	Duration  string
	Hosts     int
	Ports     int
	Extra     []kv
	Summary   Summary
	Cards     []summaryCard
	Rows      []htmlRow
	Generated string
}

type summaryCard struct {
	Label     string
	Count     int
	Class     string
	Highlight bool
}

var severityMeta = map[int]struct {
	Label string
	Class string
}{
	5: {"严重", "crit"},
	4: {"高危", "high"},
	3: {"中危", "med"},
	2: {"低危", "low"},
	1: {"信息", "info"},
	0: {"未知", "unknown"},
}

func severityDisplay(s plugin.Severity) (label, class string) {
	w := SeverityWeight(s)
	m := severityMeta[w]
	label = m.Label
	class = m.Class
	if w == 0 {
		// 未知级别保留原始值，便于排查插件问题。
		raw := strings.TrimSpace(string(s))
		if raw == "" {
			raw = "未知"
		}
		label = raw
	}
	return label, class
}

// formatJSONTime 空时间输出 "-"，其余 RFC3339。
func formatJSONTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}

// truncateRunes 按字符截断，超长时追加省略号。
func truncateRunes(s string) string {
	if utf8.RuneCountInString(s) <= maxValueLen {
		return s
	}
	rs := []rune(s)
	return string(rs[:maxValueLen]) + "…"
}

// formatDataValue 稳定地把任意值转成展示字符串。
func formatDataValue(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return truncateRunes(t)
	case []byte:
		return truncateRunes(string(t))
	case time.Time:
		return truncateRunes(t.Format(time.RFC3339))
	}
	if b, err := json.Marshal(v); err == nil {
		return truncateRunes(string(b))
	}
	return truncateRunes(fmt.Sprint(v))
}

// dataKV 把 map 展平成按键字典序的切片。
func dataKV(data map[string]any) []kv {
	if len(data) == 0 {
		return nil
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]kv, 0, len(keys))
	for _, k := range keys {
		out = append(out, kv{Key: k, Value: formatDataValue(data[k])})
	}
	return out
}

func stringKV(m map[string]string) []kv {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]kv, 0, len(keys))
	for _, k := range keys {
		out = append(out, kv{Key: k, Value: m[k]})
	}
	return out
}

func buildHTMLView(recs []plugin.Result, meta Meta) htmlView {
	ord := sortedResults(recs)
	sum := BuildSummary(ord)

	v := htmlView{
		Title:     "Lscan 扫描报告",
		Version:   meta.Version,
		Command:   meta.Command,
		Mode:      meta.Mode,
		StartedAt: formatJSONTime(meta.StartedAt),
		EndedAt:   formatJSONTime(meta.EndedAt),
		Hosts:     meta.Hosts,
		Ports:     meta.Ports,
		Extra:     stringKV(meta.Extra),
		Summary:   sum,
		Generated: time.Now().Format(time.RFC3339),
	}
	if !meta.StartedAt.IsZero() && !meta.EndedAt.IsZero() {
		v.Duration = formatDuration(meta.EndedAt.Sub(meta.StartedAt))
	} else {
		v.Duration = "-"
	}

	v.Cards = []summaryCard{
		{Label: "总数", Count: sum.Total, Class: "total", Highlight: true},
		{Label: "严重", Count: sum.Critical, Class: "crit"},
		{Label: "高危", Count: sum.High, Class: "high"},
		{Label: "中危", Count: sum.Medium, Class: "med"},
		{Label: "低危", Count: sum.Low, Class: "low"},
		{Label: "信息", Count: sum.Info, Class: "info"},
	}

	for i, r := range ord {
		label, class := severityDisplay(r.Severity)
		v.Rows = append(v.Rows, htmlRow{
			Index:     i + 1,
			Severity:  label,
			SeverityC: class,
			Target:    r.Target,
			Plugin:    r.Plugin,
			Title:     r.Title,
			Detail:    r.Detail,
			Data:      dataKV(r.Data),
		})
	}
	return v
}

func formatDuration(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return d.Round(time.Millisecond).String()
}

// ---------------------------------------------------------------- 模板

var htmlTpl = template.Must(template.New("report").Parse(htmlTemplate))

const htmlTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{
  --bg:#f5f6f8; --panel:#ffffff; --border:#e3e6eb; --text:#1f2933; --muted:#697386;
  --crit:#b91c1c; --high:#e8590c; --med:#b7791f; --low:#2563eb; --info:#6b7280;
}
*{box-sizing:border-box}
body{margin:0;padding:24px 20px 48px;background:var(--bg);color:var(--text);
  font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif}
h1{margin:0 0 4px;font-size:22px;font-weight:650;letter-spacing:.2px}
.sub{color:var(--muted);font-size:12px}
header{margin:0 auto 18px;max-width:1280px}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;
  border:1px solid currentColor}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:8px 18px;
  margin:14px 0 0;padding:14px 16px;background:var(--panel);border:1px solid var(--border);border-radius:10px}
.kv div{min-width:0}
.kv dt{color:var(--muted);font-size:12px}
.kv dd{margin:1px 0 0;word-break:break-all;font-variant-numeric:tabular-nums}
.kv code{font-size:12px;background:#f0f2f5;padding:1px 5px;border-radius:4px;word-break:break-all}
section{max-width:1280px;margin:0 auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:16px 0}
.card{background:var(--panel);border:1px solid var(--border);border-left-width:4px;border-radius:10px;
  padding:10px 14px}
.card .n{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1.2}
.card .l{font-size:12px;color:var(--muted)}
.card.total{border-left-color:#334155}
.card.crit{border-left-color:var(--crit)} .card.crit .n{color:var(--crit)}
.card.high{border-left-color:var(--high)} .card.high .n{color:var(--high)}
.card.med{border-left-color:var(--med)} .card.med .n{color:var(--med)}
.card.low{border-left-color:var(--low)} .card.low .n{color:var(--low)}
.card.info{border-left-color:var(--info)} .card.info .n{color:var(--info)}
details.results{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:0}
details.results>summary{cursor:pointer;padding:12px 16px;font-weight:600;border-bottom:1px solid var(--border)}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{position:sticky;top:0;background:#fafbfc;text-align:left;white-space:nowrap;
  padding:8px 10px;border-bottom:1px solid var(--border);color:var(--muted);font-weight:600;font-size:12px}
tbody td{padding:8px 10px;border-bottom:1px solid #f0f2f5;vertical-align:top}
tbody tr:last-child td{border-bottom:0}
td.idx{color:var(--muted);font-variant-numeric:tabular-nums;text-align:right;width:48px}
td.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;word-break:break-all}
td.detail{max-width:420px;white-space:pre-wrap;word-break:break-word}
.sev{display:inline-block;padding:0 8px;border-radius:10px;font-size:12px;font-weight:600;
  color:#fff;white-space:nowrap}
.sev.crit{background:var(--crit)} .sev.high{background:var(--high)} .sev.med{background:var(--med)}
.sev.low{background:var(--low)} .sev.info{background:var(--info)} .sev.unknown{background:#4b5563}
td.data details>summary{cursor:pointer;color:var(--muted);font-size:12px}
td.data dl{margin:6px 0 0;padding:8px 10px;background:#fafbfc;border:1px solid var(--border);border-radius:8px}
td.data dt{color:var(--muted);font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
td.data dd{margin:0 0 6px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:12px;white-space:pre-wrap;word-break:break-all}
td.data dd:last-child{margin-bottom:0}
.empty{background:var(--panel);border:1px dashed var(--border);border-radius:10px;
  padding:28px 16px;text-align:center;color:var(--muted)}
footer{max-width:1280px;margin:22px auto 0;color:var(--muted);font-size:12px}
</style>
</head>
<body>
<header>
  <h1>{{.Title}} <span class="badge">离线自包含</span></h1>
  <div class="sub">由 Lscan 自动生成，报告包含扫描元信息、级别统计与命中详情。</div>
  <dl class="kv">
    <div><dt>版本</dt><dd>{{if .Version}}{{.Version}}{{else}}-{{end}}</dd></div>
    <div><dt>扫描模式</dt><dd>{{if .Mode}}{{.Mode}}{{else}}-{{end}}</dd></div>
    <div><dt>开始时间</dt><dd>{{.StartedAt}}</dd></div>
    <div><dt>结束时间</dt><dd>{{.EndedAt}}</dd></div>
    <div><dt>总耗时</dt><dd>{{.Duration}}</dd></div>
    <div><dt>主机数</dt><dd>{{.Hosts}}</dd></div>
    <div><dt>端口数</dt><dd>{{.Ports}}</dd></div>
    <div><dt>结果总数</dt><dd>{{.Summary.Total}}</dd></div>
    <div><dt>命令</dt><dd>{{if .Command}}<code>{{.Command}}</code>{{else}}-{{end}}</dd></div>
    {{range .Extra}}<div><dt>{{.Key}}</dt><dd>{{.Value}}</dd></div>{{end}}
  </dl>
</header>

<section>
  <div class="cards">
    {{range .Cards}}<div class="card {{.Class}}"><div class="n">{{.Count}}</div><div class="l">{{.Label}}</div></div>
    {{end}}
  </div>

  {{if .Rows}}
  <details class="results" open>
    <summary>命中结果（{{len .Rows}} 条，按严重级别从高到低排序）</summary>
    <table>
      <thead>
        <tr><th>#</th><th>级别</th><th>目标</th><th>插件</th><th>标题</th><th>详情</th><th>关键 data</th></tr>
      </thead>
      <tbody>
        {{range .Rows}}
        <tr>
          <td class="idx">{{.Index}}</td>
          <td><span class="sev {{.SeverityC}}">{{.Severity}}</span></td>
          <td class="mono">{{.Target}}</td>
          <td class="mono">{{.Plugin}}</td>
          <td>{{.Title}}</td>
          <td class="detail">{{if .Detail}}{{.Detail}}{{else}}-{{end}}</td>
          <td class="data">{{if .Data}}<details><summary>{{len .Data}} 项</summary><dl>{{range .Data}}<dt>{{.Key}}</dt><dd>{{.Value}}</dd>{{end}}</dl></details>{{else}}-{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </details>
  {{else}}
  <div class="empty">无命中：本次扫描未发现任何结果。</div>
  {{end}}
</section>

<footer>生成时间 {{.Generated}} · 报告为单文件自包含，无外部资源依赖。</footer>
</body>
</html>
`

// ---------------------------------------------------------------- 写入

// output 统一处理目标：路径为 "-" 时写 stdout。
type output struct {
	w       io.Writer
	closeFn func() error
}

func openOutput(path string) (*output, error) {
	if path == "-" {
		return &output{w: os.Stdout, closeFn: func() error { return nil }}, nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("创建报告目录 %s 失败: %w", dir, err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("打开报告文件 %s 失败: %w", path, err)
	}
	return &output{w: f, closeFn: f.Close}, nil
}

// RenderHTML 返回单文件自包含 HTML 报告的字节内容。
// 控制台按任务导出报告时用它，省掉落临时文件再读回来的折腾。
func RenderHTML(recs []plugin.Result, meta Meta) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlTpl.Execute(&buf, buildHTMLView(recs, meta)); err != nil {
		return nil, fmt.Errorf("渲染 HTML 报告失败: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteHTML 生成单文件自包含 HTML 报告。path 为 "-" 时写标准输出。
func WriteHTML(path string, recs []plugin.Result, meta Meta) error {
	buf, err := RenderHTML(recs, meta)
	if err != nil {
		return err
	}

	out, err := openOutput(path)
	if err != nil {
		return err
	}
	if _, err := out.w.Write(buf); err != nil {
		out.closeFn()
		return fmt.Errorf("写入 HTML 报告失败: %w", err)
	}
	if err := out.closeFn(); err != nil {
		return fmt.Errorf("关闭 HTML 报告失败: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------- JSON

type jsonMeta struct {
	Version   string            `json:"version"`
	Command   string            `json:"command"`
	Mode      string            `json:"mode"`
	StartedAt string            `json:"started_at,omitempty"`
	EndedAt   string            `json:"ended_at,omitempty"`
	Hosts     int               `json:"hosts"`
	Ports     int               `json:"ports"`
	Extra     map[string]string `json:"extra,omitempty"`
}

type jsonResult struct {
	Target   string          `json:"target"`
	Port     int             `json:"port,omitempty"`
	Plugin   string          `json:"plugin"`
	Kind     plugin.Kind     `json:"kind"`
	Severity plugin.Severity `json:"severity"`
	Title    string          `json:"title"`
	Detail   string          `json:"detail,omitempty"`
	Data     map[string]any  `json:"data,omitempty"`
	Time     string          `json:"time"`
}

type jsonDoc struct {
	Meta    jsonMeta     `json:"meta"`
	Summary Summary      `json:"summary"`
	Results []jsonResult `json:"results"`
}

func jsonTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// WriteJSON 输出完整 JSON 文档 {"meta":...,"summary":...,"results":[...]}。
// path 为 "-" 时写标准输出。
func WriteJSON(path string, recs []plugin.Result, meta Meta) error {
	ord := sortedResults(recs)
	doc := jsonDoc{
		Meta: jsonMeta{
			Version:   meta.Version,
			Command:   meta.Command,
			Mode:      meta.Mode,
			StartedAt: jsonTime(meta.StartedAt),
			EndedAt:   jsonTime(meta.EndedAt),
			Hosts:     meta.Hosts,
			Ports:     meta.Ports,
			Extra:     meta.Extra,
		},
		Summary: BuildSummary(ord),
		Results: make([]jsonResult, 0, len(ord)),
	}
	for _, r := range ord {
		doc.Results = append(doc.Results, jsonResult{
			Target:   r.Target,
			Port:     r.Port,
			Plugin:   r.Plugin,
			Kind:     r.Kind,
			Severity: r.Severity,
			Title:    r.Title,
			Detail:   r.Detail,
			Data:     r.Data,
			Time:     r.Time.Format(time.RFC3339),
		})
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 JSON 报告失败: %w", err)
	}
	b = append(b, '\n')

	out, err := openOutput(path)
	if err != nil {
		return err
	}
	if _, err := out.w.Write(b); err != nil {
		out.closeFn()
		return fmt.Errorf("写入 JSON 报告失败: %w", err)
	}
	if err := out.closeFn(); err != nil {
		return fmt.Errorf("关闭 JSON 报告失败: %w", err)
	}
	return nil
}
