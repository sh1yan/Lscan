package pocplugin

import (
	"context"
	"strings"
	"testing"
	"time"

	"Lscan/internal/logging"
	"Lscan/internal/plugin"
	"Lscan/internal/pocengine"
	"Lscan/pkg/poc"
)

// Meta 是插件被引擎调度的依据：名字/类别/默认启用模式写错了，PoC 阶段就悄悄不跑。
func TestMeta(t *testing.T) {
	p := New(nil, nil, nil, 0)
	m := p.Meta()
	if m.Name != "poc" {
		t.Fatalf("Name = %q", m.Name)
	}
	if m.Kind != plugin.KindVuln {
		t.Fatalf("Kind = %v, want vuln", m.Kind)
	}
	if !m.DefaultAttack {
		t.Fatal("PoC 必须在 -satt 下默认启用")
	}
	if m.DefaultInfo {
		t.Fatal("PoC 不该在信息收集模式下默认启用（会对着每台 web 打上千条模板）")
	}
	if m.RequiresPort {
		t.Fatal("PoC 的目标是 Web URL，不该声明 RequiresPort（否则引擎会按端口逐个分发）")
	}
	// 别名要能被 -m 认出来
	for _, alias := range []string{"poc", "pocs", "webpoc", "vuln"} {
		if !m.Matches(alias) {
			t.Fatalf("别名 %q 未生效", alias)
		}
	}
}

func TestNewDefaultsThreads(t *testing.T) {
	if got := New(nil, nil, nil, 0).threads; got != 8 {
		t.Fatalf("threads = %d, want 8（非法值应回落默认）", got)
	}
	if got := New(nil, nil, nil, 32).threads; got != 32 {
		t.Fatalf("threads = %d, want 32", got)
	}
}

// nil 插件/nil 集合上的计数与访问不能 panic（引擎在某些分支会先取统计再判断）。
func TestNilSafety(t *testing.T) {
	var p *Plugin
	if p.Count() != 0 || p.Skipped() != 0 || p.Gated() != 0 {
		t.Fatal("nil 插件应返回 0")
	}
	if p.TechTargets() != nil {
		t.Fatal("nil 插件的 TechTargets 应为 nil")
	}
	if err := p.Run(nil); err != nil {
		t.Fatalf("nil 插件 Run 应静默返回: %v", err)
	}

	empty := New(&poc.Collection{}, nil, nil, 8)
	if empty.Count() != 0 || empty.Skipped() != 0 {
		t.Fatal("空集合应返回 0")
	}
}

func TestCountAndSkipped(t *testing.T) {
	col := &poc.Collection{
		Pocs:    []*poc.Poc{mkPoc("a"), mkPoc("b", "spring")},
		Skipped: []poc.Skip{{File: "x.yaml", Reason: "校验失败"}},
	}
	p := New(col, nil, nil, 8)
	if p.Count() != 2 {
		t.Fatalf("Count = %d, want 2", p.Count())
	}
	if p.Skipped() != 1 {
		t.Fatalf("Skipped = %d, want 1", p.Skipped())
	}
	if p.Gated() != 1 {
		t.Fatalf("Gated = %d, want 1（只有带 requires 的算门控）", p.Gated())
	}
}

// techsFor 的 URL 归一化：默认端口补全、大小写、非法 URL 都不能给出错的 key。
func TestTechsForNormalization(t *testing.T) {
	p := newTestPlugin(mkPoc("x"))
	p.SetTechIndex(map[string][]string{
		"http://app.local:80":   {"Spring"},
		"https://app.local:443": {"Nginx"},
		"http://app.local:8080": {"Tomcat"},
	})

	cases := []struct {
		url  string
		want string
	}{
		{"http://app.local", "Spring"},
		{"http://APP.local/", "Spring"},
		{"http://app.local:80/x", "Spring"},
		{"https://app.local", "Nginx"},
		{"http://app.local:8080/login", "Tomcat"},
	}
	for _, c := range cases {
		got := p.techsFor(c.url)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("techsFor(%q) = %v, want [%s]", c.url, got, c.want)
		}
	}
	if got := p.techsFor("://bad-url"); got != nil {
		t.Errorf("非法 URL 应返回 nil，实际 %v", got)
	}
	if got := p.techsFor("ftp://app.local"); got != nil {
		t.Errorf("非 http(s) 的 scheme 不该命中索引，实际 %v", got)
	}
}

// 技术栈索引为空时必须放行全部模板（保守策略：宁可多打，不可漏打）。
func TestGatedPocsWithoutTechIndex(t *testing.T) {
	p := newTestPlugin(mkPoc("a", "spring"), mkPoc("b", "thinkphp"))
	if got := len(p.gatedPocs(p.techsFor("http://1.2.3.4"))); got != 2 {
		t.Fatalf("无技术栈时放行 %d 条, want 2", got)
	}
}

// 严重级映射必须一一对应，映射表写漏会让高危漏洞在报告里降级成 info。
func TestToSeverity(t *testing.T) {
	cases := map[poc.Severity]plugin.Severity{
		poc.SeverityCritical: plugin.SeverityCritical,
		poc.SeverityHigh:     plugin.SeverityHigh,
		poc.SeverityMedium:   plugin.SeverityMedium,
		poc.SeverityLow:      plugin.SeverityLow,
		"未知级别":               plugin.SeverityInfo,
	}
	for in, want := range cases {
		if got := toSeverity(in); got != want {
			t.Errorf("toSeverity(%q) = %v, want %v", in, got, want)
		}
	}
}

// pickEvidence 要挑"最终判定那条规则"的证据，而不是第一条。
func TestPickEvidence(t *testing.T) {
	if pickEvidence(nil) != nil {
		t.Fatal("nil outcome 应返回 nil")
	}
	if pickEvidence(&pocengine.Outcome{}) != nil {
		t.Fatal("无证据应返回 nil")
	}
	out := &pocengine.Outcome{
		Rule: "r1",
		Evidences: []pocengine.Evidence{
			{Rule: "r0", Request: "REQ0"},
			{Rule: "r1", Request: "REQ1"},
		},
	}
	if ev := pickEvidence(out); ev == nil || ev.Request != "REQ1" {
		t.Fatalf("选错了证据: %+v", ev)
	}
	// 判定规则没有对应证据时回落到第一条，而不是返回 nil 把证据整段丢掉
	out2 := &pocengine.Outcome{Rule: "r9", Evidences: []pocengine.Evidence{{Rule: "r0", Request: "REQ0"}}}
	if ev := pickEvidence(out2); ev == nil || ev.Request != "REQ0" {
		t.Fatalf("应回落到第一条证据: %+v", ev)
	}
	// 带外回连是独立硬证据：即使规则 r0 也命中了，报告也应展示 oob 回连记录，
	// 而不是把 r0 的 404/500 响应当成“攻击成功”的证据。
	out3 := &pocengine.Outcome{
		Rule: "r0",
		Evidences: []pocengine.Evidence{
			{Rule: "oob", Request: "oob://http/tok", Response: "oob hit: 10.0.0.9 GET /tok"},
			{Rule: "r0", Request: "POST /RPC2", Response: "HTTP/1.1 404 Not Found"},
		},
	}
	if ev := pickEvidence(out3); ev == nil || ev.Rule != "oob" || !strings.Contains(ev.Response, "oob hit:") {
		t.Fatalf("OOB 命中应优先展示回连证据，实际: %+v", ev)
	}
}

// emit 组装的结果字段是报告/台账的唯一来源，逐项钉住。
func TestEmitBuildsResult(t *testing.T) {
	var got []plugin.Result
	log := logging.New(0, true, true)
	c := plugin.NewContext(context.TODO(), plugin.Target{Host: "10.0.0.5", Port: 8080}, nil, log, nil, nil, nil,
		func(r plugin.Result) { got = append(got, r) })

	p := New(nil, nil, log, 1)
	out := &pocengine.Outcome{
		Hit:      true,
		PocID:    "CVE-2021-44228",
		PocName:  "Log4j2 RCE",
		URL:      "http://10.0.0.5:8080/api",
		Rule:     "r0",
		Severity: poc.SeverityCritical,
		CVE:      "CVE-2021-44228",
		Extracted: map[string]string{
			"version": "2.14.1",
		},
		Duration: 1200 * time.Millisecond,
		Evidences: []pocengine.Evidence{
			{Rule: "r0", Request: "GET /api", Response: "HTTP/1.1 200 OK"},
		},
	}
	p.emit(c, pocengine.Target{Host: "10.0.0.5", Port: 8080, Scheme: "http"}, out)

	if len(got) != 1 {
		t.Fatalf("emit 条数 = %d, want 1", len(got))
	}
	r := got[0]
	if r.Plugin != "poc" {
		t.Errorf("Plugin = %q", r.Plugin)
	}
	if r.Kind != plugin.KindVuln {
		t.Errorf("Kind = %v, want vuln", r.Kind)
	}
	if r.Severity != plugin.SeverityCritical {
		t.Errorf("Severity = %v, want critical", r.Severity)
	}
	if r.Title != "Log4j2 RCE" || r.Detail != "CVE-2021-44228" {
		t.Errorf("Title/Detail = %q / %q", r.Title, r.Detail)
	}
	for _, k := range []string{"poc", "url", "rule", "ext_version", "request", "response", "cve", "cost"} {
		if _, ok := r.Data[k]; !ok {
			t.Errorf("Data 缺字段 %q: %v", k, r.Data)
		}
	}
	if r.Data["ext_version"] != "2.14.1" {
		t.Errorf("提取值未带出来: %v", r.Data["ext_version"])
	}
	if !strings.Contains(r.Target, "10.0.0.5") {
		t.Errorf("Target = %q", r.Target)
	}
}
