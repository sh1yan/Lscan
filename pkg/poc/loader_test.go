package poc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const demoPoc = `id: demo-rce
info:
  name: Demo RCE
  author: lscan
  severity: high
  description: 演示用模板
  tags: rce, http, demo
  reference:
    - https://example.com/advisory
set:
  rand: randomLowercase(8)
  flag: "1"
payloads:
  continue: false
  payloads:
    p: ["a", "b"]
rules:
  r0:
    request:
      method: POST
      path: /api?x={{rand}}
      headers:
        Content-Type: application/json
        X-Test: "{{rand}}"
      body: '{"p":"{{p}}"}'
      follow_redirects: true
    expression: response.status == 200 && response.body.bcontains(b"ok")
    output:
      token: response.body.submatch("\"token\":\"(?P<t>[^\"]+)\"")["t"]
    extractors:
      - name: ver
        type: regex
        part: body
        regex: 'v=([\d.]+)'
        group: 1
    stop_if_match: true
  r1:
    request:
      type: tcp
      data: "PING\r\n"
      read-size: 128
      read-timeout: 2
    expression: response.raw.bcontains(b"+PONG")
expression: r0() || r1()
extractors:
  - name: final
    type: cel
    value: response.status
`

func TestParseBasic(t *testing.T) {
	p, err := Parse([]byte(demoPoc), "demo.yaml")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if p.ID != "demo-rce" || p.Name() != "Demo RCE" {
		t.Fatalf("元信息错误: %+v", p)
	}
	if p.SeverityOf() != SeverityHigh {
		t.Fatalf("severity = %v", p.SeverityOf())
	}
	if len(p.Tags) != 3 || !p.HasTag("HTTP") {
		t.Fatalf("tags = %v", p.Tags)
	}
	if len(p.Rules) != 2 || p.Rules[0].Key != "r0" || p.Rules[1].Key != "r1" {
		t.Fatalf("规则顺序错误: %+v", p.Rules)
	}

	r0 := p.Rules[0]
	if r0.Request.Method != "POST" || !strings.Contains(r0.Request.Path, "{{rand}}") {
		t.Fatalf("request 解析错误: %+v", r0.Request)
	}
	if len(r0.Request.Headers) != 2 || r0.Request.Headers[0].Key != "Content-Type" {
		t.Fatalf("headers 顺序/内容错误: %+v", r0.Request.Headers)
	}
	if !r0.Request.FollowRedirects || r0.StopIfMatch == false {
		t.Fatal("follow_redirects / stop_if_match 解析错误")
	}
	if len(r0.Output) != 1 || r0.Output[0].Name != "token" || r0.Output[0].Type != "cel" {
		t.Fatalf("output 解析错误: %+v", r0.Output)
	}
	if len(r0.Extractors) != 1 || r0.Extractors[0].Type != "regex" || r0.Extractors[0].Group != "1" {
		t.Fatalf("extractors 解析错误: %+v", r0.Extractors)
	}
	if len(p.Set) != 2 || p.Set[0].Key != "rand" || p.Set[1].Key != "flag" {
		t.Fatalf("set 解析错误: %+v", p.Set)
	}
	if len(p.Payloads) != 1 || p.Payloads[0].Key != "p" {
		t.Fatalf("payloads 解析错误: %+v", p.Payloads)
	}
	if got := p.Payloads[0].Value.([]any); len(got) != 2 {
		t.Fatalf("payload 值 = %v", p.Payloads[0].Value)
	}

	r1 := p.Rules[1]
	if r1.Request.Type != "tcp" || r1.Request.Data != "PING\r\n" || r1.Request.ReadSize != 128 {
		t.Fatalf("tcp request 解析错误: %+v", r1.Request)
	}
	if len(p.Extractors) != 1 || p.Extractors[0].Type != "cel" {
		t.Fatalf("模板级 extractors 解析错误: %+v", p.Extractors)
	}
	if problems := p.Validate(); len(problems) != 0 {
		t.Fatalf("校验不应失败: %v", problems)
	}
}

func TestParseRawRequest(t *testing.T) {
	src := `id: raw-demo
info:
  name: Raw Demo
  severity: medium
rules:
  r0:
    request:
      raw: |
        GET /admin HTTP/1.1
        Host: {{host}}
        User-Agent: lscan
    expression: response.status == 200
expression: r0()
`
	p, err := Parse([]byte(src), "raw.yaml")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if p.Rules[0].Request.Raw == "" || !strings.Contains(p.Rules[0].Request.Raw, "GET /admin") {
		t.Fatalf("raw 解析错误: %q", p.Rules[0].Request.Raw)
	}
}

func TestParseBrute(t *testing.T) {
	src := `id: brute-demo
info: {name: Brute, severity: high}
rules:
  r0:
    brute:
      mode: pitchfork
      commit: winner
      continue: true
      username: ["admin", "root"]
      password: ["123456", "admin"]
    request:
      method: POST
      path: /login
      body: u={{username}}&p={{password}}
    expression: response.status == 302
expression: r0()
`
	p, err := Parse([]byte(src), "brute.yaml")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	b := p.Rules[0].Brute
	if b.Mode != "pitchfork" || b.Commit != "winner" || !b.Continue {
		t.Fatalf("brute 配置错误: %+v", b)
	}
	if len(b.Vars) != 2 || b.Vars[0].Key != "username" || b.Vars[1].Key != "password" {
		t.Fatalf("brute 变量顺序错误: %+v", b.Vars)
	}
}

func TestSkipUnsupported(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("oob.yaml", `id: oob-demo
info: {name: OOB, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?x={{oob.DNS}}
    expression: oobCheck(oob.ProtocolDNS, 5)
expression: r0()
`)
	write("js.yaml", `id: js-demo
info: {name: JS, severity: high}
rules:
  r0:
    request:
      type: javascript
      code: "1"
    expression: true
expression: r0()
`)
	write("good.yaml", demoPoc)
	write("bad.yaml", `id: bad
info: {name: Bad}
rules: {}
`)
	col, err := LoadPath(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(col.Pocs) != 1 || col.Pocs[0].ID != "demo-rce" {
		t.Fatalf("应只加载 demo-rce，实际 %d 条: %+v", len(col.Pocs), col.Pocs)
	}
	reasons := make([]string, 0, len(col.Skipped))
	for _, s := range col.Skipped {
		reasons = append(reasons, s.Reason)
	}
	joined := strings.Join(reasons, "\n")
	for _, want := range []string{"反连平台", "javascript", "校验失败"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("跳过原因缺少 %q: %s", want, joined)
		}
	}
	if col.Files != 4 {
		t.Fatalf("扫描文件数 = %d", col.Files)
	}
	if summary := col.ReasonSummary(); !strings.Contains(summary, "跳过") && summary == "" {
		t.Fatal("汇总为空")
	}
}

func TestFilterAndDedup(t *testing.T) {
	dir := t.TempDir()
	high := `id: same
info: {name: High, severity: high, tags: rce}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: r0()
`
	low := strings.Replace(strings.Replace(high, "severity: high", "severity: low", 1), "name: High", "name: Low", 1)
	if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(high), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.yaml"), []byte(low), 0o644); err != nil {
		t.Fatal(err)
	}
	col, err := LoadPath(dir, LoadOptions{Severities: []string{"low"}})
	if err != nil {
		t.Fatal(err)
	}
	// b.yaml 因 id 重复被跳过；a.yaml 因级别不匹配被过滤
	if len(col.Pocs) != 0 {
		t.Fatalf("过滤后应为空: %+v", col.Pocs)
	}

	col, err = LoadPath(dir, LoadOptions{Tags: []string{"rce"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Pocs) != 1 || col.Pocs[0].Info.Name != "High" {
		t.Fatalf("同 id 应保留先加载的: %+v", col.Pocs)
	}
}

func TestMethodAsPathFallback(t *testing.T) {
	src := `id: method-path
info:
  name: Method Path
  severity: high
rules:
  r0:
    request:
      method: /group1/upload
      body: "x"
    expression: response.status == 200
expression: r0()
`
	p, err := Parse([]byte(src), "m.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r := p.Rules[0].Request
	if r.Method != "GET" || r.Path != "/group1/upload" {
		t.Fatalf("method-as-path 归一化失败: method=%q path=%q", r.Method, r.Path)
	}
}

func TestNestedLegacyExtractor(t *testing.T) {
	src := `id: nested-ext
info:
  name: Nested
  severity: high
rules:
  r0:
    request:
      type: tcp
      data: "\n"
      read-size: 1024
    expression: response.raw.bcontains(b"ActiveMQ")
    extractors:
      - type: regex
        extractor:
          ext1: '"ProviderVersion.+(?P<version>[0-9.]+)".bsubmatch(response.raw)'
          version: ext1["version"]
expression: r0()
`
	p, err := Parse([]byte(src), "n.yaml")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	exts := p.Rules[0].Extractors
	if len(exts) != 2 {
		t.Fatalf("嵌套 extractor 应展开为 2 条，实际 %+v", exts)
	}
	names := map[string]bool{}
	for _, e := range exts {
		names[e.Name] = true
		if e.Type != "cel" {
			t.Fatalf("旧式提取器类型应为 cel: %+v", e)
		}
	}
	if !names["ext1"] || !names["version"] {
		t.Fatalf("提取器名称错误: %+v", exts)
	}
}

func TestValidateProblems(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"缺规则", "id: x\ninfo: {name: x, severity: high}\nexpression: r0()", "没有任何 rules"},
		{"缺表达式", "id: x\ninfo: {name: x, severity: high}\nrules:\n  r0:\n    request: {method: GET, path: /}\nexpression: r0()", "缺少 expression"},
	}
	for _, c := range cases {
		p, err := Parse([]byte(c.src), "x.yaml")
		if err != nil {
			t.Fatalf("%s: 解析失败: %v", c.name, err)
		}
		problems := strings.Join(p.Validate(), "; ")
		if !strings.Contains(problems, c.want) {
			t.Fatalf("%s: 校验问题 %q 不含 %q", c.name, problems, c.want)
		}
	}
}

// TestLoadAllowOOB 验证反连模板的两态：默认跳过（原因里点明要开 -oob-server），
// AllowOOB 打开后正常加载并打上 RequiresOOB 标记。
func TestLoadAllowOOB(t *testing.T) {
	dir := t.TempDir()
	src := `id: oob-demo
info: {name: OOB, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?x={{oob.URL}}
    expression: oobCheck(oob.ProtocolHTTP, 3)
expression: r0()
`
	if err := os.WriteFile(filepath.Join(dir, "oob.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	col, err := LoadPath(dir, LoadOptions{})
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(col.Pocs) != 0 {
		t.Fatalf("默认应跳过 OOB 模板，实际加载 %d 条", len(col.Pocs))
	}
	if len(col.Skipped) != 1 || !strings.Contains(col.Skipped[0].Reason, "未启用 -oob-server") {
		t.Fatalf("跳过原因应提示启用 -oob-server: %+v", col.Skipped)
	}

	col, err = LoadPath(dir, LoadOptions{AllowOOB: true})
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(col.Pocs) != 1 || !col.Pocs[0].RequiresOOB {
		t.Fatalf("AllowOOB 打开后应加载并标记 RequiresOOB: %+v", col.Pocs)
	}
}

// TestLoadDNSOnlyOOB：只用 {{oob.DNS}} 的模板在没有 -oob-dns-suffix 时
// 收不到任何命中（本地 mock 只有 HTTP），应在加载阶段跳过并说明原因；
// 配上后缀（AllowDNSOOB）后正常加载。
func TestLoadDNSOnlyOOB(t *testing.T) {
	dir := t.TempDir()
	src := `id: oob-dns-demo
info: {name: DNS OOB, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?h=$(ping {{oob.DNS}})
    expression: response.status == 200
expression: r0()
`
	if err := os.WriteFile(filepath.Join(dir, "dns.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	col, err := LoadPath(dir, LoadOptions{AllowOOB: true})
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(col.Pocs) != 0 {
		t.Fatalf("没有 DNS 后缀时纯 DNS 模板应被跳过，实际加载 %d 条", len(col.Pocs))
	}
	if len(col.Skipped) != 1 || !strings.Contains(col.Skipped[0].Reason, "-oob-dns-suffix") {
		t.Fatalf("跳过原因应提示 -oob-dns-suffix: %+v", col.Skipped)
	}

	col, err = LoadPath(dir, LoadOptions{AllowOOB: true, AllowDNSOOB: true})
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(col.Pocs) != 1 || !col.Pocs[0].RequiresOOB {
		t.Fatalf("配置 DNS 后缀后应加载: %+v", col.Pocs)
	}
}

// 同时用 HTTP 与 DNS 通道的模板不应被 DNS 门控误杀（HTTP 一侧仍可验证）。
func TestLoadMixedOOBNotSkipped(t *testing.T) {
	dir := t.TempDir()
	src := `id: oob-mixed
info: {name: mixed, severity: high}
rules:
  r0:
    request:
      method: GET
      path: /?u={{oob.HTTP}}&d={{oob.DNS}}
    expression: oobCheck(oob.ProtocolHTTP, 3)
expression: r0()
`
	if err := os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	col, err := LoadPath(dir, LoadOptions{AllowOOB: true})
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(col.Pocs) != 1 {
		t.Fatalf("混合通道模板不该被跳过: %+v", col.Skipped)
	}
}

// TestFilteredCount 回归：被 -pocsev/-poctag/-pockw 过滤掉的条数要能统计出来。
// 早先过滤失败只是 continue，Collection 里没有任何痕迹，于是"模板为空"的报错
// 给不出真正原因（冒号后面空白，或拿无关的 OOB skip 原因冒充）。
func TestFilteredCount(t *testing.T) {
	dir := t.TempDir()
	src := `id: keep-me
info: {name: Keep, severity: low, tags: rce}
rules:
  r0:
    request: {method: GET, path: /}
    expression: response.status == 200
expression: r0()
`
	for _, name := range []string{"a.yaml", "b.yaml", "c.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	col, err := LoadPath(dir, LoadOptions{Tags: []string{"nosuchtag"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Pocs) != 0 {
		t.Fatalf("过滤后应为空，实际 %d 条", len(col.Pocs))
	}
	// 三个文件同 id：后两个在过滤前就因 id 重复进 Skipped，只有第一个走到过滤
	if col.Filtered+len(col.Skipped) != 3 {
		t.Fatalf("过滤 + 跳过应等于文件数 3，实际 filtered=%d skipped=%d", col.Filtered, len(col.Skipped))
	}
	if col.Filtered == 0 {
		t.Fatal("过滤计数为 0：报错时无法说明是过滤条件把模板排除了")
	}
}
