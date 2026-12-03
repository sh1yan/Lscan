// Package poc 定义 Lscan 的 PoC 模板模型（xray v2 兼容子集）与加载器。
//
// 一份模板长这样：
//
//	id: demo-rce
//	info:
//	  name: Demo RCE
//	  author: lscan
//	  severity: high
//	  tags: rce,http
//	set:
//	  rand: randomLowercase(8)
//	rules:
//	  r0:
//	    request:
//	      method: GET
//	      path: /?x={{rand}}
//	    expression: response.status == 200 && response.body.bcontains(b"root:")
//	expression: r0()
//
// 设计取舍：
//   - 只做数据与校验，不碰网络；执行在 internal/pocengine；
//   - 保留 yaml 字段顺序（rules / headers / set / brute / output）：规则顺序即执行顺序，
//     brute 变量顺序即笛卡尔积顺序，乱序会让同一条 PoC 的请求序列不可复现；
//   - 不支持的能力（javascript/gopoc）与「未配置收集器时的 OOB 反连」在加载阶段就明确
//     标记 Skip，而不是运行时静默失败；配置了 -oob-server 后 OOB 模板正常加载。
package poc

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Severity 模板严重级别
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// ParseSeverity 归一化严重级别，未知值回落 info。
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "严重":
		return SeverityCritical
	case "high", "高危":
		return SeverityHigh
	case "medium", "中危":
		return SeverityMedium
	case "low", "低危":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// Weight 级别权重（用于排序与过滤）
func (s Severity) Weight() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}

// Valid 是否是已知级别
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// Classification 分类信息（CVE/CVSS/CWE）
type Classification struct {
	CVEID      string  `yaml:"cve-id"`
	CWEID      string  `yaml:"cwe-id"`
	CVSSScore  float64 `yaml:"cvss-score"`
	CVSSMetric string  `yaml:"cvss-metrics"`
}

// Info 模板元信息
type Info struct {
	Name           string         `yaml:"name"`
	Author         string         `yaml:"author"`
	Severity       string         `yaml:"severity"`
	Description    string         `yaml:"description"`
	Reference      []string       `yaml:"reference"`
	Tags           string         `yaml:"tags"`
	Verified       bool           `yaml:"verified"`
	Created        string         `yaml:"created"`
	Affected       string         `yaml:"affected"`
	Solutions      string         `yaml:"solutions"`
	Classification Classification `yaml:"classification"`

	// Requires 技术栈前置条件（如 spring、jquery<3.5）。
	// 配合 -fprules 的指纹结果做门控：明确不匹配就跳过，未知则照跑。
	Requires []string `yaml:"requires"`
	// RequiresMode strict（默认）/ opportunistic（即使不匹配也跑）
	RequiresMode string `yaml:"requires-mode"`
}

// UnmarshalYAML 兼容 requires 的两种写法：逗号分隔字符串 或 字符串列表。
func (i *Info) UnmarshalYAML(value *yaml.Node) error {
	var aux struct {
		Name           string         `yaml:"name"`
		Author         string         `yaml:"author"`
		Severity       string         `yaml:"severity"`
		Description    string         `yaml:"description"`
		Reference      []string       `yaml:"reference"`
		Tags           string         `yaml:"tags"`
		Verified       bool           `yaml:"verified"`
		Created        string         `yaml:"created"`
		Affected       string         `yaml:"affected"`
		Solutions      string         `yaml:"solutions"`
		Classification Classification `yaml:"classification"`
		RequiresRaw    yaml.Node      `yaml:"requires"`
		ModeRaw        string         `yaml:"requires-mode"`
		ModeRawAlias   string         `yaml:"requires_mode"`
	}
	if err := value.Decode(&aux); err != nil {
		return err
	}
	*i = Info{
		Name:           aux.Name,
		Author:         aux.Author,
		Severity:       aux.Severity,
		Description:    aux.Description,
		Reference:      aux.Reference,
		Tags:           aux.Tags,
		Verified:       aux.Verified,
		Created:        aux.Created,
		Affected:       aux.Affected,
		Solutions:      aux.Solutions,
		Classification: aux.Classification,
		RequiresMode:   aux.ModeRaw,
	}
	if i.RequiresMode == "" {
		i.RequiresMode = aux.ModeRawAlias
	}
	reqs, err := parseRequires(aux.RequiresRaw)
	if err != nil {
		return err
	}
	i.Requires = reqs
	return nil
}

// parseRequires 把 requires 归一成小写 token 列表。
func parseRequires(n yaml.Node) ([]string, error) {
	if n.Kind == 0 {
		return nil, nil
	}
	var tokens []string
	appendToken := func(s string) {
		for _, part := range strings.Split(s, ",") {
			if part = strings.ToLower(strings.TrimSpace(part)); part != "" {
				tokens = append(tokens, part)
			}
		}
	}
	switch n.Kind {
	case yaml.ScalarNode:
		appendToken(n.Value)
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				appendToken(c.Value)
			}
		}
	default:
		return nil, fmt.Errorf("requires 必须是字符串或字符串列表")
	}
	return tokens, nil
}

// RequireContext 判断技术栈是否满足 requires。
// techs 为空表示“未识别到技术栈”，按保守策略放行。
func (p *Poc) RequireContext(techs []string) (ok bool, reason string) {
	if p == nil || len(p.Info.Requires) == 0 {
		return true, ""
	}
	if strings.EqualFold(p.Info.RequiresMode, "opportunistic") || len(techs) == 0 {
		return true, ""
	}
	for _, req := range p.Info.Requires {
		name, _, _ := SplitRequire(req)
		for _, tech := range techs {
			techName := strings.ToLower(tech)
			if i := strings.IndexAny(techName, "/ "); i > 0 {
				techName = techName[:i]
			}
			if techName == "" {
				continue
			}
			if strings.Contains(techName, name) || strings.Contains(name, techName) {
				return true, ""
			}
		}
	}
	return false, "requires 不匹配（需要 " + strings.Join(p.Info.Requires, "|") + "）"
}

// SplitRequire 拆分 "jquery<3.5" 为 (jquery, <, 3.5)。
func SplitRequire(req string) (name, op, version string) {
	req = strings.ToLower(strings.TrimSpace(req))
	for _, o := range []string{">=", "<=", "==", ">", "<", "="} {
		if idx := strings.Index(req, o); idx > 0 {
			return strings.TrimSpace(req[:idx]), o, strings.TrimSpace(req[idx+len(o):])
		}
	}
	return req, "", ""
}

// SetVar 全局变量定义（值可以是表达式字符串、数字、布尔、列表）
type SetVar struct {
	Key   string
	Value any
}

// Request 单条规则的一次请求
type Request struct {
	// Type 传输类型：空/http/https/tcp/udp/raw
	Type string
	// Host 覆盖 Host 头（http）或连接地址（tcp/udp）
	Host string
	// Port tcp/udp 端口
	Port int
	// Data tcp/udp 发送内容
	Data string
	// DataType "" 或 hex
	DataType string
	// ReadSize tcp/udp 读取长度
	ReadSize int
	// ReadTimeout tcp/udp 读取超时（秒）
	ReadTimeout int
	// Steps tcp/udp 多步交互
	Steps []Step
	// Raw 原始 HTTP 请求报文（优先于 method/path）
	Raw string
	// Method HTTP 方法
	Method string
	// Path 请求路径
	Path string
	// Headers 请求头
	Headers []Header
	// Body 请求体
	Body string
	// FollowRedirects 是否跟随重定向
	FollowRedirects bool
}

// Header 有序请求头，保留模板里的书写顺序
type Header struct {
	Key   string
	Value string
}

// Get 按大小写不敏感取请求头
func (r *Request) Get(name string) (string, bool) {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Key, name) {
			return h.Value, true
		}
	}
	return "", false
}

// Step tcp/udp 交互步骤
type Step struct {
	Write *WriteStep
	Read  *ReadStep
}

// WriteStep 写数据
type WriteStep struct {
	Data     string
	DataType string
}

// ReadStep 读数据
type ReadStep struct {
	ReadSize    int
	ReadTimeout int
	ReadUntil   string
	ReadType    string
	SaveAs      string
}

// Extractor 变量提取器
//
// 新式写法：
//
//	extractors:
//	  - name: version
//	    type: regex
//	    part: body
//	    regex: 'version":"([\d.]+)'
//	    group: 1
//
// 旧式写法（output / extractor）：
//
//	output:
//	  token: '"token":"(?P<t>[^"]+)".bsubmatch(response.body)["t"]'
type Extractor struct {
	// Name 输出变量名
	Name string
	// Type regex|kval|json|literal|cel|word
	Type string
	// Part 取值来源：body/raw/header/request/request_body/status/text
	Part string
	// Regex 正则
	Regex string
	// Group 组名或组序号
	Group string
	// All 是否提取全部匹配
	All bool
	// Path json 路径（$.a.b[0].c）
	Path string
	// Key kval 的键
	Key string
	// Value literal/cel 的表达式或字面量
	Value string
}

// Brute 爆破配置
type Brute struct {
	Mode     string
	Commit   string
	Continue bool
	// Vars 变量名 → 候选值表达式/字面量
	Vars []SetVar
}

// Rule 一条规则（对应 YAML rules 里的一个键，键名同时是表达式函数名 r0/r1）
type Rule struct {
	Key            string
	Request        Request
	Expression     string
	Expressions    []string
	Output         []Extractor
	Extractors     []Extractor
	Brute          Brute
	StopIfMatch    bool
	StopIfMismatch bool
	BeforeSleep    int
	// Search 用于从响应中抽取变量的正则（xray 兼容字段，未实现时忽略）
	Search string
}

// Poc 一份漏洞模板
type Poc struct {
	ID         string
	Transport  string
	Set        []SetVar
	Payloads   []SetVar
	Rules      []Rule
	Expression string
	Info       Info
	Extractors []Extractor

	// File 模板来源文件（便于排查）
	File string
	// Severity 归一化后的级别
	Severity Severity
	// Tags 归一化后的标签
	Tags []string
	// RequiresOOB 模板用了反连能力（{{oob.*}} / oobCheck）。
	// 只有 LoadOptions.AllowOOB 为真时这种模板才会被加载，加载后置真，
	// 便于扫描阶段统计“有多少条模板真的依赖反连平台”。
	RequiresOOB bool
}

// Name 返回展示名（info.name，缺省回落到 id）
func (p *Poc) Name() string {
	if p == nil {
		return ""
	}
	if strings.TrimSpace(p.Info.Name) != "" {
		return p.Info.Name
	}
	return p.ID
}

// HasTag 是否带某个标签（大小写不敏感）
func (p *Poc) HasTag(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	for _, t := range p.Tags {
		if strings.ToLower(t) == tag {
			return true
		}
	}
	return false
}

// SeverityOf 归一化级别
func (p *Poc) SeverityOf() Severity {
	if p == nil {
		return SeverityInfo
	}
	if p.Severity.Valid() {
		return p.Severity
	}
	return ParseSeverity(p.Info.Severity)
}

// RuleByKey 查找规则
func (p *Poc) RuleByKey(key string) (Rule, bool) {
	for _, r := range p.Rules {
		if r.Key == key {
			return r, true
		}
	}
	return Rule{}, false
}

// NeedsOOB 是否依赖反连平台（由 LoadOptions.AllowOOB 决定加载还是跳过）
func (p *Poc) NeedsOOB() bool {
	if p == nil {
		return false
	}
	needles := []string{"{{oob", "oobCheck(", "oobCheckToken(", "oobEvidence("}
	check := func(s string) bool {
		low := strings.ToLower(s)
		for _, n := range needles {
			if strings.Contains(low, strings.ToLower(n)) {
				return true
			}
		}
		return false
	}
	if check(p.Expression) {
		return true
	}
	for _, r := range p.Rules {
		if check(r.Expression) {
			return true
		}
		for _, e := range r.Expressions {
			if check(e) {
				return true
			}
		}
		req := r.Request
		for _, s := range []string{req.Path, req.Body, req.Raw, req.Data, req.Host} {
			if check(s) {
				return true
			}
		}
		for _, h := range req.Headers {
			if check(h.Value) {
				return true
			}
		}
	}
	return false
}

// OOBRefs 返回模板引用了哪些反连通道（http / dns）。
//
// 用途：本地 mock 收集器只有 HTTP，DNS 类反连（JNDI、ping、nslookup）收不到。
// 只引用 DNS 通道的模板在没有 -oob-dns-suffix 时属于“发得出去、永远验不回来”，
// 应当在加载阶段就跳过而不是留到扫描阶段空跑。
func (p *Poc) OOBRefs() (useHTTP, useDNS bool) {
	if p == nil {
		return false, false
	}
	scan := func(s string) {
		low := strings.ToLower(s)
		if strings.Contains(low, "oob.dns") {
			useDNS = true
		}
		if strings.Contains(low, "oob.http") || strings.Contains(low, "oob.url") || strings.Contains(low, "oob.host") {
			useHTTP = true
		}
	}
	for _, sv := range append(append([]SetVar{}, p.Set...), p.Payloads...) {
		if str, ok := sv.Value.(string); ok {
			scan(str)
		}
	}
	scan(p.Expression)
	for _, r := range p.Rules {
		scan(r.Expression)
		for _, e := range r.Expressions {
			scan(e)
		}
		req := r.Request
		for _, s := range []string{req.Path, req.Body, req.Raw, req.Data, req.Host} {
			scan(s)
		}
		for _, h := range req.Headers {
			scan(h.Value)
		}
		for _, st := range req.Steps {
			if st.Write != nil {
				scan(st.Write.Data)
			}
		}
		for _, e := range append(append([]Extractor{}, r.Output...), r.Extractors...) {
			scan(e.Value)
		}
	}
	return useHTTP, useDNS
}

// NeedsJS 是否依赖 javascript 规则
func (p *Poc) NeedsJS() bool {
	for _, r := range p.Rules {
		if strings.EqualFold(r.Request.Type, "javascript") {
			return true
		}
	}
	return false
}

// NeedsGo 是否依赖内置 go 脚本（gopoc）
func (p *Poc) NeedsGo() bool {
	if strings.EqualFold(p.Transport, "go") {
		return true
	}
	for _, r := range p.Rules {
		if strings.EqualFold(r.Request.Type, "go") {
			return true
		}
	}
	return false
}

// UsesUnsupportedFunc 是否用了 Lscan 表达式引擎未实现的函数。
// 这些函数在 xray v2 里依赖反序列化 payload 生成库或 JS 运行时，
// 内网扫描器不引入，加载时直接跳过并给出原因，避免“跑了但永远不命中”。
func (p *Poc) UsesUnsupportedFunc() string {
	unsupported := []string{"ysoserial(", "aesCBC(", "aesECB(", "aesECBNoPad(", "pkcs7Pad(", "jspDelete(", "phpDelete(", "aspxDelete(", "aspDelete("}
	scan := func(s string) string {
		for _, u := range unsupported {
			if strings.Contains(s, u) {
				return strings.TrimSuffix(u, "(")
			}
		}
		return ""
	}
	if f := scan(p.Expression); f != "" {
		return f
	}
	for _, r := range p.Rules {
		if f := scan(r.Expression); f != "" {
			return f
		}
		for _, e := range r.Expressions {
			if f := scan(e); f != "" {
				return f
			}
		}
		for _, e := range append(append([]Extractor{}, r.Output...), r.Extractors...) {
			if f := scan(e.Value); f != "" {
				return f
			}
		}
	}
	return ""
}

// Validate 校验模板，返回问题列表（空表示可用）。
func (p *Poc) Validate() []string {
	var problems []string
	if p == nil {
		return []string{"空模板"}
	}
	if strings.TrimSpace(p.ID) == "" {
		problems = append(problems, "缺少 id")
	}
	if strings.TrimSpace(p.Info.Name) == "" {
		problems = append(problems, "缺少 info.name")
	}
	if !p.SeverityOf().Valid() {
		problems = append(problems, fmt.Sprintf("未知 severity %q", p.Info.Severity))
	}
	if len(p.Rules) == 0 {
		problems = append(problems, "没有任何 rules")
	}
	hasStop := false
	for _, r := range p.Rules {
		if strings.TrimSpace(r.Key) == "" {
			problems = append(problems, "存在无名规则")
			continue
		}
		if r.StopIfMatch || r.StopIfMismatch {
			hasStop = true
		}
		req := r.Request
		switch strings.ToLower(req.Type) {
		case "", "http", "https":
			// path/method 都允许缺省：缺省时按 GET + 目标根路径处理（存量模板里有这种写法）
		case "tcp", "udp", "ssl":
			// 注意不能 TrimSpace：data: "\n" 是合法请求（读 banner 类模板常用）
			if req.Data == "" && len(req.Steps) == 0 {
				problems = append(problems, fmt.Sprintf("规则 %s 的 tcp/udp 请求缺少 data 或 steps", r.Key))
			}
		case "raw":
			if strings.TrimSpace(req.Raw) == "" {
				problems = append(problems, fmt.Sprintf("规则 %s 缺少 request.raw", r.Key))
			}
		default:
			problems = append(problems, fmt.Sprintf("规则 %s 的 request.type=%q 不受支持", r.Key, req.Type))
		}
		if len(r.Expressions) == 0 && strings.TrimSpace(r.Expression) == "" && !r.StopIfMatch {
			problems = append(problems, fmt.Sprintf("规则 %s 缺少 expression", r.Key))
		}
	}
	if strings.TrimSpace(p.Expression) == "" && len(p.Extractors) == 0 && !hasStop {
		problems = append(problems, "缺少模板级 expression（且没有 stop_if_match 规则）")
	}
	return problems
}
