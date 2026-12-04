package poc

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// 原始 YAML 结构：这里只做“形状”映射，真正的归一化在 convert 里完成。
// 用 yaml.Node 承接 mapping，是为了保留键顺序（规则顺序、header 顺序、brute 顺序）。

type rawPoc struct {
	ID         string    `yaml:"id"`
	Transport  string    `yaml:"transport"`
	Set        yaml.Node `yaml:"set"`
	Payloads   yaml.Node `yaml:"payloads"`
	Rules      yaml.Node `yaml:"rules"`
	Expression string    `yaml:"expression"`
	Info       Info      `yaml:"info"`
	Extractors yaml.Node `yaml:"extractors"`
	Extractor  yaml.Node `yaml:"extractor"`
	Gopoc      string    `yaml:"gopoc"`
}

type rawRule struct {
	Request        yaml.Node `yaml:"request"`
	Expression     string    `yaml:"expression"`
	Expressions    []string  `yaml:"expressions"`
	Output         yaml.Node `yaml:"output"`
	Extractors     yaml.Node `yaml:"extractors"`
	Extractor      yaml.Node `yaml:"extractor"`
	StopIfMatch    bool      `yaml:"stop_if_match"`
	StopIfMismatch bool      `yaml:"stop_if_mismatch"`
	BeforeSleep    int       `yaml:"before_sleep"`
	Brute          yaml.Node `yaml:"brute"`
	Search         string    `yaml:"search"`
}

type rawRequest struct {
	Type            string    `yaml:"type"`
	Host            string    `yaml:"host"`
	Port            int       `yaml:"port"`
	Data            string    `yaml:"data"`
	DataType        string    `yaml:"data-type"`
	ReadSize        int       `yaml:"read-size"`
	ReadTimeout     int       `yaml:"read-timeout"`
	Steps           []rawStep `yaml:"steps"`
	Raw             string    `yaml:"raw"`
	Method          string    `yaml:"method"`
	Path            string    `yaml:"path"`
	Headers         yaml.Node `yaml:"headers"`
	Body            string    `yaml:"body"`
	FollowRedirects bool      `yaml:"follow_redirects"`
}

type rawStep struct {
	Write *rawWrite `yaml:"write"`
	Read  *rawRead  `yaml:"read"`
}

type rawWrite struct {
	Data     string `yaml:"data"`
	DataType string `yaml:"data-type"`
}

type rawRead struct {
	ReadSize    int    `yaml:"read-size"`
	ReadTimeout int    `yaml:"read-timeout"`
	ReadUntil   string `yaml:"read-until"`
	ReadType    string `yaml:"read-type"`
	SaveAs      string `yaml:"save-as"`
}

type rawExtractor struct {
	Name string `yaml:"name"`
	// Extractor 兼容旧式嵌套写法：
	//   extractors:
	//     - type: regex
	//       extractor: {ext1: '...', version: 'ext1["version"]'}
	Extractor yaml.Node `yaml:"extractor"`
	Type      string    `yaml:"type"`
	Part      string    `yaml:"part"`
	Regex     string    `yaml:"regex"`
	Group     string    `yaml:"group"`
	All       bool      `yaml:"all"`
	Path      string    `yaml:"path"`
	Key       string    `yaml:"key"`
	Value     string    `yaml:"value"`
	// Mode 兼容 xray 的 extractor 模式字段（未使用）
	Mode string `yaml:"mode"`
}

// LoadOptions 加载过滤条件
type LoadOptions struct {
	// Severities 只保留这些级别（空表示全部）
	Severities []string
	// Tags 标签过滤（命中任意一个即可）
	Tags []string
	// Keyword 关键字过滤（id/name/tags/author/description 子串，大小写不敏感）
	Keyword string
	// MaxPocs 最多加载多少条（0 不限）
	MaxPocs int
	// AllowOOB 是否允许加载依赖反连（OOB）的模板。
	// 只有配置了 -oob-server（本地 mock 或内网自建收集器）时才应为真：
	// 没有收集器时这些模板“跑得起来但永远不会命中”，跳过更诚实。
	AllowOOB bool
	// AllowDNSOOB 反连域名后缀是否已配置（-oob-dns-suffix）。
	// 本地 mock 只有 HTTP：没配后缀时，只引用 {{oob.DNS}} 的模板无法被验证，
	// 这里直接跳过并给出原因，避免“扫了 1600 条、命中永远 0”。
	AllowDNSOOB bool
}

// Skip 被跳过的模板及原因
type Skip struct {
	File   string
	ID     string
	Reason string
}

// Collection 加载结果
type Collection struct {
	Pocs    []*Poc
	Skipped []Skip
	Files   int
	// Filtered 被 -pocsev/-poctag/-pockw 过滤掉的条数。
	// 单列一个计数而不是塞进 Skipped：1654 条模板按级别过滤会"跳过"上千条，
	// 逐条记进 Skipped 既占内存又会把 ReasonSummary 刷成一堆噪音；
	// 但过滤到 0 条时必须能说清"是过滤条件把模板全排除了"。
	Filtered int
}

// Count 已加载模板数
func (c *Collection) Count() int {
	if c == nil {
		return 0
	}
	return len(c.Pocs)
}

// ReasonSummary 汇总跳过原因（同名原因合并计数），便于启动日志一行说清。
func (c *Collection) ReasonSummary() string {
	if c == nil || len(c.Skipped) == 0 {
		return ""
	}
	count := map[string]int{}
	var order []string
	for _, s := range c.Skipped {
		key := s.Reason
		if i := strings.Index(key, "："); i > 0 {
			key = key[:i]
		}
		if _, ok := count[key]; !ok {
			order = append(order, key)
		}
		count[key]++
	}
	parts := make([]string, 0, len(order))
	for _, k := range order {
		parts = append(parts, fmt.Sprintf("%s×%d", k, count[k]))
	}
	return strings.Join(parts, "，")
}

// LoadPath 加载文件或目录下的全部模板（递归）。
func LoadPath(path string, opt LoadOptions) (*Collection, error) {
	col := &Collection{}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("读取 PoC 路径失败 %s: %w", path, err)
	}
	var files []string
	if st.IsDir() {
		err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == ".idea" || strings.HasPrefix(name, "._") {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext == ".yaml" || ext == ".yml" {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("遍历 PoC 目录失败 %s: %w", path, err)
		}
	} else {
		files = append(files, path)
	}
	sort.Strings(files)

	seen := make(map[string]string, len(files))
	for _, f := range files {
		col.Files++
		p, err := ParseFile(f)
		if err != nil {
			col.Skipped = append(col.Skipped, Skip{File: f, Reason: "解析失败：" + err.Error()})
			continue
		}
		if p.NeedsJS() {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "依赖 javascript 规则（本工具不内置 JS 运行时）"})
			continue
		}
		if p.NeedsGo() {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "依赖 gopoc/go 脚本"})
			continue
		}
		if p.NeedsOOB() {
			// 反连模板不是“不能用”，而是需要一侧收集器：没有 -oob-server 时
			// 请求发得出去、命中永远等不到，跑它只会白白拉长扫描时间。
			p.RequiresOOB = true
			if !opt.AllowOOB {
				col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "依赖反连平台（未启用 -oob-server 时不可用）"})
				continue
			}
			// 只有 HTTP 收集器时，纯 DNS 外带（JNDI/ping/nslookup）验不回来：
			// 这类模板跳过并说明原因，而不是让它在扫描阶段空跑。
			if useHTTP, useDNS := p.OOBRefs(); useDNS && !useHTTP && !opt.AllowDNSOOB {
				col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "只依赖 DNS 反连（需 -oob-dns-suffix 指向可控权威域名）"})
				continue
			}
		}
		if fn := p.UsesUnsupportedFunc(); fn != "" {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "依赖未实现的表达式函数：" + fn})
			continue
		}
		if problems := p.Validate(); len(problems) > 0 {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: "校验失败：" + strings.Join(problems, "; ")})
			continue
		}
		if prev, dup := seen[p.ID]; dup {
			col.Skipped = append(col.Skipped, Skip{File: f, ID: p.ID, Reason: fmt.Sprintf("id 重复（已使用 %s）", prev)})
			continue
		}
		// 先按 id 去重（与过滤条件无关，保证“哪个文件胜出”只由路径顺序决定），
		// 再套过滤条件，避免过滤器改变去重结果。
		seen[p.ID] = f
		if !matchFilter(p, opt) {
			col.Filtered++
			continue
		}
		p.File = f
		col.Pocs = append(col.Pocs, p)
	}

	sort.SliceStable(col.Pocs, func(i, j int) bool {
		wi, wj := col.Pocs[i].SeverityOf().Weight(), col.Pocs[j].SeverityOf().Weight()
		if wi != wj {
			return wi > wj
		}
		return col.Pocs[i].ID < col.Pocs[j].ID
	})
	if opt.MaxPocs > 0 && len(col.Pocs) > opt.MaxPocs {
		col.Pocs = col.Pocs[:opt.MaxPocs]
	}
	return col, nil
}

func matchFilter(p *Poc, opt LoadOptions) bool {
	if len(opt.Severities) > 0 {
		want := false
		sev := strings.ToLower(string(p.SeverityOf()))
		for _, s := range opt.Severities {
			if strings.ToLower(strings.TrimSpace(s)) == sev {
				want = true
				break
			}
		}
		if !want {
			return false
		}
	}
	if len(opt.Tags) > 0 {
		want := false
		for _, t := range opt.Tags {
			if p.HasTag(t) {
				want = true
				break
			}
		}
		if !want {
			return false
		}
	}
	if kw := strings.TrimSpace(opt.Keyword); kw != "" {
		hay := strings.ToLower(strings.Join([]string{
			p.ID, p.Info.Name, strings.Join(p.Tags, ","), p.Info.Author, p.Info.Description,
		}, "\n"))
		if !strings.Contains(hay, strings.ToLower(kw)) {
			return false
		}
	}
	return true
}

// ParseFile 解析单个模板文件。
func ParseFile(path string) (*Poc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, path)
}

// Parse 从字节流解析模板。
//
// 支持三种格式，按结构自动识别（不看文件名后缀）：
//   - Lscan / xray v2（有 rules）；
//   - afrog（结构与 xray 接近，rules+expression，走同一条路径）；
//   - nuclei（有 http/requests 段、没有 rules），由 nuclei.go 适配。
func Parse(data []byte, file string) (*Poc, error) {
	// nuclei 判定要放在 xray 解析之前：nuclei 模板同样有 id/info，
	// 先按 xray 解析会得到"有 id 但没有 rules"的结果，报出来的错误对用户毫无意义。
	if isNucleiTemplate(data) {
		return convertNuclei(data, file)
	}

	var rp rawPoc
	if err := yaml.Unmarshal(data, &rp); err != nil {
		return nil, err
	}
	if rp.ID == "" && rp.Info.Name == "" && !hasRules(rp.Rules) {
		return nil, fmt.Errorf("不是有效的 PoC（缺少 id/info/rules）")
	}
	p, err := convert(&rp, file)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func hasRules(n yaml.Node) bool {
	n = resolve(n)
	return n.Kind == yaml.MappingNode && len(n.Content) > 0
}

func convert(rp *rawPoc, file string) (*Poc, error) {
	p := &Poc{
		ID:         strings.TrimSpace(rp.ID),
		Transport:  strings.TrimSpace(rp.Transport),
		Expression: strings.TrimSpace(rp.Expression),
		Info:       rp.Info,
		File:       file,
	}
	if p.ID == "" {
		p.ID = strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	}
	p.Severity = ParseSeverity(rp.Info.Severity)
	p.Tags = splitTags(rp.Info.Tags)

	set, err := parseVars(rp.Set)
	if err != nil {
		return nil, fmt.Errorf("解析 set 失败: %w", err)
	}
	p.Set = set

	payloads, err := parsePayloads(rp.Payloads)
	if err != nil {
		return nil, fmt.Errorf("解析 payloads 失败: %w", err)
	}
	p.Payloads = payloads

	rules, err := parseRules(rp.Rules)
	if err != nil {
		return nil, fmt.Errorf("解析 rules 失败: %w", err)
	}
	p.Rules = rules

	exts, err := parseExtractorsNode(rp.Extractors, false)
	if err != nil {
		return nil, fmt.Errorf("解析 extractors 失败: %w", err)
	}
	legacy, err := parseLegacyExtractorNode(rp.Extractor)
	if err != nil {
		return nil, fmt.Errorf("解析 extractor 失败: %w", err)
	}
	p.Extractors = append(exts, legacy...)
	return p, nil
}

func splitTags(s string) []string {
	var out []string
	for _, t := range strings.Split(s, ",") {
		t = strings.TrimSpace(t)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// resolve 解开 document 包装
func resolve(n yaml.Node) yaml.Node {
	if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		return *n.Content[0]
	}
	return n
}

func isZeroNode(n yaml.Node) bool {
	n = resolve(n)
	return n.Kind == 0 && n.Value == "" && len(n.Content) == 0
}

// mapPairs 返回有序键值对
func mapPairs(n yaml.Node) ([][2]*yaml.Node, error) {
	n = resolve(n)
	if n.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("期望 mapping，实际是 kind=%d", n.Kind)
	}
	if len(n.Content)%2 != 0 {
		return nil, fmt.Errorf("mapping 内容不完整")
	}
	pairs := make([][2]*yaml.Node, 0, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		pairs = append(pairs, [2]*yaml.Node{n.Content[i], n.Content[i+1]})
	}
	return pairs, nil
}

func nodeString(n *yaml.Node) string {
	if n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// parseVars 解析 set / payloads 这类有序映射
func parseVars(n yaml.Node) ([]SetVar, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	pairs, err := mapPairs(n)
	if err != nil {
		return nil, err
	}
	out := make([]SetVar, 0, len(pairs))
	for _, kv := range pairs {
		key := nodeString(kv[0])
		val, err := nodeToValue(kv[1])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		out = append(out, SetVar{Key: key, Value: val})
	}
	return out, nil
}

// nodeToValue 把 yaml 节点转成变量值：标量→string/int/bool，序列→[]any
func nodeToValue(n *yaml.Node) (any, error) {
	nn := *n
	switch nn.Kind {
	case yaml.ScalarNode:
		// 字符串一律保留原文：它可能是表达式（randomLowercase(6)），由执行器求值
		if nn.Tag == "!!str" || nn.Tag == "!!timestamp" || nn.Tag == "" {
			return nn.Value, nil
		}
		var v any
		if err := nn.Decode(&v); err != nil {
			return nil, err
		}
		return v, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(nn.Content))
		for _, c := range nn.Content {
			v, err := nodeToValue(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := make(map[string]any, len(nn.Content)/2)
		for i := 0; i < len(nn.Content); i += 2 {
			v, err := nodeToValue(nn.Content[i+1])
			if err != nil {
				return nil, err
			}
			out[nodeString(nn.Content[i])] = v
		}
		return out, nil
	default:
		return nil, fmt.Errorf("不支持的节点类型 kind=%d", nn.Kind)
	}
}

// parsePayloads 兼容两种写法：
//
//	payloads:
//	  continue: false
//	  payloads:
//	    p: [1,2]
//
// 以及直接：
//
//	payloads:
//	  p: [1,2]
func parsePayloads(n yaml.Node) ([]SetVar, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	nn := resolve(n)
	if nn.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("payloads 必须是 mapping")
	}
	// 判断是否是带 continue/payloads 的包装结构
	for i := 0; i < len(nn.Content); i += 2 {
		key := nodeString(nn.Content[i])
		if key == "payloads" && nn.Content[i+1].Kind == yaml.MappingNode {
			return parseVars(*nn.Content[i+1])
		}
	}
	return parseVars(nn)
}

func parseRules(n yaml.Node) ([]Rule, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	pairs, err := mapPairs(n)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(pairs))
	for _, kv := range pairs {
		key := nodeString(kv[0])
		var rr rawRule
		if err := kv[1].Decode(&rr); err != nil {
			return nil, fmt.Errorf("规则 %s: %w", key, err)
		}
		rule, err := convertRule(key, &rr)
		if err != nil {
			return nil, fmt.Errorf("规则 %s: %w", key, err)
		}
		out = append(out, rule)
	}
	return out, nil
}

func convertRule(key string, rr *rawRule) (Rule, error) {
	r := Rule{
		Key:            key,
		Expression:     strings.TrimSpace(rr.Expression),
		Expressions:    rr.Expressions,
		StopIfMatch:    rr.StopIfMatch,
		StopIfMismatch: rr.StopIfMismatch,
		BeforeSleep:    rr.BeforeSleep,
		Search:         rr.Search,
	}
	req, err := convertRequest(rr.Request)
	if err != nil {
		return r, err
	}
	r.Request = req

	out, err := parseLegacyExtractorNode(rr.Output)
	if err != nil {
		return r, fmt.Errorf("output: %w", err)
	}
	r.Output = out

	exts, err := parseExtractorsNode(rr.Extractors, false)
	if err != nil {
		return r, fmt.Errorf("extractors: %w", err)
	}
	legacy, err := parseLegacyExtractorNode(rr.Extractor)
	if err != nil {
		return r, fmt.Errorf("extractor: %w", err)
	}
	r.Extractors = append(exts, legacy...)

	brute, err := parseBrute(rr.Brute)
	if err != nil {
		return r, fmt.Errorf("brute: %w", err)
	}
	r.Brute = brute
	return r, nil
}

func convertRequest(n yaml.Node) (Request, error) {
	var out Request
	if isZeroNode(n) {
		return out, nil
	}
	var rr rawRequest
	if err := n.Decode(&rr); err != nil {
		return out, err
	}
	out.Type = strings.ToLower(strings.TrimSpace(rr.Type))
	out.Host = rr.Host
	out.Port = rr.Port
	out.Data = rr.Data
	out.DataType = strings.ToLower(strings.TrimSpace(rr.DataType))
	out.ReadSize = rr.ReadSize
	out.ReadTimeout = rr.ReadTimeout
	out.Raw = rr.Raw
	out.Method = strings.TrimSpace(rr.Method)
	out.Path = rr.Path
	// 兼容把路径写在 method 里的上游模板（method: /group1/upload）
	if strings.TrimSpace(out.Path) == "" && strings.HasPrefix(out.Method, "/") {
		out.Path = out.Method
		out.Method = "GET"
	}
	out.Body = rr.Body
	out.FollowRedirects = rr.FollowRedirects

	if !isZeroNode(rr.Headers) {
		pairs, err := mapPairs(rr.Headers)
		if err != nil {
			return out, fmt.Errorf("headers: %w", err)
		}
		for _, kv := range pairs {
			out.Headers = append(out.Headers, Header{Key: nodeString(kv[0]), Value: nodeString(kv[1])})
		}
	}
	for _, s := range rr.Steps {
		step := Step{}
		if s.Write != nil {
			step.Write = &WriteStep{Data: s.Write.Data, DataType: strings.ToLower(strings.TrimSpace(s.Write.DataType))}
		}
		if s.Read != nil {
			step.Read = &ReadStep{
				ReadSize:    s.Read.ReadSize,
				ReadTimeout: s.Read.ReadTimeout,
				ReadUntil:   s.Read.ReadUntil,
				ReadType:    s.Read.ReadType,
				SaveAs:      s.Read.SaveAs,
			}
		}
		if step.Write == nil && step.Read == nil {
			continue
		}
		out.Steps = append(out.Steps, step)
	}
	return out, nil
}

func parseBrute(n yaml.Node) (Brute, error) {
	var b Brute
	if isZeroNode(n) {
		return b, nil
	}
	pairs, err := mapPairs(n)
	if err != nil {
		return b, err
	}
	for _, kv := range pairs {
		key := nodeString(kv[0])
		switch strings.ToLower(key) {
		case "mode":
			b.Mode = strings.ToLower(nodeString(kv[1]))
		case "commit":
			b.Commit = strings.ToLower(nodeString(kv[1]))
		case "continue":
			var v bool
			if err := kv[1].Decode(&v); err == nil {
				b.Continue = v
			}
		default:
			val, err := nodeToValue(kv[1])
			if err != nil {
				return b, fmt.Errorf("%s: %w", key, err)
			}
			b.Vars = append(b.Vars, SetVar{Key: key, Value: val})
		}
	}
	if b.Commit == "" {
		b.Commit = "winner"
	}
	// 兼容 pitchfork 拼写
	if b.Mode == "pitchfork" {
		b.Mode = "pitchfork"
	}
	return b, nil
}

// parseExtractorsNode 解析 extractors：支持序列、单个 mapping、以及旧式 name->expr mapping。
func parseExtractorsNode(n yaml.Node, legacyOnly bool) ([]Extractor, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	nn := resolve(n)
	switch nn.Kind {
	case yaml.SequenceNode:
		var out []Extractor
		for _, item := range nn.Content {
			list, err := parseExtractorItem(item)
			if err != nil {
				return nil, err
			}
			out = append(out, list...)
		}
		return out, nil
	case yaml.MappingNode:
		// 单个 extractor 或者旧式 name->expr
		if isTypedExtractor(nn) {
			return parseExtractorItem(&nn)
		}
		return parseLegacyExtractorNode(nn)
	default:
		return nil, fmt.Errorf("extractors 必须是列表或 mapping")
	}
}

func isTypedExtractor(n yaml.Node) bool {
	for i := 0; i < len(n.Content); i += 2 {
		key := nodeString(n.Content[i])
		switch key {
		case "name", "type", "part", "regex", "group", "all", "path", "key", "value":
			return true
		}
	}
	return false
}

func parseExtractorItem(n *yaml.Node) ([]Extractor, error) {
	nn := resolve(*n)
	var re rawExtractor
	if err := nn.Decode(&re); err != nil {
		return nil, err
	}
	if !isZeroNode(re.Extractor) {
		// type: word 的嵌套写法是「变量名 → 字面量」，不是表达式
		if strings.EqualFold(strings.TrimSpace(re.Type), "word") {
			return parseWordExtractorNode(re.Extractor)
		}
		return parseLegacyExtractorNode(re.Extractor)
	}
	e := Extractor{
		Name:  strings.TrimSpace(re.Name),
		Type:  strings.ToLower(strings.TrimSpace(re.Type)),
		Part:  strings.ToLower(strings.TrimSpace(re.Part)),
		Regex: re.Regex,
		Group: re.Group,
		All:   re.All,
		Path:  re.Path,
		Key:   re.Key,
		Value: re.Value,
	}
	if e.Type == "" {
		// 按字段推断类型（与主流模板的迁移逻辑一致）
		switch {
		case e.Regex != "":
			e.Type = "regex"
		case e.Path != "":
			e.Type = "json"
		case e.Key != "":
			e.Type = "kval"
		case e.Value != "":
			e.Type = "cel"
		default:
			e.Type = "regex"
		}
	}
	return []Extractor{e}, nil
}

// parseWordExtractorNode 解析 type: word 的嵌套写法：
//
//	extractors:
//	  - type: word
//	    extractor:
//	      admin: "/arcgis/admin/login"
func parseWordExtractorNode(n yaml.Node) ([]Extractor, error) {
	pairs, err := mapPairs(n)
	if err != nil {
		return nil, err
	}
	out := make([]Extractor, 0, len(pairs))
	for _, kv := range pairs {
		val := resolve(*kv[1])
		if val.Kind != yaml.ScalarNode {
			continue
		}
		out = append(out, Extractor{Name: nodeString(kv[0]), Type: "literal", Value: val.Value})
	}
	return out, nil
}

// parseLegacyExtractorNode 解析旧式 extractor/output：
//
//	output:
//	  token: response.body.bsubmatch(b'"token":"([^"]+)"')[1]
func parseLegacyExtractorNode(n yaml.Node) ([]Extractor, error) {
	if isZeroNode(n) {
		return nil, nil
	}
	nn := resolve(n)
	if nn.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("旧式提取器必须是 mapping")
	}
	pairs, err := mapPairs(nn)
	if err != nil {
		return nil, err
	}
	out := make([]Extractor, 0, len(pairs))
	for _, kv := range pairs {
		name := nodeString(kv[0])
		val := resolve(*kv[1])
		switch val.Kind {
		case yaml.ScalarNode:
			expr := val.Value
			typ := "cel"
			switch strings.ToLower(val.Tag) {
			case "!!int", "!!float", "!!bool":
				typ = "literal"
			}
			out = append(out, Extractor{Name: name, Type: typ, Value: expr})
		case yaml.MappingNode:
			list, err := parseExtractorItem(&val)
			if err != nil {
				return nil, err
			}
			for _, e := range list {
				if e.Name == "" {
					e.Name = name
				}
				out = append(out, e)
			}
		default:
			return nil, fmt.Errorf("%s: 不支持的提取器写法", name)
		}
	}
	return out, nil
}
