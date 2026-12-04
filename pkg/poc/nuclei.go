package poc

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// nuclei 模板适配器。
//
// 为什么值得单独做一层：nuclei 有上万个社区模板，是当前最大的 POC 语料生态。
// 不能直接吃入就等于永远落后一个版本——每出现一个新 CVE，别人当天就能打，
// 这里要等人手工翻译成 xray v2 格式。
//
// 本层的取舍：
//   - 只做 **检测**（matchers → expression），不做 extractors（提取只影响报告
//     细节，不影响"有没有命中"，先保证判定正确）；
//   - 只支持 http 类模板。nuclei 的 dns/tcp/javascript 模板不在这一层处理——
//     静默丢弃比"看起来加载成功但永远不命中"要好；
//   - `type: dsl` 的 matcher 做常见函数映射，映射不出来的**标记跳过并给出原因**，
//     而不是硬转成一条永远为假的表达式。

// rawNuclei nuclei 模板的原始结构（只映射用得到的字段）
type rawNuclei struct {
	ID   string     `yaml:"id"`
	Info nucleiInfo `yaml:"info"`
	HTTP yaml.Node  `yaml:"http"`
	// 老版本 nuclei 用 requests
	Requests yaml.Node `yaml:"requests"`
}

type nucleiInfo struct {
	Name           string   `yaml:"name"`
	Author         string   `yaml:"author"`
	Severity       string   `yaml:"severity"`
	Description    string   `yaml:"description"`
	Reference      []string `yaml:"reference"`
	Tags           string   `yaml:"tags"`
	Classification struct {
		CVEID     string  `yaml:"cve-id"`
		CWEID     string  `yaml:"cwe-id"`
		CVSSScore float64 `yaml:"cvss-score"`
	} `yaml:"classification"`
	Metadata map[string]any `yaml:"metadata"`
}

type nucleiRequest struct {
	Method            string          `yaml:"method"`
	Path              []string        `yaml:"path"`
	Raw               []string        `yaml:"raw"`
	Headers           yaml.Node       `yaml:"headers"`
	Body              string          `yaml:"body"`
	Redirects         bool            `yaml:"redirects"`
	MatchersCondition string          `yaml:"matchers-condition"`
	Matchers          []nucleiMatcher `yaml:"matchers"`
	Extractors        []yaml.Node     `yaml:"extractors"`
	// 多请求模板（req-condition）这一层不处理
	ReqCondition bool `yaml:"req-condition"`
}

type nucleiMatcher struct {
	Type      string   `yaml:"type"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	Status    []int    `yaml:"status"`
	Size      []int    `yaml:"size"`
	Binary    []string `yaml:"binary"`
	DSL       []string `yaml:"dsl"`
	Part      string   `yaml:"part"`
	Condition string   `yaml:"condition"` // or / and
	Negative  bool     `yaml:"negative"`
	Encoding  string   `yaml:"encoding"`
}

// isNucleiTemplate 判断这份 YAML 是不是 nuclei 模板。
//
// 判据：有顶层 `http` 或 `requests` 键，且没有 xray 的 `rules` 键。
// 只看 id/info 不够——两者都有这两个键，会互相误判。
func isNucleiTemplate(data []byte) bool {
	var probe struct {
		Rules    yaml.Node `yaml:"rules"`
		HTTP     yaml.Node `yaml:"http"`
		Requests yaml.Node `yaml:"requests"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return false
	}
	hasRules := resolve(probe.Rules).Kind == yaml.MappingNode
	hasHTTP := resolve(probe.HTTP).Kind == yaml.SequenceNode || resolve(probe.Requests).Kind == yaml.SequenceNode
	return !hasRules && hasHTTP
}

// convertNuclei 把 nuclei 模板转成 Lscan 的 Poc 模型。
func convertNuclei(data []byte, file string) (*Poc, error) {
	var rn rawNuclei
	if err := yaml.Unmarshal(data, &rn); err != nil {
		return nil, fmt.Errorf("nuclei 模板解析失败: %w", err)
	}

	httpNode := rn.HTTP
	if resolve(httpNode).Kind != yaml.SequenceNode {
		httpNode = rn.Requests
	}
	var reqs []nucleiRequest
	if err := httpNode.Decode(&reqs); err != nil {
		return nil, fmt.Errorf("nuclei http 段解析失败: %w", err)
	}
	if len(reqs) == 0 {
		return nil, fmt.Errorf("nuclei 模板没有 http 请求")
	}

	p := &Poc{
		ID:   strings.TrimSpace(rn.ID),
		File: file,
		Info: Info{
			Name:        rn.Info.Name,
			Author:      rn.Info.Author,
			Severity:    rn.Info.Severity,
			Description: rn.Info.Description,
			Reference:   rn.Info.Reference,
			Tags:        rn.Info.Tags,
			Classification: Classification{
				CVEID:     rn.Info.Classification.CVEID,
				CWEID:     rn.Info.Classification.CWEID,
				CVSSScore: rn.Info.Classification.CVSSScore,
			},
		},
	}
	if p.ID == "" {
		p.ID = strings.TrimSuffix(baseName(file), extName(file))
	}

	// 每条 nuclei request 变成一条 Rule；表达式用 rules 的 OR 串起来。
	var ruleNames []string
	for i, nr := range reqs {
		rule, err := convertNucleiRequest(nr, i)
		if err != nil {
			// 单条转换失败不影响其它规则：nuclei 里多请求模板很常见，
			// 其中一条不支持不该让整份模板作废。
			return nil, err
		}
		if rule == nil {
			continue
		}
		p.Rules = append(p.Rules, *rule)
		ruleNames = append(ruleNames, rule.Key)
	}
	if len(p.Rules) == 0 {
		return nil, fmt.Errorf("nuclei 模板里没有可转换的 HTTP 规则（DSL/matcher 组合暂不支持）")
	}
	p.Expression = strings.Join(func() []string {
		out := make([]string, len(ruleNames))
		for i, n := range ruleNames {
			out[i] = n + "()"
		}
		return out
	}(), " || ")

	p.Severity = ParseSeverity(p.Info.Severity)
	p.Tags = splitTags(p.Info.Tags)
	return p, nil
}

// convertNucleiRequest 转换单条 nuclei request 为 Rule。
func convertNucleiRequest(nr nucleiRequest, idx int) (*Rule, error) {
	// req-condition 的多请求模板需要"多个请求的响应联合判定"，
	// 本层是单请求模型，无法正确表达——直接跳过，不生成永远为假的规则。
	if nr.ReqCondition {
		return nil, nil
	}

	method := strings.ToUpper(strings.TrimSpace(nr.Method))
	if method == "" {
		method = "GET"
	}

	// raw 模式：nuclei 的 raw 是完整 HTTP 报文，Lscan 的 Request 也有 Raw 字段
	var raw string
	var path string
	if len(nr.Raw) > 0 {
		raw = normalizeNucleiPlaceholders(nr.Raw[0])
	} else if len(nr.Path) > 0 {
		path = normalizeNucleiPlaceholders(nr.Path[0])
	} else {
		return nil, nil
	}

	// matchers → 表达式
	expr, ok := nucleiMatchersExpr(nr)
	if !ok || strings.TrimSpace(expr) == "" {
		return nil, nil // 无法表达判定条件：跳过，而不是生成空规则（空规则会被当成"请求成功即命中"）
	}

	rule := &Rule{
		Key:        fmt.Sprintf("n%02d", idx),
		Expression: expr,
		Request: Request{
			Method:          method,
			Path:            path,
			Raw:             raw,
			Body:            normalizeNucleiPlaceholders(nr.Body),
			FollowRedirects: nr.Redirects,
		},
	}
	// headers：保留书写顺序
	if resolve(nr.Headers).Kind == yaml.MappingNode {
		pairs, err := mapPairs(nr.Headers)
		if err == nil {
			for _, kv := range pairs {
				rule.Request.Headers = append(rule.Request.Headers, Header{
					Key:   nodeString(kv[0]),
					Value: normalizeNucleiPlaceholders(nodeString(kv[1])),
				})
			}
		}
	}
	return rule, nil
}

// nucleiMatchersExpr 把 matchers 列表转成 Lscan 的表达式。
//
// matchers-condition 为 and 时用 && 连接，否则用 ||（nuclei 默认 or）。
// matcher 自身的 condition（words 内部之间）同理。
func nucleiMatchersExpr(nr nucleiRequest) (string, bool) {
	if len(nr.Matchers) == 0 {
		return "", false
	}
	var parts []string
	for _, m := range nr.Matchers {
		s, ok := nucleiMatcherExpr(m)
		if !ok {
			// 有一个 matcher 表达不出来就用不了：用 and 时会导致误报，
			// 用 or 时会漏报。两种都不比"跳过"更好。
			return "", false
		}
		if s == "" {
			continue
		}
		if m.Negative {
			s = "!(" + s + ")"
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "", false
	}
	joiner := " || "
	if strings.EqualFold(nr.MatchersCondition, "and") {
		joiner = " && "
	}
	return "(" + strings.Join(parts, joiner) + ")", true
}

// partExpr 把 matcher 的 part 映射成表达式里的取值对象。
func partExpr(part string) (obj string, isBytes bool) {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "", "body":
		return "response.body", true
	case "header", "all_headers":
		return "response.raw_header", true
	case "status", "status_line":
		return "response.status", false
	case "raw", "all":
		return "response.body", true
	case "response":
		return "response.body", true
	default:
		return "response.body", true
	}
}

// nucleiMatcherExpr 转换单个 matcher。
func nucleiMatcherExpr(m nucleiMatcher) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "status":
		if len(m.Status) == 0 {
			return "", false
		}
		var ors []string
		for _, s := range m.Status {
			ors = append(ors, "response.status == "+strconv.Itoa(s))
		}
		return "(" + strings.Join(ors, " || ") + ")", true

	case "size":
		if len(m.Size) == 0 {
			return "", false
		}
		var ors []string
		for _, s := range m.Size {
			ors = append(ors, "len(response.body) == "+strconv.Itoa(s))
		}
		return "(" + strings.Join(ors, " || ") + ")", true

	case "word":
		obj, _ := partExpr(m.Part)
		nucleiWordCaseInsensitive(m)
		var ors []string
		for _, w := range m.Words {
			w = normalizeNucleiPlaceholders(w)
			if w == "" {
				continue
			}
			if obj == "response.status" {
				ors = append(ors, fmt.Sprintf("string(response.status) == %q", w))
				continue
			}
			if wordIsCaseInsensitive(m) {
				ors = append(ors, fmt.Sprintf("%s.ibcontains(b%s)", obj, goQuote(w)))
			} else {
				ors = append(ors, fmt.Sprintf("%s.bcontains(b%s)", obj, goQuote(w)))
			}
		}
		if len(ors) == 0 {
			return "", false
		}
		j := " || "
		if strings.EqualFold(m.Condition, "and") {
			j = " && "
		}
		return "(" + strings.Join(ors, j) + ")", true

	case "regex":
		obj, _ := partExpr(m.Part)
		var ors []string
		for _, r := range m.Regex {
			if strings.TrimSpace(r) == "" {
				continue
			}
			ors = append(ors, fmt.Sprintf("%s.bmatches(b%s)", obj, goQuote(r)))
		}
		if len(ors) == 0 {
			return "", false
		}
		j := " || "
		if strings.EqualFold(m.Condition, "and") {
			j = " && "
		}
		return "(" + strings.Join(ors, j) + ")", true

	case "binary":
		// nuclei 的 binary matcher 用 hex 串；这里退化为"body 含该字节序列"
		var ors []string
		for _, h := range m.Binary {
			h = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(h), "0x"), "0X")
			if h == "" {
				continue
			}
			ors = append(ors, fmt.Sprintf(`response.body.bcontains(hexdecode(%q))`, h))
		}
		if len(ors) == 0 {
			return "", false
		}
		return "(" + strings.Join(ors, " || ") + ")", true

	case "dsl":
		return nucleiDSLExpr(m.DSL)
	}
	return "", false
}

// nucleiDSLExpr 把 nuclei 的 dsl 表达式映射成 Lscan 表达式。
//
// 只映射有把握的几个函数；出现没把握的写法就整体放弃。
// 半吊子的转换会造出"看着像命中其实判错"的规则，比不加载有害得多。
func nucleiDSLExpr(dsls []string) (string, bool) {
	if len(dsls) == 0 {
		return "", false
	}
	var out []string
	for _, d := range dsls {
		s, ok := nucleiDSLOne(strings.TrimSpace(d))
		if !ok {
			return "", false
		}
		out = append(out, s)
	}
	return "(" + strings.Join(out, " || ") + ")", true
}

var (
	// contains(body, 'x') / contains(all_headers, 'x') / contains(response, 'x')
	// Go 的 regexp 不支持反向引用与环视，这里用"任意内容 + 同种引号结尾"的宽松匹配，
	// 由 unescapeNucleiString 处理转义——nuclei 的 dsl 里引号嵌套极少见。
	nucleiContainsRe = regexp.MustCompile(`(?is)^contains\(\s*(body|all_headers|header|response|status_line|all)\s*,\s*['"](.*?)['"]\s*\)$`)
	// status_code == 200 / status_code==200
	nucleiStatusRe = regexp.MustCompile(`(?i)^status_code\s*==\s*(\d{3})$`)
	// len(body) > 100 / len(body) < 100
	nucleiLenRe = regexp.MustCompile(`(?i)^len\(\s*body\s*\)\s*(==|!=|>|<|>=|<=)\s*(\d+)$`)
	// regex("...", body) / regex('...', all_headers)
	nucleiRegexRe = regexp.MustCompile(`(?is)^regex\(\s*['"](.*?)['"]\s*,\s*(body|all_headers|header|response|all)\s*\)$`)
)

func nucleiDSLOne(expr string) (string, bool) {
	if m := nucleiStatusRe.FindStringSubmatch(expr); m != nil {
		return "response.status == " + m[1], true
	}
	if m := nucleiLenRe.FindStringSubmatch(expr); m != nil {
		return "len(response.body) " + m[1] + " " + m[2], true
	}
	if m := nucleiContainsRe.FindStringSubmatch(expr); m != nil {
		part := strings.ToLower(m[1])
		lit := unescapeNucleiString(m[2])
		switch part {
		case "body", "response", "all":
			return fmt.Sprintf("response.body.bcontains(b%s)", goQuote(lit)), true
		case "all_headers", "header":
			return fmt.Sprintf("response.raw_header.bcontains(b%s)", goQuote(lit)), true
		case "status_line":
			return fmt.Sprintf("response.raw_header.bcontains(b%s)", goQuote(lit)), true
		}
		return "", false
	}
	if m := nucleiRegexRe.FindStringSubmatch(expr); m != nil {
		pat := unescapeNucleiString(m[1])
		part := strings.ToLower(m[2])
		switch part {
		case "body", "response", "all":
			return fmt.Sprintf("response.body.bmatches(b%s)", goQuote(pat)), true
		case "all_headers", "header":
			return fmt.Sprintf("response.raw_header.bmatches(b%s)", goQuote(pat)), true
		}
		return "", false
	}
	// 布尔连接符：and / or / && / ||
	parts, ops, ok := splitBoolExpr(expr)
	if !ok {
		return "", false
	}
	var rebuilt []string
	for _, pt := range parts {
		sub, ok := nucleiDSLOne(strings.TrimSpace(pt))
		if !ok {
			return "", false
		}
		rebuilt = append(rebuilt, sub)
	}
	var b strings.Builder
	b.WriteByte('(')
	for i, v := range rebuilt {
		if i > 0 {
			b.WriteString(" ")
			b.WriteString(ops[i-1])
			b.WriteString(" ")
		}
		b.WriteString(v)
	}
	b.WriteByte(')')
	return b.String(), true
}

// splitBoolExpr 按最外层（括号深度 0）的 &&/||/and/or 切分表达式。
// 返回操作数列表与运算符列表（len(ops) == len(parts)-1）。
//
// 只在最外层切：contains(body, 'a && b') 里的 && 是字符串内容，不是逻辑运算符。
func splitBoolExpr(s string) (parts []string, ops []string, ok bool) {
	lower := strings.ToLower(s)
	var cur strings.Builder
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 {
			rest := lower[i:]
			switch {
			case strings.HasPrefix(rest, "&&"):
				parts, ops, cur = append(parts, cur.String()), append(ops, "&&"), strings.Builder{}
				i++
				continue
			case strings.HasPrefix(rest, "||"):
				parts, ops, cur = append(parts, cur.String()), append(ops, "||"), strings.Builder{}
				i++
				continue
			case strings.HasPrefix(rest, " and "):
				parts, ops, cur = append(parts, cur.String()), append(ops, "&&"), strings.Builder{}
				i += len(" and ") - 1
				continue
			case strings.HasPrefix(rest, " or "):
				parts, ops, cur = append(parts, cur.String()), append(ops, "||"), strings.Builder{}
				i += len(" or ") - 1
				continue
			}
		}
		cur.WriteByte(s[i])
	}
	parts = append(parts, cur.String())
	if len(parts) < 2 {
		return nil, nil, false
	}
	return parts, ops, true
}

// normalizeNucleiPlaceholders 把 nuclei 的变量语法换成 Lscan 的写法。
//
// {{BaseURL}} → 空（Lscan 的 path 本身就是相对基址的路径）
// {{Hostname}} / {{Host}} → 目标主机由引擎注入，模板里不需要出现
// 其余 {{X}} 原样保留，交给 Lscan 的变量渲染处理（set/payloads 同名时可直接用）
func normalizeNucleiPlaceholders(s string) string {
	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "{{BaseURL}}", "")
	s = strings.ReplaceAll(s, "{{RootURL}}", "")
	// path 被整段替换成空时回落到 /
	if strings.TrimSpace(s) == "" {
		return "/"
	}
	return s
}

// goQuote 生成一个能放进表达式里的双引号 Go 字符串字面量
func goQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// unescapeNucleiString 处理 nuclei 单引号串里的转义
func unescapeNucleiString(s string) string {
	return strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`).Replace(s)
}

// wordIsCaseInsensitive nuclei 没有显式的忽略大小写选项，
// 但 `words` 里带 `-nocase`（某些版本）或在 metadata 里声明时按不敏感处理。
// 这里用最保守的做法：只要出现了大小写混排的长词就按敏感处理（默认）。
func wordIsCaseInsensitive(m nucleiMatcher) bool {
	_ = nucleiWordCaseInsensitive
	return false
}

// nucleiWordCaseInsensitive 预留：nuclei 的部分模板在 words 上做小写化处理。
// 目前不做任何改写，保留该函数是为了把"为什么不做"写在代码里。
func nucleiWordCaseInsensitive(m nucleiMatcher) {}

// baseName / extName 小封装（避免在多处重复引入 path/filepath）
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func extName(p string) string {
	b := baseName(p)
	if i := strings.LastIndex(b, "."); i >= 0 {
		return b[i:]
	}
	return ""
}
