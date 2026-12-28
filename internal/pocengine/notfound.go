package pocengine

import (
	"regexp"
	"strings"

	"Lscan/pkg/poc"
)

// 404 是内网扫描里最常见的一类“软 404”：反向代理、SPA 回退页、统一错误页
// 会把任意路径都回成 404，但正文往往带着首页脚本、报错细节，甚至原样回显请求。
// 语料里大量模板只写了正文特征（response.body.bcontains(...)），没有同时约束
// 状态码；这类规则一旦拿 404 的正文求值，就会把一个“查无此页”报成攻击成功。
//
// 这里的口径是：404 响应本身不是漏洞证据，除非判定式**显式区分了状态码**
// （如 status == 404、status != 200、status >= 400），或者是带外反连（OOB）
// 这种与 HTTP 状态无关的独立证据。仅仅写 response.status != 0 / status >= 200
// 这类“有响应就算过”的条件不算显式接受 404。
//
// 注意不能一刀切地把所有 404 判空：语料里确实有漏洞的验证依赖 404，例如
// ThinkPHP 调试页、JumpServer 未授权、Shiro 过滤链等，模板明确写了 status == 404
// 时必须保留。
const statusNotFound = 404

// hitKind 是一条规则在原始布尔求值为真之后，证据的可信分类。
type hitKind int

const (
	// hitNone 原始为真但不可作为命中（典型：404 上的无状态码正文匹配）。
	hitNone hitKind = iota
	// hitTrusted 有可信证据：非 404 响应、显式接受 404、或 OOB 回连。
	hitTrusted
	// hitNeutral 常量 true：只是多步模板里的“请求已发出”前置门，
	// 可以在 404 上继续参与 && 链，但单独不能构成命中。
	hitNeutral
)

// lastStatus 返回最近一次 HTTP 响应的状态码；没有响应时为 0。
func (r *runner) lastStatus() int {
	if r.lastResp == nil {
		return 0
	}
	return int(toInt(r.lastResp["status"]))
}

func ruleSources(rule poc.Rule) []string {
	if len(rule.Expressions) > 0 {
		return rule.Expressions
	}
	return []string{rule.Expression}
}

// stripExprLiterals 去掉表达式里的字符串字面量，避免把正文特征里的
// "status == 404" 之类误当成真实的状态码判断。
func stripExprLiterals(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	var quote byte
	for i := 0; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(src) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

var (
	// response.status == 404 / 404 == response.status / status != 404 不算正向接受
	statusEq404Re = regexp.MustCompile(`(?:\bstatus|\bstatus_code)\s*==\s*404\b|\b404\s*==\s*(?:response\.)?(?:status|status_code)\b`)
	// response.status in [200, 404] / status_code in [404]
	statusIn404Re = regexp.MustCompile(`(?:\bstatus|\bstatus_code)\s+in\s*\[([^\]]*)\]`)
)

// names404 判断表达式是否正向列出了 404（status == 404 或 status in [...404...]）。
func names404(src string) bool {
	code := stripExprLiterals(src)
	if statusEq404Re.MatchString(code) {
		return true
	}
	for _, m := range statusIn404Re.FindAllStringSubmatch(code, -1) {
		for _, part := range strings.Split(m[1], ",") {
			if strings.TrimSpace(part) == "404" {
				return true
			}
		}
	}
	return false
}

// isConstTrueExpr 判断源码是否就是常量 true（允许外层括号）。
func isConstTrueExpr(src string) bool {
	s := strings.TrimSpace(src)
	for len(s) > 1 && s[0] == '(' && s[len(s)-1] == ')' {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return strings.EqualFold(s, "true")
}

// evalSourceWithStatus 用同一份变量、但把 response.status 换成 status 试算。
// 用来判断判定式是否真的依赖状态码：若换成 200 仍然为真，说明它仅凭正文也会命中，
// 那么它在 404 上为真就不能证明模板有意接受 404。
func (r *runner) evalSourceWithStatus(src string, status int) bool {
	src = strings.TrimSpace(src)
	if src == "" {
		return false
	}
	prog, err := getProgram(src)
	if err != nil {
		return false
	}
	env := make(map[string]any, len(r.vars)+1)
	for k, v := range r.vars {
		env[k] = v
	}
	probe := make(map[string]any, 8)
	if cur, ok := r.vars["response"].(map[string]any); ok {
		for k, v := range cur {
			probe[k] = v
		}
	}
	probe["status"] = int64(status)
	env["response"] = probe
	v, err := prog.Eval(env)
	if err != nil {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}

// ruleExprTrusts404 判断规则是否在状态码上明确区别于普通成功响应。
//
// 为了不被 content-only 的正文匹配骗过，探测时只改状态码、正文与其它变量保持不变：
//   - 显式写了 status == 404 / in [...404...] → 信任；
//   - 换成 200 后不再为真（status != 200、status >= 400 等）→ 说明条件确实在筛状态码，信任；
//   - 换成 200 仍为真（无状态约束、status != 0、status >= 200 等）→ 不信任。
//
// expressions 列表只考察在当前变量表下确实为真的那些分支。
func (r *runner) ruleExprTrusts404(rule poc.Rule) bool {
	if len(rule.Expressions) == 0 {
		src := strings.TrimSpace(rule.Expression)
		if src == "" {
			return false
		}
		if names404(src) {
			return true
		}
		return !r.evalSourceWithStatus(src, 200)
	}
	for _, src := range rule.Expressions {
		if strings.TrimSpace(src) == "" {
			continue
		}
		prog, err := getProgram(src)
		if err != nil {
			continue
		}
		v, err := prog.Eval(r.vars)
		if err != nil {
			continue
		}
		b, ok := v.(bool)
		if !ok || !b {
			continue
		}
		if names404(src) || !r.evalSourceWithStatus(src, 200) {
			return true
		}
	}
	return false
}

func ruleHasOOBProof(rule poc.Rule) bool {
	for _, src := range ruleSources(rule) {
		if strings.Contains(src, "oobCheck") {
			return true
		}
	}
	return false
}

func ruleIsConstTrue(rule poc.Rule) bool {
	if len(rule.Expressions) > 0 {
		for _, src := range rule.Expressions {
			if isConstTrueExpr(src) {
				return true
			}
		}
		return false
	}
	return isConstTrueExpr(rule.Expression)
}

// classifyRuleHit 对“原始表达式已为真”的规则做 404 证据分级。
func (r *runner) classifyRuleHit(rule poc.Rule) hitKind {
	if r.lastStatus() != statusNotFound {
		return hitTrusted
	}
	if r.oobHit && r.oobHitRule == rule.Key && ruleHasOOBProof(rule) {
		return hitTrusted
	}
	if ruleIsConstTrue(rule) {
		return hitNeutral
	}
	if r.ruleExprTrusts404(rule) {
		return hitTrusted
	}
	return hitNone
}

// applyRuleEffects 仅在规则被认定为有效命中后写变量/提取字段。
func (r *runner) applyRuleEffects(rule poc.Rule) {
	r.applyOutputs(rule.Output)
	r.applyExtractors(rule.Extractors)
}

// templateSurvivesWithoutNeutral 判断模板级表达式在去掉常量 true 的前置门之后是否仍为真。
// 用于避免“只有一个常量 true 规则 + 404”就报命中。
func (r *runner) templateSurvivesWithoutNeutral() bool {
	src := strings.TrimSpace(r.poc.Expression)
	if src == "" || len(r.neutralRules) == 0 {
		return false
	}
	prog, err := getProgram(src)
	if err != nil {
		return false
	}
	env := make(map[string]any, len(r.vars))
	for k, v := range r.vars {
		env[k] = v
	}
	for name := range r.neutralRules {
		env[name] = func() bool { return false }
	}
	v, err := prog.Eval(env)
	if err != nil {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}

// guardFinalHit 收口：模板级最终求值为真后，再检查它是否只是靠 404 上的
// 正文匹配或常量前置门堆出来的“命中”。
func (r *runner) guardFinalHit() {
	if !r.out.Hit || r.trustedHits > 0 || r.oobHit {
		return
	}
	// 常量 true 门本身不是证据：要么模板表达式在没有它们时仍由直接条件成立，
	// 要么这条命中不能保留。
	if r.neutralHits > 0 && !r.templateSurvivesWithoutNeutral() {
		r.suppress404Hit("仅由请求完成门（true）拼出的命中")
		return
	}
	if r.lastStatus() != statusNotFound {
		return
	}
	src := strings.TrimSpace(r.poc.Expression)
	if src == "" {
		r.suppress404Hit("模板缺少表达式，响应为 404")
		return
	}
	if names404(src) || !r.evalSourceWithStatus(src, 200) {
		return
	}
	r.suppress404Hit("模板级表达式仅凭正文在 404 上成立")
}

func (r *runner) suppress404Hit(reason string) {
	r.out.Hit = false
	r.out.Rule = ""
	r.debug("PoC %s: 忽略 404 误报（%s）", r.poc.ID, reason)
}
