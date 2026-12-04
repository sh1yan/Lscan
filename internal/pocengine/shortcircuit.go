package pocengine

import "strings"

// shortCircuitMode 判断模板级表达式是否可以短路，以及用哪种短路。
//
// 只有表达式形如 "r0() || r1() || r2()"（每一步都是**无参规则调用**，且所有
// 分隔符都是同一种运算符）时才返回 "first_match"/"first_mismatch"；其余情况返回
// ""，调用方会完整求值表达式。
//
// 为什么要按结构判断：短路是"省几次请求"的优化，判错就会绕过模板作者写的判定
// 表达式。早先用 strings.Contains(expr, "||") 判断，只要文本里出现 "||"——哪怕
// 只写在字符串/正则字面量里（response.body.bcontains(b"a||b")）——就被当成
// first_match，第一条规则 matched 就直接判命中，任意 200 页面都会误报。
func shortCircuitMode(exp string) string {
	switch ruleChainOps(exp) {
	case "||":
		return "first_match"
	case "&&":
		return "first_mismatch"
	default:
		return ""
	}
}

// ruleChainOps 解析 "r0() || r1()" 这类纯规则链，返回唯一的分隔符；
// 不是纯链、或分隔符混用（"r0() && r1() || r2()"）时返回 ""。
func ruleChainOps(exp string) string {
	s := strings.TrimSpace(exp)
	if s == "" {
		return ""
	}
	i := 0
	skipSpace := func() {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
	}
	// readRule 吃掉一个 "name()"：名字必须是标识符，括号里必须为空——
	// 带参数就说明不是规则调用（xray 的规则函数都是无参的）。
	readRule := func() bool {
		skipSpace()
		start := i
		for i < len(s) && isWordByte(s[i]) {
			i++
		}
		if i == start {
			return false
		}
		skipSpace()
		if i+1 >= len(s) || s[i] != '(' {
			return false
		}
		i++
		skipSpace()
		if i >= len(s) || s[i] != ')' {
			return false
		}
		i++
		return true
	}
	if !readRule() {
		return ""
	}
	op := ""
	for {
		skipSpace()
		if i >= len(s) {
			break
		}
		var cur string
		switch {
		case i+1 < len(s) && s[i] == '|' && s[i+1] == '|':
			cur = "||"
		case i+1 < len(s) && s[i] == '&' && s[i+1] == '&':
			cur = "&&"
		default:
			return "" // 出现函数调用/比较/字面量，不是纯规则链
		}
		i += 2
		if op != "" && op != cur {
			return "" // 混用运算符：短路语义不成立
		}
		op = cur
		if !readRule() {
			return ""
		}
	}
	return op
}

func isWordByte(c byte) bool {
	return c == '_' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z')
}
