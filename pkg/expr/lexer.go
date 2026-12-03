// Package expr 实现 xray v2 PoC 表达式（DSL）的一个兼容子集。
//
// 设计目标：
//  1. 表达式语法与 CEL 高度一致：response.status == 200 && response.body.bcontains(b"xxx")
//  2. 不引入第三方依赖（Lscan 的定位是“小、可控、离线可编译”）；
//  3. 求值失败一律返回 error，由调用方决定“未命中”还是“模板有误”，绝不 panic。
//
// 与 CEL 的差异（有意为之）：
//   - 没有类型检查阶段，动态类型 + 运行时校验，错误信息带源码位置；
//   - 字符串/字节串比较是宽容的（string 与 bytes 可互比），老 PoC 里混写很常见；
//   - 不支持 CEL 的宏、时间类型、dyn 类型系统。
package expr

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// tokenKind 词法单元类型
type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokBytes
	tokInt
	tokFloat
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokLBrace
	tokRBrace
	tokComma
	tokColon
	tokDot
	tokQuestion
	tokPlus
	tokMinus
	tokStar
	tokSlash
	tokPercent
	tokBang
	tokEq
	tokNe
	tokLt
	tokLe
	tokGt
	tokGe
	tokAnd
	tokOr
	tokMatch    // =~
	tokNotMatch // !~
	tokIn
)

func (k tokenKind) String() string {
	switch k {
	case tokEOF:
		return "EOF"
	case tokIdent:
		return "标识符"
	case tokString:
		return "字符串"
	case tokBytes:
		return "字节串"
	case tokInt, tokFloat:
		return "数字"
	case tokLParen:
		return "("
	case tokRParen:
		return ")"
	case tokLBracket:
		return "["
	case tokRBracket:
		return "]"
	case tokLBrace:
		return "{"
	case tokRBrace:
		return "}"
	case tokComma:
		return ","
	case tokColon:
		return ":"
	case tokDot:
		return "."
	case tokQuestion:
		return "?"
	case tokPlus:
		return "+"
	case tokMinus:
		return "-"
	case tokStar:
		return "*"
	case tokSlash:
		return "/"
	case tokPercent:
		return "%"
	case tokBang:
		return "!"
	case tokEq:
		return "=="
	case tokNe:
		return "!="
	case tokLt:
		return "<"
	case tokLe:
		return "<="
	case tokGt:
		return ">"
	case tokGe:
		return ">="
	case tokAnd:
		return "&&"
	case tokOr:
		return "||"
	case tokMatch:
		return "=~"
	case tokNotMatch:
		return "!~"
	case tokIn:
		return "in"
	default:
		return "未知"
	}
}

// token 词法单元，pos 为字节偏移（用于报错）
type token struct {
	kind tokenKind
	text string
	val  any // 字符串/字节/数字的实际值
	pos  int
}

// lexError 词法错误
type lexError struct {
	pos int
	msg string
}

func (e *lexError) Error() string { return fmt.Sprintf("位置 %d: %s", e.pos, e.msg) }

// lex 把源码切成 token 序列。
func lex(src string) ([]token, error) {
	var out []token
	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		// 空白
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		// 注释：# 或 // 到行尾（PoC 里偶尔出现）
		if c == '#' || (c == '/' && i+1 < n && src[i+1] == '/') {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// 非法 UTF-8 必须在进 switch 之前拦住：0xE4 这类孤立的续字节会被
		// isIdentStart(rune(c)) 当成字母（rune(0xE4) = 'ä'），但 scanIdent 用
		// DecodeRuneInString 解出 RuneError/size=1 后立刻 break，返回的 next 仍等于
		// i —— 循环原地打转，一边吃满 CPU 一边不停 append token，直到 OOM。
		// 模板 expression 完全来自外部 YAML，这条路径必须返回错误而不是自旋。
		if c >= utf8.RuneSelf {
			if r, size := utf8.DecodeRuneInString(src[i:]); r == utf8.RuneError && size == 1 {
				return nil, &lexError{pos: i, msg: "非法 UTF-8 字节"}
			}
		}
		start := i
		switch {
		case c == '(':
			out = append(out, token{kind: tokLParen, text: "(", pos: start})
			i++
		case c == ')':
			out = append(out, token{kind: tokRParen, text: ")", pos: start})
			i++
		case c == '[':
			out = append(out, token{kind: tokLBracket, text: "[", pos: start})
			i++
		case c == ']':
			out = append(out, token{kind: tokRBracket, text: "]", pos: start})
			i++
		case c == '{':
			out = append(out, token{kind: tokLBrace, text: "{", pos: start})
			i++
		case c == '}':
			out = append(out, token{kind: tokRBrace, text: "}", pos: start})
			i++
		case c == ',':
			out = append(out, token{kind: tokComma, text: ",", pos: start})
			i++
		case c == ':':
			out = append(out, token{kind: tokColon, text: ":", pos: start})
			i++
		case c == '.':
			out = append(out, token{kind: tokDot, text: ".", pos: start})
			i++
		case c == '?':
			out = append(out, token{kind: tokQuestion, text: "?", pos: start})
			i++
		case c == '+':
			out = append(out, token{kind: tokPlus, text: "+", pos: start})
			i++
		case c == '-':
			out = append(out, token{kind: tokMinus, text: "-", pos: start})
			i++
		case c == '*':
			out = append(out, token{kind: tokStar, text: "*", pos: start})
			i++
		case c == '/':
			out = append(out, token{kind: tokSlash, text: "/", pos: start})
			i++
		case c == '%':
			out = append(out, token{kind: tokPercent, text: "%", pos: start})
			i++
		case c == '&':
			if i+1 < n && src[i+1] == '&' {
				out = append(out, token{kind: tokAnd, text: "&&", pos: start})
				i += 2
			} else {
				return nil, &lexError{pos: start, msg: "单个 & 不是合法运算符（应为 &&）"}
			}
		case c == '|':
			if i+1 < n && src[i+1] == '|' {
				out = append(out, token{kind: tokOr, text: "||", pos: start})
				i += 2
			} else {
				return nil, &lexError{pos: start, msg: "单个 | 不是合法运算符（应为 ||）"}
			}
		case c == '!':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokNe, text: "!=", pos: start})
				i += 2
			} else if i+1 < n && src[i+1] == '~' {
				out = append(out, token{kind: tokNotMatch, text: "!~", pos: start})
				i += 2
			} else {
				out = append(out, token{kind: tokBang, text: "!", pos: start})
				i++
			}
		case c == '=':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokEq, text: "==", pos: start})
				i += 2
			} else if i+1 < n && src[i+1] == '~' {
				out = append(out, token{kind: tokMatch, text: "=~", pos: start})
				i += 2
			} else {
				return nil, &lexError{pos: start, msg: "单个 = 不是合法运算符（应为 ==）"}
			}
		case c == '<':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokLe, text: "<=", pos: start})
				i += 2
			} else {
				out = append(out, token{kind: tokLt, text: "<", pos: start})
				i++
			}
		case c == '>':
			if i+1 < n && src[i+1] == '=' {
				out = append(out, token{kind: tokGe, text: ">=", pos: start})
				i += 2
			} else {
				out = append(out, token{kind: tokGt, text: ">", pos: start})
				i++
			}
		case c == '"' || c == '\'':
			s, next, err := scanString(src, i, false)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tokString, text: src[start:next], val: s, pos: start})
			i = next
		case c == 'b' || c == 'B':
			// b"..." / b'...' 字节串字面量
			if i+1 < n && (src[i+1] == '"' || src[i+1] == '\'') {
				s, next, err := scanString(src, i+1, true)
				if err != nil {
					return nil, err
				}
				out = append(out, token{kind: tokBytes, text: src[start:next], val: []byte(s), pos: start})
				i = next
			} else {
				id, next := scanIdent(src, i)
				out = append(out, token{kind: tokIdent, text: id, pos: start})
				i = next
			}
		case c == 'r' || c == 'R':
			// r"..." / r'...' 原始字符串字面量（CEL 语法，正则里很常见）
			if i+1 < n && (src[i+1] == '"' || src[i+1] == '\'') {
				var raw string
				var next int
				var err error
				if src[i+1] == '"' {
					raw, next, err = scanRawString(src, i+1, '"')
				} else {
					raw, next, err = scanRawString(src, i+1, '\'')
				}
				if err != nil {
					return nil, err
				}
				out = append(out, token{kind: tokString, text: src[start:next], val: raw, pos: start})
				i = next
			} else {
				id, next := scanIdent(src, i)
				out = append(out, token{kind: tokIdent, text: id, pos: start})
				i = next
			}
		case c >= '0' && c <= '9':
			tok, next, err := scanNumber(src, i)
			if err != nil {
				return nil, err
			}
			out = append(out, tok)
			i = next
		case isIdentStart(rune(c)):
			id, next := scanIdent(src, i)
			switch id {
			case "in":
				out = append(out, token{kind: tokIn, text: id, pos: start})
			case "true":
				out = append(out, token{kind: tokIdent, text: id, val: true, pos: start})
			case "false":
				out = append(out, token{kind: tokIdent, text: id, val: false, pos: start})
			case "null", "nil":
				out = append(out, token{kind: tokIdent, text: id, val: nil, pos: start})
			default:
				out = append(out, token{kind: tokIdent, text: id, pos: start})
			}
			i = next
		default:
			r, _ := utf8.DecodeRuneInString(src[i:])
			return nil, &lexError{pos: start, msg: fmt.Sprintf("无法识别的字符 %q", r)}
		}
		// 前进保证：任何分支都必须至少消费一个字节，否则外层 for 会变成死循环。
		// 这条是兜底断言，正常路径永远命中不了；漏掉它就是上面那个 UTF-8 崩溃的根源。
		if i <= start {
			return nil, &lexError{pos: start, msg: "词法分析器未能在当前位置前进"}
		}
	}
	out = append(out, token{kind: tokEOF, pos: n})
	return out, nil
}

func isIdentStart(r rune) bool {
	return r == '_' || r == '$' || unicode.IsLetter(r)
}

func isIdentPart(r rune) bool {
	return r == '_' || r == '$' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func scanIdent(src string, i int) (string, int) {
	start := i
	for i < len(src) {
		r, size := utf8.DecodeRuneInString(src[i:])
		if !isIdentPart(r) {
			break
		}
		i += size
	}
	return src[start:i], i
}

func scanNumber(src string, i int) (token, int, error) {
	start := i
	isFloat := false
	for i < len(src) && src[i] >= '0' && src[i] <= '9' {
		i++
	}
	if i < len(src) && src[i] == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' {
		isFloat = true
		i++
		for i < len(src) && src[i] >= '0' && src[i] <= '9' {
			i++
		}
	}
	text := src[start:i]
	if isFloat {
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return token{}, i, &lexError{pos: start, msg: "非法数字 " + text}
		}
		return token{kind: tokFloat, text: text, val: f, pos: start}, i, nil
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return token{}, i, &lexError{pos: start, msg: "非法数字 " + text}
	}
	return token{kind: tokInt, text: text, val: v, pos: start}, i, nil
}

// scanRawString 解析原始字符串（不处理反斜杠转义）。
func scanRawString(src string, quote int, q byte) (string, int, error) {
	i := quote + 1
	for i < len(src) {
		if src[i] == q {
			return src[quote+1 : i], i + 1, nil
		}
		i++
	}
	return "", 0, &lexError{pos: quote, msg: "未闭合的原始字符串"}
}

// scanString 解析带引号的字符串。quote 位置为引号本身；asBytes 仅用于错误信息。
func scanString(src string, quote int, asBytes bool) (string, int, error) {
	q := src[quote]
	var b strings.Builder
	i := quote + 1
	for i < len(src) {
		c := src[i]
		if c == q {
			return b.String(), i + 1, nil
		}
		if c == '\\' {
			if i+1 >= len(src) {
				break
			}
			esc := src[i+1]
			switch esc {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '0':
				b.WriteByte(0)
			case '\\':
				b.WriteByte('\\')
			case '\'':
				b.WriteByte('\'')
			case '"':
				b.WriteByte('"')
			case '/':
				b.WriteByte('/')
			case 'x':
				if i+3 >= len(src) {
					return "", 0, &lexError{pos: i, msg: "\\x 转义不完整"}
				}
				v, err := strconv.ParseUint(src[i+2:i+4], 16, 8)
				if err != nil {
					return "", 0, &lexError{pos: i, msg: "非法 \\x 转义"}
				}
				b.WriteByte(byte(v))
				i += 4
				continue
			case 'u':
				if i+5 >= len(src) {
					return "", 0, &lexError{pos: i, msg: "\\u 转义不完整"}
				}
				v, err := strconv.ParseUint(src[i+2:i+6], 16, 32)
				if err != nil {
					return "", 0, &lexError{pos: i, msg: "非法 \\u 转义"}
				}
				b.WriteRune(rune(v))
				i += 6
				continue
			default:
				// 未知转义：保留字符本身（宽容处理，避免整条表达式失败）
				b.WriteByte(esc)
			}
			i += 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	kind := "字符串"
	if asBytes {
		kind = "字节串"
	}
	return "", 0, &lexError{pos: quote, msg: "未闭合的" + kind}
}
