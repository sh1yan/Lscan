package expr

import (
	"fmt"
	"strings"
)

// node 语法树节点（内部实现，不导出）
type node interface {
	pos() int
}

type litNode struct {
	v    any
	posv int
}

type identNode struct {
	name string
	posv int
}

type memberNode struct {
	obj  node
	name string
	posv int
}

type methodNode struct {
	obj  node
	name string
	args []node
	posv int
}

type callNode struct {
	name string
	args []node
	posv int
}

type indexNode struct {
	obj  node
	idx  node
	posv int
}

type unaryNode struct {
	op   tokenKind
	x    node
	posv int
}

type binaryNode struct {
	op   tokenKind
	l, r node
	posv int
}

type condNode struct {
	cond, a, b node
	posv       int
}

type listNode struct {
	items []node
	posv  int
}

type mapNode struct {
	keys []node
	vals []node
	posv int
}

func (n *litNode) pos() int    { return n.posv }
func (n *identNode) pos() int  { return n.posv }
func (n *memberNode) pos() int { return n.posv }
func (n *methodNode) pos() int { return n.posv }
func (n *callNode) pos() int   { return n.posv }
func (n *indexNode) pos() int  { return n.posv }
func (n *unaryNode) pos() int  { return n.posv }
func (n *binaryNode) pos() int { return n.posv }
func (n *condNode) pos() int   { return n.posv }
func (n *listNode) pos() int   { return n.posv }
func (n *mapNode) pos() int    { return n.posv }

// Program 编译后的表达式
type Program struct {
	src  string
	root node
}

// Source 返回原始表达式
func (p *Program) Source() string {
	if p == nil {
		return ""
	}
	return p.src
}

// Compile 解析表达式，返回可重复求值的 Program。
func Compile(src string) (*Program, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, fmt.Errorf("表达式为空")
	}
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks, src: src}
	root, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if tok := p.peek(); tok.kind != tokEOF {
		return nil, fmt.Errorf("位置 %d: 多余的内容 %q", tok.pos, tok.text)
	}
	return &Program{src: src, root: root}, nil
}

type parser struct {
	toks []token
	i    int
	src  string
}

func (p *parser) peek() token { return p.toks[p.i] }

func (p *parser) next() token {
	t := p.toks[p.i]
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}

func (p *parser) accept(k tokenKind) (token, bool) {
	if p.peek().kind == k {
		return p.next(), true
	}
	return token{}, false
}

func (p *parser) expect(k tokenKind) (token, error) {
	t := p.peek()
	if t.kind != k {
		return t, fmt.Errorf("位置 %d: 期望 %s，实际是 %s %q", t.pos, k, t.kind, t.text)
	}
	return p.next(), nil
}

// parseExpr := parseCond
func (p *parser) parseExpr() (node, error) { return p.parseCond() }

// parseCond := parseOr ('?' expr ':' expr)?
func (p *parser) parseCond() (node, error) {
	cond, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if _, ok := p.accept(tokQuestion); !ok {
		return cond, nil
	}
	a, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(tokColon); err != nil {
		return nil, err
	}
	b, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	return &condNode{cond: cond, a: a, b: b, posv: cond.pos()}, nil
}

func (p *parser) parseOr() (node, error) {
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		if _, ok := p.accept(tokOr); !ok {
			return l, nil
		}
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l = &binaryNode{op: tokOr, l: l, r: r, posv: l.pos()}
	}
}

func (p *parser) parseAnd() (node, error) {
	l, err := p.parseEquality()
	if err != nil {
		return nil, err
	}
	for {
		if _, ok := p.accept(tokAnd); !ok {
			return l, nil
		}
		r, err := p.parseEquality()
		if err != nil {
			return nil, err
		}
		l = &binaryNode{op: tokAnd, l: l, r: r, posv: l.pos()}
	}
}

func (p *parser) parseEquality() (node, error) {
	l, err := p.parseRelational()
	if err != nil {
		return nil, err
	}
	for {
		var op tokenKind
		switch p.peek().kind {
		case tokEq, tokNe, tokMatch, tokNotMatch, tokIn:
			op = p.next().kind
		default:
			return l, nil
		}
		r, err := p.parseRelational()
		if err != nil {
			return nil, err
		}
		l = &binaryNode{op: op, l: l, r: r, posv: l.pos()}
	}
}

func (p *parser) parseRelational() (node, error) {
	l, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	for {
		var op tokenKind
		switch p.peek().kind {
		case tokLt, tokLe, tokGt, tokGe:
			op = p.next().kind
		default:
			return l, nil
		}
		r, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		l = &binaryNode{op: op, l: l, r: r, posv: l.pos()}
	}
}

func (p *parser) parseAdditive() (node, error) {
	l, err := p.parseMultiplicative()
	if err != nil {
		return nil, err
	}
	for {
		var op tokenKind
		switch p.peek().kind {
		case tokPlus, tokMinus:
			op = p.next().kind
		default:
			return l, nil
		}
		r, err := p.parseMultiplicative()
		if err != nil {
			return nil, err
		}
		l = &binaryNode{op: op, l: l, r: r, posv: l.pos()}
	}
}

func (p *parser) parseMultiplicative() (node, error) {
	l, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		var op tokenKind
		switch p.peek().kind {
		case tokStar, tokSlash, tokPercent:
			op = p.next().kind
		default:
			return l, nil
		}
		r, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		l = &binaryNode{op: op, l: l, r: r, posv: l.pos()}
	}
}

func (p *parser) parseUnary() (node, error) {
	switch p.peek().kind {
	case tokBang, tokMinus, tokPlus:
		t := p.next()
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &unaryNode{op: t.kind, x: x, posv: t.pos}, nil
	}
	return p.parsePostfix()
}

func (p *parser) parsePostfix() (node, error) {
	x, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		switch p.peek().kind {
		case tokDot:
			p.next()
			id, err := p.expect(tokIdent)
			if err != nil {
				return nil, err
			}
			if _, ok := p.accept(tokLParen); ok {
				args, err := p.parseArgs()
				if err != nil {
					return nil, err
				}
				x = &methodNode{obj: x, name: id.text, args: args, posv: id.pos}
			} else {
				x = &memberNode{obj: x, name: id.text, posv: id.pos}
			}
		case tokLBracket:
			p.next()
			idx, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(tokRBracket); err != nil {
				return nil, err
			}
			x = &indexNode{obj: x, idx: idx, posv: x.pos()}
		default:
			return x, nil
		}
	}
}

// parseArgs 在已经吃掉左括号之后解析参数列表
func (p *parser) parseArgs() ([]node, error) {
	var args []node
	if _, ok := p.accept(tokRParen); ok {
		return args, nil
	}
	for {
		a, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		args = append(args, a)
		if _, ok := p.accept(tokComma); ok {
			continue
		}
		if _, err := p.expect(tokRParen); err != nil {
			return nil, err
		}
		return args, nil
	}
}

func (p *parser) parsePrimary() (node, error) {
	t := p.peek()
	switch t.kind {
	case tokString, tokBytes, tokInt, tokFloat:
		p.next()
		return &litNode{v: t.val, posv: t.pos}, nil
	case tokIdent:
		p.next()
		// true/false/null 已在词法阶段带上 val
		if t.text == "true" || t.text == "false" || t.text == "null" || t.text == "nil" {
			return &litNode{v: t.val, posv: t.pos}, nil
		}
		if _, ok := p.accept(tokLParen); ok {
			args, err := p.parseArgs()
			if err != nil {
				return nil, err
			}
			return &callNode{name: t.text, args: args, posv: t.pos}, nil
		}
		return &identNode{name: t.text, posv: t.pos}, nil
	case tokLParen:
		p.next()
		x, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokRParen); err != nil {
			return nil, err
		}
		return x, nil
	case tokLBracket:
		p.next()
		var items []node
		if _, ok := p.accept(tokRBracket); !ok {
			for {
				it, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				items = append(items, it)
				if _, ok := p.accept(tokComma); ok {
					continue
				}
				if _, err := p.expect(tokRBracket); err != nil {
					return nil, err
				}
				break
			}
		}
		return &listNode{items: items, posv: t.pos}, nil
	case tokLBrace:
		p.next()
		var keys, vals []node
		if _, ok := p.accept(tokRBrace); !ok {
			for {
				k, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				if _, err := p.expect(tokColon); err != nil {
					return nil, err
				}
				v, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				keys = append(keys, k)
				vals = append(vals, v)
				if _, ok := p.accept(tokComma); ok {
					continue
				}
				if _, err := p.expect(tokRBrace); err != nil {
					return nil, err
				}
				break
			}
		}
		return &mapNode{keys: keys, vals: vals, posv: t.pos}, nil
	default:
		return nil, fmt.Errorf("位置 %d: 期望表达式，实际是 %s %q", t.pos, t.kind, t.text)
	}
}

// IsRuleExpr 判断表达式是否只是规则函数调用（r0() / r1()），用于连接短路优化。
func IsRuleExpr(src string) bool {
	s := strings.TrimSpace(src)
	if !strings.HasSuffix(s, "()") {
		return false
	}
	name := strings.TrimSuffix(s, "()")
	if name == "" {
		return false
	}
	for i, r := range name {
		if i == 0 {
			if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				return false
			}
			continue
		}
		if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}
