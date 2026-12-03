package expr

import (
	"fmt"
	"regexp"
	"strings"
)

// Eval 编译并求值一个表达式（适合低频场景；高频请用 Compile 后复用 Program）。
func Eval(src string, vars map[string]any) (any, error) {
	prog, err := Compile(src)
	if err != nil {
		return nil, err
	}
	return prog.Eval(vars)
}

// EvalBool 求值并要求结果为 bool。
func EvalBool(src string, vars map[string]any) (bool, error) {
	v, err := Eval(src, vars)
	if err != nil {
		return false, err
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("表达式结果不是 bool，而是 %s", TypeName(v))
	}
	return b, nil
}

// Eval 在给定变量表上求值。
//
// 契约是「求值失败返回 error，绝不 panic」：表达式来自外部 PoC 模板，
// 一条模板不该有能力带走整个扫描进程。这里兜一层 recover，把漏网的
// 运行时 panic（除零、越界、类型断言等）统一转成 error，调用方按"未命中"处理。
func (p *Program) Eval(vars map[string]any) (v any, err error) {
	if p == nil || p.root == nil {
		return nil, fmt.Errorf("空表达式")
	}
	defer func() {
		if r := recover(); r != nil {
			v, err = nil, fmt.Errorf("表达式 %q 求值 panic: %v", p.src, r)
		}
	}()
	ev := &evaluator{vars: vars}
	v, err = ev.eval(p.root)
	if err != nil {
		return nil, fmt.Errorf("表达式 %q 求值失败: %w", p.src, err)
	}
	return v, nil
}

type evaluator struct {
	vars map[string]any
}

func (e *evaluator) eval(n node) (any, error) {
	switch x := n.(type) {
	case *litNode:
		return x.v, nil
	case *identNode:
		if e.vars != nil {
			if v, ok := e.vars[x.name]; ok {
				return v, nil
			}
		}
		return nil, fmt.Errorf("位置 %d: 未知变量 %q", x.pos(), x.name)
	case *memberNode:
		obj, err := e.eval(x.obj)
		if err != nil {
			return nil, err
		}
		return fieldOf(obj, x.name)
	case *methodNode:
		obj, err := e.eval(x.obj)
		if err != nil {
			return nil, err
		}
		args := make([]any, 0, len(x.args)+1)
		args = append(args, obj)
		for _, a := range x.args {
			v, err := e.eval(a)
			if err != nil {
				return nil, err
			}
			args = append(args, v)
		}
		return callMethod(obj, x.name, args)
	case *callNode:
		args := make([]any, 0, len(x.args))
		for _, a := range x.args {
			v, err := e.eval(a)
			if err != nil {
				return nil, err
			}
			args = append(args, v)
		}
		return e.call(x.name, args, x.pos())
	case *indexNode:
		obj, err := e.eval(x.obj)
		if err != nil {
			return nil, err
		}
		idx, err := e.eval(x.idx)
		if err != nil {
			return nil, err
		}
		return indexOf(obj, idx)
	case *unaryNode:
		v, err := e.eval(x.x)
		if err != nil {
			return nil, err
		}
		switch x.op {
		case tokBang:
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("位置 %d: ! 只能作用于 bool，实际是 %s", x.pos(), TypeName(v))
			}
			return !b, nil
		case tokMinus:
			switch n := v.(type) {
			case int64:
				return -n, nil
			case float64:
				return -n, nil
			default:
				return nil, fmt.Errorf("位置 %d: - 只能作用于数字，实际是 %s", x.pos(), TypeName(v))
			}
		case tokPlus:
			switch v.(type) {
			case int64, float64:
				return v, nil
			default:
				return nil, fmt.Errorf("位置 %d: 一元 + 只能作用于数字", x.pos())
			}
		}
		return nil, fmt.Errorf("位置 %d: 未知一元运算符", x.pos())
	case *binaryNode:
		return e.evalBinary(x)
	case *condNode:
		c, err := e.eval(x.cond)
		if err != nil {
			return nil, err
		}
		b, ok := c.(bool)
		if !ok {
			return nil, fmt.Errorf("位置 %d: ?: 条件必须是 bool，实际是 %s", x.pos(), TypeName(c))
		}
		if b {
			return e.eval(x.a)
		}
		return e.eval(x.b)
	case *listNode:
		out := make([]any, 0, len(x.items))
		for _, it := range x.items {
			v, err := e.eval(it)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case *mapNode:
		out := make(map[string]any, len(x.keys))
		for i, k := range x.keys {
			kv, err := e.eval(k)
			if err != nil {
				return nil, err
			}
			vv, err := e.eval(x.vals[i])
			if err != nil {
				return nil, err
			}
			out[ToString(kv)] = vv
		}
		return out, nil
	default:
		return nil, fmt.Errorf("内部错误: 未知节点类型 %T", n)
	}
}

func (e *evaluator) evalBinary(x *binaryNode) (any, error) {
	switch x.op {
	case tokAnd:
		l, err := e.eval(x.l)
		if err != nil {
			return nil, err
		}
		lb, ok := l.(bool)
		if !ok {
			return nil, fmt.Errorf("位置 %d: && 左操作数必须是 bool，实际是 %s", x.pos(), TypeName(l))
		}
		if !lb {
			return false, nil
		}
		r, err := e.eval(x.r)
		if err != nil {
			return nil, err
		}
		rb, ok := r.(bool)
		if !ok {
			return nil, fmt.Errorf("位置 %d: && 右操作数必须是 bool，实际是 %s", x.pos(), TypeName(r))
		}
		return rb, nil
	case tokOr:
		l, err := e.eval(x.l)
		if err != nil {
			return nil, err
		}
		lb, ok := l.(bool)
		if !ok {
			return nil, fmt.Errorf("位置 %d: || 左操作数必须是 bool，实际是 %s", x.pos(), TypeName(l))
		}
		if lb {
			return true, nil
		}
		r, err := e.eval(x.r)
		if err != nil {
			return nil, err
		}
		rb, ok := r.(bool)
		if !ok {
			return nil, fmt.Errorf("位置 %d: || 右操作数必须是 bool，实际是 %s", x.pos(), TypeName(r))
		}
		return rb, nil
	}

	l, err := e.eval(x.l)
	if err != nil {
		return nil, err
	}
	r, err := e.eval(x.r)
	if err != nil {
		return nil, err
	}

	switch x.op {
	case tokEq:
		return equalValues(l, r), nil
	case tokNe:
		return !equalValues(l, r), nil
	case tokMatch, tokNotMatch:
		ok, err := regexSearch(l, r)
		if err != nil {
			return nil, fmt.Errorf("位置 %d: %v", x.pos(), err)
		}
		if x.op == tokNotMatch {
			return !ok, nil
		}
		return ok, nil
	case tokIn:
		return inValues(l, r)
	case tokPlus:
		return plusValues(l, r)
	case tokMinus, tokStar, tokSlash, tokPercent:
		return arithValues(x.op, l, r)
	case tokLt, tokLe, tokGt, tokGe:
		cmp, err := compareValues(l, r)
		if err != nil {
			return nil, fmt.Errorf("位置 %d: %v", x.pos(), err)
		}
		switch x.op {
		case tokLt:
			return cmp < 0, nil
		case tokLe:
			return cmp <= 0, nil
		case tokGt:
			return cmp > 0, nil
		default:
			return cmp >= 0, nil
		}
	}
	return nil, fmt.Errorf("位置 %d: 未知运算符", x.pos())
}

// call 先查内置函数，再查变量表里的函数值（用于规则函数 r0()）。
func (e *evaluator) call(name string, args []any, pos int) (any, error) {
	if fn, ok := builtins[name]; ok {
		return fn(args)
	}
	if e.vars != nil {
		if v, ok := e.vars[name]; ok {
			switch f := v.(type) {
			case func() bool:
				if len(args) != 0 {
					return nil, fmt.Errorf("位置 %d: 函数 %s 不接受参数", pos, name)
				}
				return f(), nil
			case func() (bool, error):
				if len(args) != 0 {
					return nil, fmt.Errorf("位置 %d: 函数 %s 不接受参数", pos, name)
				}
				return f()
			case func(...any) (any, error):
				return f(args...)
			case func([]any) (any, error):
				return f(args)
			}
		}
	}
	return nil, fmt.Errorf("位置 %d: 未知函数 %q", pos, name)
}

// callMethod 以 recv 作为第一个参数调用同名函数（兼容 s.contains(x) 与 contains(s,x)）。
func callMethod(recv any, name string, args []any) (any, error) {
	fn, ok := builtins[name]
	if !ok {
		return nil, fmt.Errorf("未知方法或函数 %q（接收者类型 %s）", name, TypeName(recv))
	}
	return fn(args)
}

// TypeName 返回表达式值的类型名，用于错误信息。
func TypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case int:
		return "int"
	case int64:
		return "int"
	case float64:
		return "float"
	case string:
		return "string"
	case []byte:
		return "bytes"
	case []any:
		return "list"
	case []string:
		return "list"
	case map[string]any:
		return "map"
	case map[string]string:
		return "map"
	case map[string][]string:
		return "map"
	default:
		return fmt.Sprintf("%T", v)
	}
}

// MapLike 让自定义类型以 map 语义参与字段/下标访问。
//
// 存在意义：内置函数 request.url 既要能被 {{hosturl}} 渲染成 URL 字符串
// （实现 fmt.Stringer），又要支持 hosturl.host 这类字段访问。直接返回
// map[string]any 会被 ToString 拍成 "map[...]"；返回命名类型又会让下面的
// 类型分支全部失配。用这个接口把两件事同时办到。
type MapLike interface {
	MapValue(key string) (any, bool)
}

func fieldOf(obj any, name string) (any, error) {
	if ml, ok := obj.(MapLike); ok {
		if v, ok := ml.MapValue(name); ok {
			return v, nil
		}
		return nil, fmt.Errorf("字段 %q 不存在", name)
	}
	switch m := obj.(type) {
	case map[string]any:
		if v, ok := m[name]; ok {
			return v, nil
		}
		if v, ok := lookupFoldString(m, name); ok {
			return v, nil
		}
		return nil, fmt.Errorf("字段 %q 不存在", name)
	case map[string]string:
		if v, ok := m[name]; ok {
			return v, nil
		}
		for k, v := range m {
			if strings.EqualFold(k, name) {
				return v, nil
			}
		}
		return nil, fmt.Errorf("字段 %q 不存在", name)
	case map[string][]string:
		if v, ok := m[name]; ok {
			return toAnySlice(v), nil
		}
		for k, v := range m {
			if strings.EqualFold(k, name) {
				return toAnySlice(v), nil
			}
		}
		return nil, fmt.Errorf("字段 %q 不存在", name)
	default:
		return nil, fmt.Errorf("类型 %s 没有字段 %q", TypeName(obj), name)
	}
}

func lookupFoldString(m map[string]any, name string) (any, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return nil, false
}

func indexOf(obj, idx any) (any, error) {
	if ml, ok := obj.(MapLike); ok {
		key := ToString(idx)
		if v, ok := ml.MapValue(key); ok {
			return v, nil
		}
		return nil, fmt.Errorf("map 中不存在键 %q", key)
	}
	switch o := obj.(type) {
	case map[string]any:
		key := ToString(idx)
		if v, ok := o[key]; ok {
			return v, nil
		}
		if v, ok := lookupFoldString(o, key); ok {
			return v, nil
		}
		return nil, fmt.Errorf("map 中不存在键 %q", key)
	case map[string]string:
		key := ToString(idx)
		if v, ok := o[key]; ok {
			return v, nil
		}
		for k, v := range o {
			if strings.EqualFold(k, key) {
				return v, nil
			}
		}
		return nil, fmt.Errorf("map 中不存在键 %q", key)
	case map[string][]string:
		key := ToString(idx)
		if v, ok := o[key]; ok {
			return toAnySlice(v), nil
		}
		for k, v := range o {
			if strings.EqualFold(k, key) {
				return toAnySlice(v), nil
			}
		}
		return nil, fmt.Errorf("map 中不存在键 %q", key)
	case []any:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("list 下标必须是整数: %v", err)
		}
		if i < 0 || int(i) >= len(o) {
			return nil, fmt.Errorf("list 下标越界: %d（长度 %d）", i, len(o))
		}
		return o[i], nil
	case []string:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("list 下标必须是整数: %v", err)
		}
		if i < 0 || int(i) >= len(o) {
			return nil, fmt.Errorf("list 下标越界: %d（长度 %d）", i, len(o))
		}
		return o[i], nil
	case string:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("字符串下标必须是整数: %v", err)
		}
		rs := []rune(o)
		if i < 0 || int(i) >= len(rs) {
			return nil, fmt.Errorf("字符串下标越界: %d", i)
		}
		return string(rs[i]), nil
	case []byte:
		i, err := ToInt(idx)
		if err != nil {
			return nil, fmt.Errorf("bytes 下标必须是整数: %v", err)
		}
		if i < 0 || int(i) >= len(o) {
			return nil, fmt.Errorf("bytes 下标越界: %d", i)
		}
		return int64(o[i]), nil
	default:
		return nil, fmt.Errorf("类型 %s 不支持下标访问", TypeName(obj))
	}
}

// ToString 把表达式值转成字符串（用于渲染 {{...}} 与拼接）。
func ToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case fmt.Stringer:
		// 自定义类型优先用自身的字符串形式：request.url 这类“既是 map 又要当
		// URL 用”的值走这里，否则会落到下面的 %v 分支变成 "map[...]"。
		return x.String()
	case int:
		return fmt.Sprintf("%d", x)
	case int64:
		return fmt.Sprintf("%d", x)
	case float64:
		return strings.TrimSuffix(strings.TrimSuffix(fmt.Sprintf("%f", x), "0"), ".")
	case []any, []string, map[string]any, map[string]string, map[string][]string:
		return fmt.Sprintf("%v", x)
	default:
		return fmt.Sprintf("%v", x)
	}
}

// ToBytes 把表达式值转成字节串。
func ToBytes(v any) ([]byte, error) {
	switch x := v.(type) {
	case []byte:
		return x, nil
	case string:
		return []byte(x), nil
	default:
		return nil, fmt.Errorf("无法把 %s 转成 bytes", TypeName(v))
	}
}

// ToInt 把表达式值转成 int64。
func ToInt(v any) (int64, error) {
	switch x := v.(type) {
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case float64:
		return int64(x), nil
	case string:
		var out int64
		if _, err := fmt.Sscanf(strings.TrimSpace(x), "%d", &out); err != nil {
			return 0, fmt.Errorf("无法把 %q 转成整数", x)
		}
		return out, nil
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	default:
		return 0, fmt.Errorf("无法把 %s 转成整数", TypeName(v))
	}
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func equalValues(a, b any) bool {
	// 数字：int 与 float 互比
	if an, aok := asFloat(a); aok {
		if bn, bok := asFloat(b); bok {
			return an == bn
		}
	}
	// string 与 bytes 宽容互比
	if as, ok := asStringLike(a); ok {
		if bs, ok := asStringLike(b); ok {
			return as == bs
		}
	}
	switch av := a.(type) {
	case nil:
		return b == nil
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !equalValues(av[i], bv[i]) {
				return false
			}
		}
		return true
	case []string:
		bv, ok := b.([]string)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if av[i] != bv[i] {
				return false
			}
		}
		return true
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	default:
		return 0, false
	}
}

func asStringLike(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case []byte:
		return string(x), true
	default:
		return "", false
	}
}

func compareValues(a, b any) (int, error) {
	if an, ok := asFloat(a); ok {
		if bn, ok := asFloat(b); ok {
			switch {
			case an < bn:
				return -1, nil
			case an > bn:
				return 1, nil
			default:
				return 0, nil
			}
		}
	}
	if as, ok := asStringLike(a); ok {
		if bs, ok := asStringLike(b); ok {
			return strings.Compare(as, bs), nil
		}
	}
	return 0, fmt.Errorf("无法比较 %s 与 %s", TypeName(a), TypeName(b))
}

func regexSearch(a, b any) (bool, error) {
	// 兼容两种写法：text =~ pattern 与 pattern.bmatches(bytes)
	text, ok := asStringLike(a)
	pat, ok2 := asStringLike(b)
	if !ok || !ok2 {
		return false, fmt.Errorf("正则匹配需要字符串参数，实际是 %s 与 %s", TypeName(a), TypeName(b))
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return false, fmt.Errorf("正则编译失败: %v", err)
	}
	return re.MatchString(text), nil
}

func inValues(a, b any) (any, error) {
	switch bv := b.(type) {
	case map[string]any:
		_, ok := bv[ToString(a)]
		return ok, nil
	case map[string]string:
		_, ok := bv[ToString(a)]
		return ok, nil
	case map[string][]string:
		_, ok := bv[ToString(a)]
		return ok, nil
	case []any:
		for _, it := range bv {
			if equalValues(a, it) {
				return true, nil
			}
		}
		return false, nil
	case []string:
		s, _ := asStringLike(a)
		for _, it := range bv {
			if it == s {
				return true, nil
			}
		}
		return false, nil
	case string:
		s, ok := asStringLike(a)
		if !ok {
			return nil, fmt.Errorf("in 左操作数必须是字符串")
		}
		return strings.Contains(bv, s), nil
	case []byte:
		s, ok := asStringLike(a)
		if !ok {
			return nil, fmt.Errorf("in 左操作数必须是字符串")
		}
		return strings.Contains(string(bv), s), nil
	default:
		return nil, fmt.Errorf("in 右操作数类型 %s 不支持", TypeName(b))
	}
}

func plusValues(a, b any) (any, error) {
	if an, ok := asFloat(a); ok {
		if bn, ok := asFloat(b); ok {
			if _, isInt := a.(int64); isInt {
				if _, isInt2 := b.(int64); isInt2 {
					return int64(an + bn), nil
				}
			}
			return an + bn, nil
		}
	}
	if as, ok := a.(string); ok {
		if bs, ok := asStringLike(b); ok {
			return as + bs, nil
		}
	}
	if as, ok := a.([]byte); ok {
		if bs, ok := asStringLike(b); ok {
			return append(append([]byte{}, as...), []byte(bs)...), nil
		}
	}
	if al, ok := a.([]any); ok {
		if bl, ok := b.([]any); ok {
			return append(append([]any{}, al...), bl...), nil
		}
	}
	return nil, fmt.Errorf("+ 不支持 %s 与 %s", TypeName(a), TypeName(b))
}

func arithValues(op tokenKind, a, b any) (any, error) {
	an, ok := asFloat(a)
	if !ok {
		return nil, fmt.Errorf("算术运算需要数字，实际是 %s", TypeName(a))
	}
	bn, ok := asFloat(b)
	if !ok {
		return nil, fmt.Errorf("算术运算需要数字，实际是 %s", TypeName(b))
	}
	switch op {
	case tokMinus:
		if isIntLike(a) && isIntLike(b) {
			return int64(an) - int64(bn), nil
		}
		return an - bn, nil
	case tokStar:
		if isIntLike(a) && isIntLike(b) {
			return int64(an) * int64(bn), nil
		}
		return an * bn, nil
	case tokSlash:
		if bn == 0 {
			return nil, fmt.Errorf("除数为 0")
		}
		if isIntLike(a) && isIntLike(b) {
			return int64(an) / int64(bn), nil
		}
		return an / bn, nil
	case tokPercent:
		// % 一律按整数取余，所以除零判定必须看**截断后**的整数：
		// 0 % 0.1 的浮点 bn 是 0.1（!= 0），int64(bn) 却是 0，只判 bn==0
		// 会直接落到 int64 % int64 上 panic: integer divide by zero。
		bi := int64(bn)
		if bn == 0 || bi == 0 {
			return nil, fmt.Errorf("取余除数为 0")
		}
		return int64(an) % bi, nil
	}
	return nil, fmt.Errorf("未知算术运算符")
}

func isIntLike(v any) bool {
	switch v.(type) {
	case int, int64:
		return true
	}
	return false
}
