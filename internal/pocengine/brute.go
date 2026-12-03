package pocengine

import (
	"strings"

	"Lscan/pkg/poc"
)

// bruteLimit 单个变量列表的兜底上限，避免模板写出天文数字的组合数。
const bruteLimit = 2000

// bruteCombos 生成爆破变量组合。
//
// mode:
//   - pitchfork：多张表按下标对齐，长度取最短
//   - 其它（缺省 / sniper / clusterbomb）：笛卡尔积
func (r *runner) bruteCombos(b poc.Brute) []map[string]any {
	if len(b.Vars) == 0 {
		return nil
	}
	lists := make([][]any, 0, len(b.Vars))
	names := make([]string, 0, len(b.Vars))
	for _, v := range b.Vars {
		values := r.bruteValues(v)
		if len(values) == 0 {
			return nil
		}
		lists = append(lists, values)
		names = append(names, v.Key)
	}

	if strings.EqualFold(b.Mode, "pitchfork") {
		n := len(lists[0])
		for _, l := range lists[1:] {
			if len(l) < n {
				n = len(l)
			}
		}
		out := make([]map[string]any, 0, n)
		for i := 0; i < n; i++ {
			m := make(map[string]any, len(names))
			for j, name := range names {
				m[name] = lists[j][i]
			}
			out = append(out, m)
		}
		return out
	}

	// 笛卡尔积
	combos := []map[string]any{{}}
	for i, list := range lists {
		name := names[i]
		if len(list) > bruteLimit {
			list = list[:bruteLimit]
		}
		next := make([]map[string]any, 0, len(combos)*len(list))
		for _, base := range combos {
			for _, val := range list {
				m := make(map[string]any, len(base)+1)
				for k, v := range base {
					m[k] = v
				}
				m[name] = val
				next = append(next, m)
			}
		}
		combos = next
		if len(combos) > bruteLimit {
			combos = combos[:bruteLimit]
			break
		}
	}
	return combos
}

// bruteValues 解析 brute 变量候选值：
//   - 字符串若命中已有变量（如 payloads 里的账号表），直接取该变量的列表
//   - 否则尝试当表达式求值
//   - 列表逐项渲染 {{...}}
func (r *runner) bruteValues(v poc.SetVar) []any {
	switch val := v.Value.(type) {
	case []any:
		out := make([]any, 0, len(val))
		for _, it := range val {
			if s, ok := it.(string); ok {
				out = append(out, r.render(s))
				continue
			}
			out = append(out, it)
		}
		return out
	case string:
		if existing, ok := r.vars[val]; ok {
			if list, ok := existing.([]any); ok {
				return list
			}
			return []any{existing}
		}
		evaluated := r.evalValue(val)
		if list, ok := evaluated.([]any); ok {
			return list
		}
		if s, ok := evaluated.(string); ok && s != "" {
			return []any{s}
		}
		return nil
	default:
		return []any{val}
	}
}
