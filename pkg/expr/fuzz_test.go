package expr

import "testing"

// FuzzEval 用随机表达式喂词法/语法/求值三段：
// PoC 模板里的 expression 完全由外部 YAML 决定，解析器 panic 会直接带走扫描进程。
func FuzzEval(f *testing.F) {
	seeds := []string{
		`response.status == 200`,
		`response.body.bcontains(b"root")`,
		`1 + 2 * 3`,
		`"a" + "b" == "ab"`,
		`[1,2,3][0] == 1`,
		`{"a":1}.a == 1`,
		`len(response.body) > 0`,
		`response.headers["content-type"].contains("json")`,
		`!!`,
		`(((`,
		``,
		`1 in [1,2]`,
		`x.matches("(?i)a")`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	vars := map[string]any{
		"response": map[string]any{
			"status":  int64(200),
			"body":    []byte("root:x:0:0"),
			"headers": map[string]any{"content-type": "application/json"},
		},
		"x": "abc",
	}
	f.Fuzz(func(t *testing.T, src string) {
		prog, err := Compile(src)
		if err != nil {
			return
		}
		_, _ = prog.Eval(vars)
		_, _ = EvalBool(src, vars)
	})
}
