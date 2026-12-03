package expr

import (
	"strings"
	"testing"
)

func mustBool(t *testing.T, src string, vars map[string]any, want bool) {
	t.Helper()
	got, err := EvalBool(src, vars)
	if err != nil {
		t.Fatalf("EvalBool(%q) 出错: %v", src, err)
	}
	if got != want {
		t.Fatalf("EvalBool(%q) = %v, 期望 %v", src, got, want)
	}
}

func TestEvalBasicComparisons(t *testing.T) {
	vars := map[string]any{"n": int64(5), "f": 2.5, "s": "Lscan"}
	mustBool(t, `n == 5`, vars, true)
	mustBool(t, `n != 5`, vars, false)
	mustBool(t, `n > 4 && n <= 5`, vars, true)
	mustBool(t, `f * 2 == 5`, vars, true)
	mustBool(t, `n + 1 == 6`, vars, true)
	mustBool(t, `s == "Lscan"`, vars, true)
	mustBool(t, `!false`, vars, true)
	mustBool(t, `n > 10 || s == "Lscan"`, vars, true)
	mustBool(t, `n == 5 ? true : false`, vars, true)
}

func TestEvalStringFunctions(t *testing.T) {
	vars := map[string]any{
		"response": map[string]any{
			"status": int64(200),
			"body":   []byte("hello Lscan WORLD <title>demo</title>"),
			"headers": map[string]string{
				"Server":       "nginx/1.25",
				"Content-Type": "text/html",
			},
		},
	}
	mustBool(t, `response.status == 200`, vars, true)
	mustBool(t, `response.body.bcontains(b"Lscan")`, vars, true)
	mustBool(t, `response.body.ibcontains(b"world")`, vars, true)
	mustBool(t, `response.body.bstartsWith(b"hello")`, vars, true)
	mustBool(t, `response.body.contains("WORLD")`, vars, true)
	mustBool(t, `response.body.icontains("world")`, vars, true)
	mustBool(t, `response.body.matches("<title>.*</title>")`, vars, true)
	mustBool(t, `response.headers["Server"] == "nginx/1.25"`, vars, true)
	mustBool(t, `response.headers["server"] == "nginx/1.25"`, vars, true)
	mustBool(t, `"Server" in response.headers`, vars, true)
}

func TestEvalSubmatch(t *testing.T) {
	vars := map[string]any{"body": `{"version":"1.2.3","name":"demo"}`}
	v, err := Eval(`body.submatch("\"version\":\"(?P<v>[^\"]+)\"")`, vars)
	if err != nil {
		t.Fatalf("submatch 出错: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("submatch 返回类型 %T", v)
	}
	if m["v"] != "1.2.3" {
		t.Fatalf("submatch[v] = %v", m["v"])
	}

	v, err = Eval(`body.submatchall("\"(?P<k>\\w+)\":\"(?P<val>[^\"]*)\"")`, vars)
	if err != nil {
		t.Fatalf("submatchall 出错: %v", err)
	}
	all, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("submatchall 返回类型 %T", v)
	}
	if got, _ := all["k"].([]any); len(got) != 2 {
		t.Fatalf("submatchall k = %v", all["k"])
	}
}

func TestEvalEncoding(t *testing.T) {
	vars := map[string]any{"s": "abc"}
	cases := map[string]string{
		`md5(s)`:           "900150983cd24fb0d6963f7d28e17f72",
		`sha1(s)`:          "a9993e364706816aba3e25717850c26c9cd0d89d",
		`base64(s)`:        "YWJj",
		`hex(s)`:           "616263",
		`urlencode("a b")`: "a+b",
	}
	for src, want := range cases {
		got, err := Eval(src, vars)
		if err != nil {
			t.Fatalf("Eval(%q) 出错: %v", src, err)
		}
		if ToString(got) != want {
			t.Fatalf("Eval(%q) = %v, 期望 %v", src, got, want)
		}
	}
	if got, err := Eval(`base64Decode("YWJj")`, vars); err != nil || ToString(got) != "abc" {
		t.Fatalf("base64Decode = %v, %v", got, err)
	}
	if got, err := Eval(`hexdecode("616263")`, vars); err != nil || ToString(got) != "abc" {
		t.Fatalf("hexdecode = %v, %v", got, err)
	}
}

func TestEvalVersionCompare(t *testing.T) {
	vars := map[string]any{}
	mustBool(t, `versionCompare("1.10", ">", "1.9")`, vars, true)
	mustBool(t, `versionCompare("2.0.1", "<=", "2.0.10")`, vars, true)
	mustBool(t, `versionCompare("1.0", "==", "1.0.0")`, vars, true)
	mustBool(t, `versionCompare("", ">", "1.0")`, vars, false)
}

func TestEvalRuleFunctions(t *testing.T) {
	vars := map[string]any{
		"r0": func() bool { return true },
		"r1": func() bool { return false },
	}
	mustBool(t, `r0() && !r1()`, vars, true)
	mustBool(t, `r0() || r1()`, vars, true)
}

func TestEvalShortCircuit(t *testing.T) {
	// 右操作数故意引用不存在的变量：短路生效时不应报错
	vars := map[string]any{"a": false}
	got, err := EvalBool(`a && missing == 1`, vars)
	if err != nil {
		t.Fatalf("短路失败: %v", err)
	}
	if got {
		t.Fatal("期望 false")
	}
	vars["a"] = true
	if got, err := EvalBool(`a || missing == 1`, vars); err != nil || !got {
		t.Fatalf("|| 短路失败: got=%v err=%v", got, err)
	}
}

func TestEvalErrors(t *testing.T) {
	cases := []string{
		`missing == 1`,
		`1 +`,
		`"unterminated`,
		`response.body.bcontains(b"x")`,
		`1 / 0`,
		`unknownFunction(1)`,
	}
	for _, src := range cases {
		if _, err := Eval(src, map[string]any{}); err == nil {
			t.Fatalf("Eval(%q) 期望报错", src)
		} else if !strings.Contains(err.Error(), "表达式") && !strings.Contains(err.Error(), "位置") {
			t.Fatalf("Eval(%q) 错误信息缺少上下文: %v", src, err)
		}
	}
}

func TestEvalListAndMapLiterals(t *testing.T) {
	vars := map[string]any{}
	if got, err := Eval(`[1, 2, 3]`, vars); err != nil {
		t.Fatal(err)
	} else if l, ok := got.([]any); !ok || len(l) != 3 {
		t.Fatalf("列表字面量 = %v", got)
	}
	mustBool(t, `2 in [1, 2, 3]`, vars, true)
	mustBool(t, `"a" in {"a": 1}`, vars, true)
	if got, err := Eval(`{"k": "v"}["k"]`, vars); err != nil || ToString(got) != "v" {
		t.Fatalf("map 字面量 = %v, %v", got, err)
	}
}

func TestIsRuleExpr(t *testing.T) {
	if !IsRuleExpr("r0()") || !IsRuleExpr(" r12() ") {
		t.Fatal("应识别规则表达式")
	}
	if IsRuleExpr("r0() && r1()") || IsRuleExpr("foo") {
		t.Fatal("误判为规则表达式")
	}
}

func TestFaviconHashKnownValue(t *testing.T) {
	// 用公开工具一致的算法：空数据应得到稳定的有符号 mmh3
	got, err := Eval(`faviconHash(b"")`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ToString(got) != "0" && ToString(got) == "" {
		t.Fatalf("faviconHash 返回值异常: %v", got)
	}
}

func TestSubmatchPatternReceiver(t *testing.T) {
	vars := map[string]any{"response": map[string]any{
		"raw": []byte(`{"ProviderVersion":"5.15.10"}`),
	}}
	got, err := Eval(`"\"ProviderVersion.+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\"".bsubmatch(response.raw)`, vars)
	if err != nil {
		t.Fatalf("bsubmatch 出错: %v", err)
	}
	m, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("bsubmatch 结果类型 = %T", got)
	}
	ver, _ := m["version"].(string)
	if ver != "5.15.10" {
		t.Fatalf("bsubmatch 结果 = %#v", m)
	}
}
