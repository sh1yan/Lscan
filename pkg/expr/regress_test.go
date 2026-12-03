package expr

import (
	"strings"
	"testing"
	"time"
)

// 回归：非法 UTF-8 字节让词法分析器原地自旋。
//
// 0xE4 这类孤立续字节会被 isIdentStart(rune(c)) 当成字母（rune(0xE4)='ä'），
// 但 scanIdent 用 DecodeRuneInString 解出 RuneError/size=1 后立刻 break，
// 返回的 next 仍等于当前位置 —— 于是 for 循环永不前进，一边吃 CPU 一边
// 无限 append token，直到 OOM。模板 expression 来自外部 YAML，必须报错而不是自旋。
//
// 该用例由 FuzzEval 发现（语料见 testdata/fuzz/FuzzEval）。
func TestLexRejectsInvalidUTF8(t *testing.T) {
	for _, src := range []string{
		"b\xe4\xe3",
		"\xe4",
		"a \xff",
	} {
		done := make(chan error, 1)
		go func(s string) {
			_, err := Compile(s)
			done <- err
		}(src)
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("Compile(%q) 期望报错", src)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Compile(%q) 未返回（词法器死循环）", src)
		}
	}
}

// 回归：% 0.1 这类"浮点不为零、截断后为零"的除数触发 integer divide by zero。
func TestEvalModuloByZeroAfterTruncation(t *testing.T) {
	for _, src := range []string{
		"0 % 0.1",
		"1 % 0.5",
		"7 % -0.2",
		"0 % 0",
	} {
		v, err := Eval(src, nil)
		if err == nil {
			t.Fatalf("Eval(%q) 期望取余除零错误，实际返回 %v", src, v)
		}
		if !strings.Contains(err.Error(), "0") {
			t.Fatalf("Eval(%q) 错误信息不明确: %v", src, err)
		}
	}
}

// 正常取余不能被上面的修复误伤。
func TestEvalModuloStillWorks(t *testing.T) {
	v, err := Eval("7 % 3", nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if got, ok := v.(int64); !ok || got != 1 {
		t.Fatalf("7 %% 3 = %v(%T), want 1", v, v)
	}
}

// 求值期 panic 必须被兜成 error —— 一条坏模板不该带走扫描进程。
func TestEvalNeverPanics(t *testing.T) {
	cases := []string{
		`1 / 0`,
		`[][0]`,
		`{"a":1}["a"]["b"]`,
		`"abc".nope()`,
		`1 + "a"`,
		`len(1)`,
	}
	for _, src := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Eval(%q) panic: %v", src, r)
				}
			}()
			_, _ = Eval(src, nil)
		}()
	}
}
