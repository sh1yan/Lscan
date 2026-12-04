package config

import (
	"strings"
	"testing"
)

// 新增/收紧的参数校验：显式非法值必须报错，不能静默。
func TestStricterExplicitValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"apon 与 p 冲突", []string{"-h", "127.0.0.1", "-p", "80", "-apon"}, "-apon"},
		{"pocsev 非法级别", []string{"-h", "127.0.0.1", "-pocsev", "bogus"}, "-pocsev"},
		{"logl 越界", []string{"-h", "127.0.0.1", "-logl", "9"}, "-logl"},
		{"logl 为负", []string{"-h", "127.0.0.1", "-logl", "-2"}, "-logl"},
		{"iface 非本机", []string{"-h", "127.0.0.1", "-iface", "8.8.8.8"}, "不是本机"},
		{"o 与 json 同路径", []string{"-h", "127.0.0.1", "-o", "./x.txt", "-json", "./x.txt"}, "-o 与 -json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.args)
			if err == nil {
				t.Fatalf("应报错，实际通过")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误信息应包含 %q，实际 %q", tc.want, err.Error())
			}
		})
	}
}

// 合法值不能被新校验误伤。
func TestStricterValidationAllowsValid(t *testing.T) {
	if _, err := Parse([]string{"-h", "127.0.0.1", "-p", "80", "-pocsev", "critical,HIGH", "-logl", "5", "-iface", "127.0.0.1"}); err != nil {
		t.Fatalf("合法参数被拒: %v", err)
	}
	if _, err := Parse([]string{"-h", "127.0.0.1", "-o", "a.txt", "-json", "b.jsonl"}); err != nil {
		t.Fatalf("不同输出路径被拒: %v", err)
	}
}

// 0 是 -pocsev 之外的合法边界：-logl 0 允许。
func TestLogLevelZeroAllowed(t *testing.T) {
	if _, err := Parse([]string{"-h", "127.0.0.1", "-logl", "0"}); err != nil {
		t.Fatalf("-logl 0 应允许: %v", err)
	}
}
