package config

import (
	"strings"
	"testing"
)

// 端口表达式校验：这些输入过去会被"悄悄修正"（反向交换、越界夹边界），
// 用户改了参数却看不出变化，只能怀疑工具没生效。
func TestValidatePortExpr(t *testing.T) {
	ok := []string{
		"", "80", "22,80,443", "1-65535", "8000-8010,443", " 80 , 443 ",
	}
	for _, s := range ok {
		if err := ValidatePortExpr(s); err != nil {
			t.Errorf("ValidatePortExpr(%q) = %v, want nil", s, err)
		}
	}

	bad := []struct {
		in   string
		want string
	}{
		{"100-1", "颠倒"},
		{"0", "越界"},
		{"65536", "越界"},
		{"0-80", "越界"},
		{"80000-80100", "越界"},
		{"abc", "非法"},
		{"80,,443", "空的项"},
		{"8000-", "格式非法"},
		{"-8000", "格式非法"},
		{"1-2-3", "格式非法"},
	}
	for _, c := range bad {
		err := ValidatePortExpr(c.in)
		if err == nil {
			t.Errorf("ValidatePortExpr(%q) 应报错", c.in)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("ValidatePortExpr(%q) 错误信息没说到点子上: %v", c.in, err)
		}
	}
}

// 显式传了非法值 → 解析期就报错（exit 2），而不是等扫到一半才发现。
func TestParseRejectsBadValues(t *testing.T) {
	cases := [][]string{
		{"-h", "127.0.0.1", "-p", "100-1"},
		{"-h", "127.0.0.1", "-p", "0"},
		{"-h", "127.0.0.1", "-t", "0"},
		{"-h", "127.0.0.1", "-tps", "0"},
		{"-h", "127.0.0.1", "-wt", "-3"},
		{"-h", "127.0.0.1", "-rate", "-1"},
		{"-h", "127.0.0.1", "-retry", "-2"},
		{"-h", "127.0.0.1", "-poct", "0"},
		{"-h", "127.0.0.1", "-pocmax", "-1"},
		{"-h", "127.0.0.1", "-fpassets", "-5"},
		{"-h", "127.0.0.1", "-time", "0"},
		{"-h", "127.0.0.1", "-wto", "0"},
	}
	for _, args := range cases {
		if _, err := Parse(args); err == nil {
			t.Errorf("Parse(%v) 应报错", args)
		}
	}
}

// 默认值必须永远合法：用户没写这些参数时不能被校验拦下来。
func TestParseKeepsDefaultsValid(t *testing.T) {
	cfg, err := Parse([]string{"-h", "127.0.0.1"})
	if err != nil {
		t.Fatalf("默认参数不该报错: %v", err)
	}
	if cfg.PortThreads < 1 || cfg.BruteThreads < 1 || cfg.WebThreads < 1 {
		t.Fatalf("默认并发数不合法: %+v", cfg)
	}
	if cfg.Rate != 0 {
		t.Fatalf("默认 -rate 应为 0（不限速），实际 %d", cfg.Rate)
	}
}

// 合法的显式值不能被误伤。
func TestParseAcceptsGoodValues(t *testing.T) {
	args := []string{"-h", "127.0.0.1", "-p", "1-65535", "-t", "4", "-tps", "200", "-wt", "50",
		"-rate", "0", "-retry", "0", "-time", "3s", "-wto", "500ms", "-poct", "16", "-pocmax", "0"}
	cfg, err := Parse(args)
	if err != nil {
		t.Fatalf("合法参数被拒: %v", err)
	}
	if cfg.BruteThreads != 4 || cfg.PortThreads != 200 || cfg.WebThreads != 50 {
		t.Fatalf("参数未生效: %+v", cfg)
	}
}
