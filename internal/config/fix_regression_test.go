package config

import (
	"strings"
	"testing"
	"time"
)

// TestDurationParseErrorIsReportedOnce 回归：-time 写错时不能出现
// "invalid value …" + 用法 + "参数错误: invalid value …" + 用法（246 行）。
//
// 现在 Set 不向 flag 包返回错误，解析失败统一由 validateExplicit 报一条，
// main 只打印一次 "参数错误" + 一次用法。
func TestDurationParseErrorIsReportedOnce(t *testing.T) {
	_, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-time", "abc"})
	if err == nil {
		t.Fatal("-time abc 应该报错")
	}
	msg := err.Error()
	if strings.Contains(msg, "invalid value") {
		t.Fatalf("错误信息里不该带 flag 包的原文: %q", msg)
	}
	if !strings.Contains(msg, "-time") || !strings.Contains(msg, "无法解析时长") {
		t.Fatalf("错误信息应指明 -time 与原因，实际 %q", msg)
	}
	for _, name := range []string{"-wto", "-gt", "-oob-wait", "-vuln-budget"} {
		if _, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", name, "nope"}); err == nil ||
			!strings.Contains(err.Error(), name) {
			t.Fatalf("%s 解析失败应报出参数名，实际 %v", name, err)
		}
	}
}

// TestDurationStillWorks 合法取值（纯秒 / 带单位）仍然生效。
func TestDurationStillWorks(t *testing.T) {
	cfg, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-time", "3", "-wto", "500ms", "-gt", "1h"})
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.Timeout != 3*time.Second {
		t.Fatalf("-time 3 = %s", cfg.Timeout)
	}
	if cfg.WebTimeout != 500*time.Millisecond {
		t.Fatalf("-wto 500ms = %s", cfg.WebTimeout)
	}
	if cfg.GlobalTimeout != time.Hour {
		t.Fatalf("-gt 1h = %s", cfg.GlobalTimeout)
	}
	// 负数仍然被范围校验拦住
	if _, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-time", "-1s"}); err == nil {
		t.Fatal("-time -1s 应该报错")
	}
}

// TestOutputPathsMustDiffer 回归：-html 与 -o 指向同一个文件时，HTML 会覆盖文本报告。
// 现在所有产物路径两两校验（相对/绝对写法都要认出来）。
func TestOutputPathsMustDiffer(t *testing.T) {
	base := []string{"-h", "127.0.0.1", "-p", "1"}
	cases := [][]string{
		{"-o", "r.txt", "-html", "r.txt"},
		{"-o", "r.txt", "-json", "r.txt"},
		{"-json", "r.jsonl", "-sarif", "r.jsonl"},
		{"-assets", "a.csv", "-json-summary", "a.csv"},
		{"-o", "./out/r.txt", "-sarif", "out/r.txt"},
		{"-o", "r.txt", "-html", "./r.txt"},
	}
	for _, extra := range cases {
		args := append(append([]string{}, base...), extra...)
		if _, err := Parse(args); err == nil {
			t.Fatalf("同一路径应报错: %v", extra)
		} else if !strings.Contains(err.Error(), "不能指向同一个文件") {
			t.Fatalf("错误文案不对: %v", err)
		}
	}
	// 不同路径照常通过
	if _, err := Parse(append(append([]string{}, base...), "-o", "a.txt", "-html", "b.html")); err != nil {
		t.Fatalf("不同路径不该报错: %v", err)
	}
}

// TestShellcodeValidation 回归：-sc 写什么都会被接受，直到真正投放时才失败。
func TestShellcodeValidation(t *testing.T) {
	base := []string{"-h", "127.0.0.1", "-p", "445", "-m", "ms17010exp"}
	for _, v := range []string{"bind", "add", "guest", "file:/tmp/sc.bin", "deadbeef"} {
		if _, err := Parse(append(append([]string{}, base...), "-sc", v)); err != nil {
			t.Fatalf("-sc %s 应该合法: %v", v, err)
		}
	}
	for _, v := range []string{"weird", "file:", "abc"} {
		if _, err := Parse(append(append([]string{}, base...), "-sc", v)); err == nil {
			t.Fatalf("-sc %s 应该报错", v)
		}
	}
}

// TestOOBDNSSuffixValidation 回归：非法后缀会被拼进模板，静默接受等于白配。
func TestOOBDNSSuffixValidation(t *testing.T) {
	base := []string{"-h", "127.0.0.1", "-p", "1"}
	for _, v := range []string{"oob.example.com", "x.y.z"} {
		if _, err := Parse(append(append([]string{}, base...), "-oob-dns-suffix", v)); err != nil {
			t.Fatalf("合法后缀被拒: %s %v", v, err)
		}
	}
	for _, v := range []string{"::: bad", "http://x.com", ".a.com", "a.com.", "nodot"} {
		if _, err := Parse(append(append([]string{}, base...), "-oob-dns-suffix", v)); err == nil {
			t.Fatalf("非法后缀应报错: %q", v)
		}
	}
}

// TestAliveOnlyRejectsAttackMode 回归：-ao 与 -satt 同时给时静默按 -ao 执行。
func TestAliveOnlyRejectsAttackMode(t *testing.T) {
	if _, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-ao", "-satt"}); err == nil {
		t.Fatal("-ao 与 -satt 应报冲突")
	}
	if _, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-ao"}); err != nil {
		t.Fatalf("-ao 单独使用不该报错: %v", err)
	}
}

// TestLegacyNumNegative 回归：-num 是废弃参数，但负值仍要拦（其它数值参数都拦）。
func TestLegacyNumNegative(t *testing.T) {
	if _, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-num", "-5"}); err == nil {
		t.Fatal("-num -5 应报错")
	}
	if _, err := Parse([]string{"-h", "127.0.0.1", "-p", "1", "-num", "20"}); err != nil {
		t.Fatalf("-num 20 不该报错: %v", err)
	}
}
