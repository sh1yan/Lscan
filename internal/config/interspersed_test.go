package config

import "testing"

// 位置参数写在 flag 前后必须表现一致：标准库 flag 会在第一个位置参数处停止解析，
// 修复前 `lscan 192.168.1.10 -p 28080 -np` 会静默忽略 -p / -np。
func TestFlagsAfterPositionalTarget(t *testing.T) {
	cfg, err := Parse([]string{"192.168.1.10", "-p", "28080", "-np", "-m", "webtitle"})
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.Host != "192.168.1.10" {
		t.Fatalf("Host = %q", cfg.Host)
	}
	if cfg.Port != "28080" {
		t.Fatalf("位置参数后的 -p 未生效: %q", cfg.Port)
	}
	if !cfg.NoProbe {
		t.Fatal("位置参数后的 -np 未生效")
	}
	if cfg.Module != "webtitle" {
		t.Fatalf("位置参数后的 -m 未生效: %q", cfg.Module)
	}
}

func TestFlagsBeforePositionalTarget(t *testing.T) {
	cfg, err := Parse([]string{"-p", "28080", "-np", "192.168.1.10"})
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.Host != "192.168.1.10" || cfg.Port != "28080" || !cfg.NoProbe {
		t.Fatalf("flag 前置写法解析错误: host=%q port=%q np=%v", cfg.Host, cfg.Port, cfg.NoProbe)
	}
}

func TestUnknownFlagAfterPositionalTarget(t *testing.T) {
	if _, err := Parse([]string{"127.0.0.1", "-zzz"}); err == nil {
		t.Fatal("位置参数后的未知 flag 应该报错，不能静默忽略")
	}
}

// `--` 之后的内容是位置参数，不应再当 flag 解析。
func TestDoubleDashStopsFlagParsing(t *testing.T) {
	cfg, err := Parse([]string{"-h", "192.168.1.10", "--", "-p", "28080"})
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.Port != "" {
		t.Fatalf("-- 之后的 -p 不应生效: %q", cfg.Port)
	}
}

// bool flag 的 = 写法不受重排影响。
func TestInterspersedBoolFlagWithValue(t *testing.T) {
	cfg, err := Parse([]string{"127.0.0.1", "-np=false", "-p", "80,443"})
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if cfg.NoProbe {
		t.Fatal("-np=false 应解析为 false")
	}
	if cfg.Port != "80,443" {
		t.Fatalf("Port = %q", cfg.Port)
	}
}
