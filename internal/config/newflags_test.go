package config

import "testing"

// 新增开关的解析与默认值。
func TestNewFlags(t *testing.T) {
	cfg, err := Parse([]string{"-h", "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ShowVersion {
		t.Fatal("-version 默认应为 false")
	}
	if cfg.WantsPoc() {
		t.Fatal("信息收集模式不应要求加载 PoC")
	}
	if cfg.PocCache {
		t.Fatal("-poc-cache 默认应为 false")
	}
	if cfg.AssetsFile != "" || cfg.SARIFFile != "" {
		t.Fatal("-assets / -sarif 默认应为空")
	}

	cfg, err = Parse([]string{"-h", "10.0.0.1", "-poc-cache",
		"-assets", "a.csv", "-sarif", "r.sarif"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PocCache || cfg.AssetsFile != "a.csv" || cfg.SARIFFile != "r.sarif" {
		t.Fatalf("新开关未生效: %+v", cfg)
	}

	// -version 不需要目标
	cfg, err = Parse([]string{"-version"})
	if err != nil {
		t.Fatalf("-version 不应要求目标: %v", err)
	}
	if !cfg.ShowVersion {
		t.Fatal("-version 未解析")
	}

	// -satt 必须要求加载 PoC；-m ssh 不要求
	if cfg, err = Parse([]string{"-h", "10.0.0.1", "-satt"}); err != nil || !cfg.WantsPoc() {
		t.Fatalf("-satt 应加载 PoC: %v", err)
	}
	if cfg, err = Parse([]string{"-h", "10.0.0.1", "-m", "ssh"}); err != nil || cfg.WantsPoc() {
		t.Fatalf("-m ssh 不应加载 PoC: %v", err)
	}
	if cfg, err = Parse([]string{"-u", "http://a/", "-m", "poc"}); err != nil || !cfg.WantsPoc() {
		t.Fatalf("-m poc 应加载 PoC: %v", err)
	}
}
