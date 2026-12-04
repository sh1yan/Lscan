package config

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseBasic(t *testing.T) {
	cfg, err := Parse([]string{"-h", "192.168.1.0/24", "-p", "22,80"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeInfo {
		t.Fatalf("默认应为信息收集模式: %v", cfg.Mode)
	}
	if cfg.PortThreads != 1000 || cfg.BruteThreads != 8 {
		t.Fatalf("默认并发不对: %+v", cfg)
	}
	if len(cfg.Passwords) == 0 {
		t.Fatal("应载入默认密码字典")
	}
}

func TestParseModes(t *testing.T) {
	cfg, _ := Parse([]string{"-h", "1.1.1.1", "-satt"})
	if cfg.Mode != ModeAttack {
		t.Fatalf("got %v", cfg.Mode)
	}
	cfg, _ = Parse([]string{"-h", "1.1.1.1", "-m", "ssh,redis"})
	if cfg.Mode != ModeSingle || cfg.Module != "ssh,redis" {
		t.Fatalf("got %v %q", cfg.Mode, cfg.Module)
	}
}

func TestDurationFlagForms(t *testing.T) {
	cases := map[string]time.Duration{
		"3":     3 * time.Second,
		"3s":    3 * time.Second,
		"500ms": 500 * time.Millisecond,
	}
	for in, want := range cases {
		cfg, err := Parse([]string{"-h", "1.1.1.1", "-time", in})
		if err != nil {
			t.Fatalf("-time %s: %v", in, err)
		}
		if cfg.Timeout != want {
			t.Fatalf("-time %s = %s, want %s", in, cfg.Timeout, want)
		}
	}
	if _, err := Parse([]string{"-h", "1.1.1.1", "-time", "abc"}); err == nil {
		t.Fatal("非法时长应报错")
	}
}

func TestNoTarget(t *testing.T) {
	if _, err := Parse(nil); !errors.Is(err, ErrNoTarget) {
		t.Fatalf("got %v", err)
	}
	// -modules 不需要目标
	if _, err := Parse([]string{"-modules"}); err != nil {
		t.Fatalf("-modules 不应要求目标: %v", err)
	}
}

func TestPortsExplicit(t *testing.T) {
	cfg, _ := Parse([]string{"-h", "1.1.1.1"})
	if cfg.PortsExplicit {
		t.Fatal("未指定端口时应为 false")
	}
	cfg, _ = Parse([]string{"-h", "1.1.1.1", "-p", "80"})
	if !cfg.PortsExplicit {
		t.Fatal("-p 时应为 true")
	}
	cfg, _ = Parse([]string{"-h", "1.1.1.1", "-apon"})
	if !cfg.PortsExplicit {
		t.Fatal("-apon 时应为 true")
	}
}

func TestLegacyFlagsAccepted(t *testing.T) {
	cfg, err := Parse([]string{"-h", "1.1.1.1", "-dns", "-full", "-nopoc", "-cookie", "x=1", "-pocname", "weblogic", "-num", "30"})
	if err != nil {
		t.Fatalf("老参数应被接受: %v", err)
	}
	// -cookie 已从"兼容保留"升级为真实生效的全局 Cookie（带认证的 PoC 需要它）
	if cfg.Cookie != "x=1" || cfg.Legacy.PocNum != 30 {
		t.Fatalf("字段未写入: cookie=%q legacy=%+v", cfg.Cookie, cfg.Legacy)
	}
}

func TestSocks5Normalized(t *testing.T) {
	cfg, _ := Parse([]string{"-h", "1.1.1.1", "-socks5", "127.0.0.1:1080"})
	if cfg.Socks5 != "socks5://127.0.0.1:1080" {
		t.Fatalf("got %q", cfg.Socks5)
	}
}

func TestUsageText(t *testing.T) {
	if !strings.Contains(UsageText(), "-modules") {
		t.Fatal("帮助文本缺少 -modules")
	}
	var buf bytes.Buffer
	buf.WriteString(UsageText())
	if buf.Len() < 100 {
		t.Fatal("帮助文本过短")
	}
}

func TestPocAndReportFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"-h", "1.1.1.1",
		"-m", "poc",
		"-poc", "./pocs/disclosure",
		"-pocsev", "high,critical",
		"-poctag", "rce,disclosure",
		"-pockw", "git",
		"-pocmax", "50",
		"-poct", "4",
		"-html", "report.html",
		"-json-summary", "summary.json",
		"-nosp",
		"-fprules", "rules.yaml",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PocPath != "./pocs/disclosure" || cfg.PocMax != 50 || cfg.PocThreads != 4 {
		t.Fatalf("PoC 参数解析错误: %+v", cfg)
	}
	if len(cfg.PocSeverity) != 2 || len(cfg.PocTags) != 2 || cfg.PocKeyword != "git" {
		t.Fatalf("PoC 过滤参数错误: %v %v %q", cfg.PocSeverity, cfg.PocTags, cfg.PocKeyword)
	}
	if cfg.HTMLFile != "report.html" || cfg.JSONSummary != "summary.json" {
		t.Fatalf("报告参数错误: %+v", cfg)
	}
	if !cfg.NoServiceProbe || cfg.FingerprintRules != "rules.yaml" {
		t.Fatalf("指纹参数错误: %+v", cfg)
	}
}

func TestPocThreadsClamped(t *testing.T) {
	cfg, err := Parse([]string{"-h", "1.1.1.1", "-poct", "999"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PocThreads != 64 {
		t.Fatalf("poct 应被收敛到 64，实际 %d", cfg.PocThreads)
	}
}

// TestHelpReturnsErrHelp -help 必须是「安静退出」信号，而不是参数错误：
// 老版本把它当普通解析错误，于是用法打印两遍并多出一行"参数错误: flag: help requested"。
func TestHelpReturnsErrHelp(t *testing.T) {
	_, err := Parse([]string{"-help"})
	if !errors.Is(err, ErrHelp) {
		t.Fatalf("-help 应返回 ErrHelp，实际 %v", err)
	}
	if errors.Is(err, ErrNoTarget) {
		t.Fatal("-help 不应落到 ErrNoTarget 分支")
	}
}

// TestPortKernelFlags 端口内核参数：默认值与非法档位都要有确定行为。
func TestPortKernelFlags(t *testing.T) {
	cfg, err := Parse([]string{"-h", "1.1.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NoAdaptiveTimeout || cfg.LinkProfile != "auto" || cfg.ResumeFile != "" || cfg.ReportStates {
		t.Fatalf("端口内核默认值不对: %+v", cfg)
	}
	cfg, err = Parse([]string{"-h", "1.1.1.1", "-no-adaptive", "-link-profile", "WAN", "-resume", "r.lscan", "-states"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.NoAdaptiveTimeout || cfg.LinkProfile != "wan" || cfg.ResumeFile != "r.lscan" || !cfg.ReportStates {
		t.Fatalf("端口内核参数解析错误: %+v", cfg)
	}
	if _, err := Parse([]string{"-h", "1.1.1.1", "-link-profile", "space"}); err == nil {
		t.Fatal("未知链路档位应报错")
	}
}

// TestOOBFlags -oob-listen 自动推导 -oob-server，-oob-wait 支持纯秒数。
func TestOOBFlags(t *testing.T) {
	cfg, err := Parse([]string{"-h", "1.1.1.1", "-oob-listen", "0.0.0.0:9999", "-oob-wait", "5"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OOBServer != "http://127.0.0.1:9999" {
		// 监听在通配地址时，客户端要拨的是回环地址（见 loopbackForListen）
		t.Fatalf("应自动推导反连地址，实际 %q", cfg.OOBServer)
	}
	if cfg.OOBWait != 5*time.Second {
		t.Fatalf("oob-wait 解析错误: %s", cfg.OOBWait)
	}
	cfg, _ = Parse([]string{"-h", "1.1.1.1", "-oob-server", "10.0.0.5:9999"})
	if cfg.OOBServer != "http://10.0.0.5:9999" {
		t.Fatalf("缺少 scheme 时应补 http://，实际 %q", cfg.OOBServer)
	}
}

// TestFingerprintFlags 内置指纹库默认开，可用 -nofp 关；-fpassets 有上下界。
func TestFingerprintFlags(t *testing.T) {
	cfg, _ := Parse([]string{"-h", "1.1.1.1"})
	if cfg.NoBuiltinFP || cfg.FPAssets != 10 {
		t.Fatalf("指纹默认值不对: %+v", cfg)
	}
	cfg, _ = Parse([]string{"-h", "1.1.1.1", "-nofp", "-fpassets", "99"})
	if !cfg.NoBuiltinFP || cfg.FPAssets != 50 {
		t.Fatalf("fpassets 应被收敛到 50: %+v", cfg)
	}
}

// TestOOBListenWildcard 监听在通配地址时，客户端地址必须换成回环：
// 0.0.0.0 作为拨号目的地址在不同平台上行为不一致。
func TestOOBListenWildcard(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0:9999":   "http://127.0.0.1:9999",
		"[::]:9999":      "http://127.0.0.1:9999",
		":9999":          "http://127.0.0.1:9999",
		"10.0.0.5:9999":  "http://10.0.0.5:9999",
		"127.0.0.1:9999": "http://127.0.0.1:9999",
	}
	for listen, want := range cases {
		cfg, err := Parse([]string{"-h", "1.1.1.1", "-oob-listen", listen})
		if err != nil {
			t.Fatalf("-oob-listen %s: %v", listen, err)
		}
		if cfg.OOBServer != want {
			t.Fatalf("-oob-listen %s → %q，期望 %q", listen, cfg.OOBServer, want)
		}
	}
}

// TestOOBAuto 自动反连的开关规则：
//   - 会跑 PoC 的模式（-satt / -m poc）默认起本地收集器；
//   - 信息收集模式、只跑其它插件时不占端口；
//   - 用户显式给 -oob-listen / -oob-server / -oob-auto=false 时一切照旧。
func TestOOBAuto(t *testing.T) {
	cases := []struct {
		args      []string
		wantAuto  bool
		wantList  string
		wantSrver string
	}{
		{[]string{"-h", "10.0.0.1", "-satt"}, true, DefaultOOBListenAddr, ""},
		{[]string{"-h", "10.0.0.1", "-satt", "-oob-auto=false"}, false, "", ""},
		{[]string{"-h", "10.0.0.1"}, false, "", ""},
		{[]string{"-h", "10.0.0.1", "-m", "ssh,redis"}, false, "", ""},
		{[]string{"-u", "http://10.0.0.1", "-m", "poc"}, true, DefaultOOBListenAddr, ""},
		{[]string{"-h", "10.0.0.1", "-satt", "-oob-listen", "127.0.0.1:9999"}, false, "127.0.0.1:9999", "http://127.0.0.1:9999"},
		{[]string{"-h", "10.0.0.1", "-satt", "-oob-server", "http://10.0.0.9:9999"}, false, "", "http://10.0.0.9:9999"},
	}
	for _, c := range cases {
		cfg, err := Parse(c.args)
		if err != nil {
			t.Fatalf("Parse(%v): %v", c.args, err)
		}
		if cfg.OOBListenAuto != c.wantAuto {
			t.Errorf("%v: OOBListenAuto=%v, want %v", c.args, cfg.OOBListenAuto, c.wantAuto)
		}
		if cfg.OOBListen != c.wantList {
			t.Errorf("%v: OOBListen=%q, want %q", c.args, cfg.OOBListen, c.wantList)
		}
		if cfg.OOBServer != c.wantSrver {
			t.Errorf("%v: OOBServer=%q, want %q", c.args, cfg.OOBServer, c.wantSrver)
		}
	}
}
