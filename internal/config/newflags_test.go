package config

import (
	"flag"
	"io"
	"os"
	"regexp"
	"testing"
	"time"
)

// 这一批参数是"从 fscan 吸收"的核心项，任何一个没接上都会让对应用户
// 场景静默失效（flag 存在但不起作用是最难查的一类问题）。
func TestNewFlagsParsed(t *testing.T) {
	cfg, err := Parse([]string{
		"-h", "10.0.0.0/24",
		"-eh", "10.0.0.1,10.0.0.2",
		"-ehf", "ex.txt",
		"-ep", "22,8000-8002",
		"-gt", "30m",
		"-ao",
		"-nobr",
		"-ntp",
		"-nsp",
		"-upf", "pairs.txt",
		"-hashf", "hash.txt",
		"-hash", "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
		"-sshkey", "/tmp/id_rsa",
		"-domain", "CORP",
		"-iface", "127.0.0.1",
		"-ua", "Mozilla/5.0 test",
		"-cookie", "SESSION=abc",
		"-max-redirect", "3",
		"-ndjson",
		"-flush", "10",
		"-redis-shell", "/var/www/html/s.php",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if len(cfg.ExcludeHosts) != 2 {
		t.Fatalf("ExcludeHosts = %v", cfg.ExcludeHosts)
	}
	if cfg.ExcludeHostsFile != "ex.txt" {
		t.Fatalf("ExcludeHostsFile = %q", cfg.ExcludeHostsFile)
	}
	if len(cfg.ExcludePorts) != 4 { // 22 + 8000,8001,8002
		t.Fatalf("ExcludePorts = %v", cfg.ExcludePorts)
	}
	if cfg.GlobalTimeout != 30*time.Minute {
		t.Fatalf("GlobalTimeout = %v", cfg.GlobalTimeout)
	}
	if !cfg.AliveOnly || !cfg.NoBrute || !cfg.NoTCPProbe || !cfg.NoSubnetProbe {
		t.Fatalf("阶段开关未全部生效: ao=%v nobr=%v ntp=%v nsp=%v",
			cfg.AliveOnly, cfg.NoBrute, cfg.NoTCPProbe, cfg.NoSubnetProbe)
	}
	if cfg.UserPassFile != "pairs.txt" || cfg.HashFile != "hash.txt" {
		t.Fatalf("凭据文件参数未生效")
	}
	if cfg.HashValue == "" {
		t.Fatal("-hash 未生效")
	}
	if cfg.SSHKeyPath != "/tmp/id_rsa" || cfg.Domain != "CORP" {
		t.Fatalf("sshkey/domain 未生效: %q %q", cfg.SSHKeyPath, cfg.Domain)
	}
	if cfg.Iface != "127.0.0.1" {
		t.Fatalf("-iface = %q", cfg.Iface)
	}
	if cfg.UserAgent != "Mozilla/5.0 test" || cfg.Cookie != "SESSION=abc" {
		t.Fatalf("ua/cookie 未生效: %q %q", cfg.UserAgent, cfg.Cookie)
	}
	if cfg.MaxRedirect != 3 {
		t.Fatalf("MaxRedirect = %d", cfg.MaxRedirect)
	}
	if !cfg.NDJSON || cfg.FlushEvery != 10 {
		t.Fatalf("ndjson/flush 未生效: %v %d", cfg.NDJSON, cfg.FlushEvery)
	}
	if cfg.RedisShell != "/var/www/html/s.php" {
		t.Fatalf("-redis-shell = %q", cfg.RedisShell)
	}
}

// -gt 支持 "3600" 纯秒数与 "1h" 两种写法（与 -time 一致）
func TestGlobalTimeoutAcceptsSeconds(t *testing.T) {
	cfg, err := Parse([]string{"-h", "1.1.1.1", "-gt", "3600"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.GlobalTimeout != time.Hour {
		t.Fatalf("GlobalTimeout = %v, want 1h", cfg.GlobalTimeout)
	}
}

// -flush 默认 1（每条落盘）。这是抗 kill -9 的默认值，改错会让结果在
// 进程被杀时整批蒸发。
func TestFlushDefaultIsEveryRecord(t *testing.T) {
	cfg, err := Parse([]string{"-h", "1.1.1.1"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.FlushEvery != 1 {
		t.Fatalf("FlushEvery 默认 = %d, want 1", cfg.FlushEvery)
	}
}

// 显式给了非法值要报错，不能静默夹取——静默夹取会让"我改了参数却没变化"
// 变成无法排查的问题。
func TestNewFlagsRejectInvalid(t *testing.T) {
	cases := [][]string{
		{"-h", "1.1.1.1", "-ep", "8000-"},
		{"-h", "1.1.1.1", "-ep", "0"},
		{"-h", "1.1.1.1", "-gt", "-5"},
		{"-h", "1.1.1.1", "-flush", "-1"},
		{"-h", "1.1.1.1", "-max-redirect", "-1"},
		{"-h", "1.1.1.1", "-hash", "tooshort"},
		{"-h", "1.1.1.1", "-hash", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
		{"-h", "1.1.1.1", "-iface", "not-an-ip"},
	}
	for _, args := range cases {
		if _, err := Parse(args); err == nil {
			t.Fatalf("%v 应报参数错误", args)
		}
	}
}

// NTLM hash 的两种常见写法都要能归一化到 32 位小写 hex。
func TestNormalizeNTLMHash(t *testing.T) {
	cases := map[string]string{
		"31D6CFE0D16AE931B73C59D7E0C089C0":                                  "31d6cfe0d16ae931b73c59d7e0c089c0",
		"aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0": "31d6cfe0d16ae931b73c59d7e0c089c0",
		"0x31d6cfe0d16ae931b73c59d7e0c089c0":                                "31d6cfe0d16ae931b73c59d7e0c089c0",
	}
	for in, want := range cases {
		got, err := NormalizeNTLMHash(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got != want {
			t.Fatalf("%q → %q, want %q", in, got, want)
		}
	}
}

// -cookie 从"兼容保留"升级为真实生效的全局 Cookie：
// 带认证的 PoC/指纹抓取全靠它。
func TestCookieIsRealFlag(t *testing.T) {
	cfg, err := Parse([]string{"-h", "1.1.1.1", "-cookie", "a=1; b=2"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Cookie != "a=1; b=2" {
		t.Fatalf("Cookie = %q", cfg.Cookie)
	}
}

// TestUsageCoversAllFlags 每一个注册的 flag 都必须在 -h 里出现。
//
// 早先这里是手写白名单（只列 23 个"新参数"）：-plugdir 注册了、README 也写了，
// 唯独 -h 里没有，测试照样绿。现在遍历真实注册的 FlagSet，漏一个报一个。
func TestUsageCoversAllFlags(t *testing.T) {
	fs, _ := newFlagSet(&Config{})
	usage := UsageText()
	// 老兼容参数有意不写进帮助：它们只为"既有脚本不报错"而保留
	legacy := map[string]bool{
		"pocname": true, "dns": true, "full": true, "nopoc": true, "num": true,
	}
	var missing []string
	fs.VisitAll(func(f *flag.Flag) {
		if legacy[f.Name] {
			return
		}
		// 帮助里写成 "-h, -host" 或 "-user/-userf"，所以前后允许 , / ( 空白
		re := regexp.MustCompile(`(?m)(^|[\s,/(])-` + regexp.QuoteMeta(f.Name) + `($|[\s,/)])`)
		if !re.MatchString(usage) {
			missing = append(missing, "-"+f.Name)
		}
	})
	if len(missing) > 0 {
		t.Fatalf("UsageText 缺少 %d 个已注册参数：%v", len(missing), missing)
	}
}

// TestParseDoesNotPrintOnFlagErrors Parse 自己不能往 stderr 写：flag 包的输出
// 在 newFlagSet 里被 io.Discard 关掉了，错误统一由 main 打印一次
// （两边都打就是 248 行——同一段错误 + 两份用法）。
func TestParseDoesNotPrintOnFlagErrors(t *testing.T) {
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("创建管道失败: %v", err)
	}
	os.Stderr = w
	_, perr := Parse([]string{"-bogus"})
	os.Stderr = old
	_ = w.Close()
	out, _ := io.ReadAll(r)

	if perr == nil {
		t.Fatal("未知参数应返回错误")
	}
	if len(out) > 0 {
		t.Fatalf("Parse 不应自己打印任何内容（应由 main 统一打印一次），实际 %d 字节：%q", len(out), out)
	}
}
