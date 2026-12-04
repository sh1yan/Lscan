package target

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"Lscan/internal/config"
)

// 排除规则必须挡住"展开后"的具体地址，而不是只匹配用户写的那条字符串。
// 这里用 10.0.0.0/30 这种小段做断言，避免测试自己变成一个慢扫描。
func TestBuildExcludesHosts(t *testing.T) {
	cfg := &config.Config{
		Host:         "10.0.0.0/29", // .0-.7
		ExcludeHosts: []string{"10.0.0.2", "10.0.0.4-5"},
		Port:         "80",
	}
	set, err := Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	want := map[string]bool{"10.0.0.0": true, "10.0.0.1": true, "10.0.0.3": true,
		"10.0.0.6": true, "10.0.0.7": true}
	if len(set.Hosts) != len(want) {
		t.Fatalf("主机数 = %d（%v），want %d", len(set.Hosts), set.Hosts, len(want))
	}
	for _, h := range set.Hosts {
		if !want[h] {
			t.Fatalf("被排除的主机仍在目标里: %s（全部 %v）", h, set.Hosts)
		}
	}
	if set.ExcludedHosts == 0 {
		t.Fatal("ExcludedHosts 统计为 0，日志无法回显排除了多少")
	}
}

// CIDR 排除不能展开：/8 有 1677 万个地址，展开会吃掉几百 MB。
// 这里只验证它能正确匹配区间的两端与中间。
func TestExcludeCIDRDoesNotExpand(t *testing.T) {
	x, err := BuildExclude([]string{"10.0.0.0/8"}, "")
	if err != nil {
		t.Fatalf("BuildExclude: %v", err)
	}
	if len(x.ranges) != 1 {
		t.Fatalf("CIDR 应压成 1 条区间，实际 %d 条", len(x.ranges))
	}
	for _, h := range []string{"10.0.0.1", "10.1.2.3", "10.255.255.254"} {
		if !x.Match(h) {
			t.Fatalf("%s 应被排除", h)
		}
	}
	for _, h := range []string{"11.0.0.1", "9.255.255.255", "192.168.1.1"} {
		if x.Match(h) {
			t.Fatalf("%s 不应被排除", h)
		}
	}
}

func TestBuildExcludesPorts(t *testing.T) {
	cfg := &config.Config{
		Host:         "10.0.0.1",
		Port:         "22,80,443,8000-8002",
		ExcludePorts: []int{22, 8001},
	}
	set, err := Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	got := make(map[int]bool, len(set.Ports))
	for _, p := range set.Ports {
		got[p] = true
	}
	if got[22] || got[8001] {
		t.Fatalf("被排除的端口仍在: %v", set.Ports)
	}
	if !got[80] || !got[443] || !got[8000] || !got[8002] {
		t.Fatalf("不该被排除的端口丢了: %v", set.Ports)
	}
}

// -hf 里的 host:port 也要过 -ep，否则排除规则能被目标文件绕过。
func TestExcludePortsAppliesToHostPorts(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(f, []byte("10.0.0.5:8080\n10.0.0.6:9090\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		HostFile:     f,
		Port:         "80",
		ExcludePorts: []int{8080},
		ExcludeHosts: []string{"10.0.0.6"},
	}
	set, err := Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(set.HostPorts["10.0.0.5"]) != 0 {
		t.Fatalf("10.0.0.5:8080 的端口应被 -ep 排除，实际 %v", set.HostPorts["10.0.0.5"])
	}
	if _, ok := set.HostPorts["10.0.0.6"]; ok {
		t.Fatalf("被 -eh 排除的主机仍留在 HostPorts: %v", set.HostPorts)
	}
	for _, h := range set.Hosts {
		if h == "10.0.0.6" {
			t.Fatalf("被 -eh 排除的主机仍在目标里: %v", set.Hosts)
		}
	}
}

func TestExcludeFileWithComments(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "ex.txt")
	content := "# 办公段整段跳过\n10.0.1.0/24\n\n  10.0.0.9  # 打印机\n"
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	x, err := BuildExclude(nil, f)
	if err != nil {
		t.Fatalf("BuildExclude: %v", err)
	}
	if !x.Match("10.0.1.5") || !x.Match("10.0.0.9") {
		t.Fatal("排除文件里的规则未生效")
	}
	if x.Match("10.0.2.5") {
		t.Fatal("不应排除 10.0.2.5")
	}
}

// 非法表达式要在开扫前报错，而不是静默放行（静默放行的后果是"排除了但没生效"）
func TestExcludeInvalidExpr(t *testing.T) {
	if _, err := BuildExclude([]string{"10.0.0.1-"}, ""); err == nil {
		t.Fatal("非法区间应报错")
	}
}

// TestValidateExcludeExprs 回归：-eh 的表达式要能在参数阶段校验，
// 与 -ep 一样给出「参数错误 + rc=2」，而不是打完横幅再报「扫描异常」。
func TestValidateExcludeExprs(t *testing.T) {
	if err := ValidateExcludeExprs([]string{"10.0.0.1", "10.0.0.0/8", "10.0.0.1-100", "a.com"}); err != nil {
		t.Fatalf("合法表达式被拒: %v", err)
	}
	for _, bad := range []string{"999.0.0.1", "10.0.0.1-", "10.0.0/24"} {
		if err := ValidateExcludeExprs([]string{bad}); err == nil {
			t.Fatalf("%q 应该被拒绝", bad)
		}
	}
}

// TestFakeIPWarning 回归：-h 里「像 IPv4 却不是 IPv4」的目标要给出警告，
// 否则只会表现为"0 存活"，用户以为目标不在线。
func TestFakeIPWarning(t *testing.T) {
	cfg := &config.Config{Host: "999.0.0.1", Port: "80"}
	set, err := Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	found := false
	for _, w := range set.Warnings {
		if strings.Contains(w, "999.0.0.1") {
			found = true
		}
	}
	if !found {
		t.Fatalf("没有给出假 IP 的警告，实际 %v", set.Warnings)
	}
	// 合法 IP / 普通域名不该有警告
	set2, err := Build(&config.Config{Host: "10.0.0.1", Port: "80"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(set2.Warnings) != 0 {
		t.Fatalf("合法目标不该有警告：%v", set2.Warnings)
	}
}
