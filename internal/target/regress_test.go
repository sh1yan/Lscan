package target

import (
	"strings"
	"testing"
)

// 回归：第三方 iprange 是 yacc 生成的解析器，遇到 "-"、"-/" 这类输入会在
// binary.BigEndian.Uint32 上取空切片直接 index out of range。
// 目标是命令行里随手敲的东西，一个手抖的 "-" 不该让进程崩掉。
func TestParseHostsNoPanicOnGarbage(t *testing.T) {
	cases := []string{
		"-",
		"-/",
		"/",
		"*/",
		"1.2.3.*/",
		"1.2.3.4/",
		"--",
		"::::",
		"\xff\xfe",
		"1.2.3.4-",
	}
	for _, in := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("ParseHosts(%q) panic: %v", in, r)
				}
			}()
			if hosts, err := ParseHosts(in); err == nil && len(hosts) == 0 {
				t.Fatalf("ParseHosts(%q) 既没报错也没结果", in)
			}
		}()
	}
}

// 回归：0.0.0.0/0 展开是 42 亿台主机，iprange 的 Expand() 会直接 OOM。
// 必须在展开前按规模拦下来，而不是等内存炸。
func TestParseHostsRejectsHugeRange(t *testing.T) {
	for _, in := range []string{"0.0.0.0/0", "10.0.0.0/8", "172.16.0.0/4"} {
		_, err := ParseHosts(in)
		if err == nil {
			t.Fatalf("ParseHosts(%q) 应被规模上限拦下", in)
		}
		if !strings.Contains(err.Error(), "上限") {
			t.Fatalf("ParseHosts(%q) 错误信息没说明原因: %v", in, err)
		}
	}
	// 上限之内的段必须照常展开
	if hosts, err := ParseHosts("192.168.0.0/16"); err != nil {
		t.Fatalf("192.168.0.0/16 应在允许范围内: %v", err)
	} else if len(hosts) != 65534 && len(hosts) != 65536 {
		t.Fatalf("192.168.0.0/16 展开数量异常: %d", len(hosts))
	}
}

// ":8080" 只有端口没有主机：过去会被当成一台"空主机"混进目标集，
// 最后静默扫 0 个目标、退出码 0，用户根本不知道是自己写错了。
func TestParseHostsRejectsPortOnly(t *testing.T) {
	if _, err := ParseHosts(":8080"); err == nil {
		t.Fatal("ParseHosts(\":8080\") 应报错")
	}
}

func TestCountAddr(t *testing.T) {
	// /24 拿到的区间两端由 iprange 的 Min/Max 决定，这里只验证计数逻辑正向可跑
	hosts, err := ParseHosts("192.168.1.0/24")
	if err != nil {
		t.Fatalf("ParseHosts: %v", err)
	}
	if len(hosts) == 0 {
		t.Fatal("空结果")
	}
	for _, h := range hosts {
		if strings.TrimSpace(h) == "" {
			t.Fatal("展开出空主机名")
		}
	}
}
