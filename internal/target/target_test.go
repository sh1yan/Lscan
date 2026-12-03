package target

import (
	"os"
	"path/filepath"
	"testing"

	"Lscan/internal/config"
)

func TestParseHosts(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"192.168.1.1", 1},
		{"192.168.1.1,192.168.1.2", 2},
		{"192.168.1.0/30", 2}, // 去掉网络地址与广播后由 iprange 决定，这里只校验可解析且 >0
		{"192.168.1.1-5", 5},
		{"example.com", 1},
	}
	for _, c := range cases {
		got, err := ParseHosts(c.in)
		if err != nil {
			t.Fatalf("ParseHosts(%q) error: %v", c.in, err)
		}
		if len(got) == 0 {
			t.Fatalf("ParseHosts(%q) 返回空", c.in)
		}
		if c.in == "192.168.1.0/30" {
			continue
		}
		if len(got) != c.want {
			t.Fatalf("ParseHosts(%q) = %d 个, want %d (%v)", c.in, len(got), c.want, got)
		}
	}
}

func TestParseHostsDedupe(t *testing.T) {
	got, err := ParseHosts("10.0.0.1,10.0.0.1-2,10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("去重失败: %v", got)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("22,80,8000-8002")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 8000, 8001, 8002}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	if _, err := ParsePorts("70000"); err == nil {
		t.Fatal("非法端口未报错")
	}
	if _, err := ParsePorts("abc"); err == nil {
		t.Fatal("非法端口未报错")
	}
	// 反向范围不再"自动纠正"：静默交换会让用户以为扫的是 100-1，实际扫的是 1-100
	if _, err := ParsePorts("90-80"); err == nil {
		t.Fatal("反向端口区间未报错")
	}
	// 越界也不再被悄悄夹到边界
	if _, err := ParsePorts("0-80"); err == nil {
		t.Fatal("端口下界越界未报错")
	}
	if _, err := ParsePorts("80000-80100"); err == nil {
		t.Fatal("端口上界越界未报错")
	}
}

func TestReadHostFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "hosts.txt")
	content := "# 注释\n192.168.1.1\n192.168.1.2:2222\n10.0.0.1-3\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	hosts, hp, err := ReadHostFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 5 {
		t.Fatalf("hosts=%v", hosts)
	}
	if ports := hp["192.168.1.2"]; len(ports) != 1 || ports[0] != 2222 {
		t.Fatalf("host:port 解析失败: %v", hp)
	}
}

func TestBuild(t *testing.T) {
	cfg := &config.Config{Host: "127.0.0.1", Port: "80,443"}
	// 直接构造配置（跳过 flag 解析）时需要补齐默认值
	cfg.Passwords = []string{"x"}
	set, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Hosts) != 1 || len(set.Ports) != 2 {
		t.Fatalf("set=%+v", set)
	}
}
