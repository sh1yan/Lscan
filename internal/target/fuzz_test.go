package target

import "testing"

// FuzzParseHosts 目标解析直接吃命令行/文件输入，CIDR、范围、通配混写都在这里，
// panic 或"输入一个 IP 返回一千万个主机"都算缺陷。
func FuzzParseHosts(f *testing.F) {
	seeds := []string{
		"192.168.1.1",
		"192.168.1.0/24",
		"192.168.1.1-10",
		"192.168.1.*",
		"10.0.0.5:8080",
		"::1",
		"[fe80::1]:80",
		"example.com",
		"1.2.3.4/33",
		"-",
		"",
		"1.1.1.1-",
		"1.1.1.256",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		hosts, err := ParseHosts(s)
		if err != nil {
			return
		}
		// 展开量级防线：单次解析不该产出天量主机（防止 /0 把内存吃干净）
		if len(hosts) > 1<<22 {
			t.Fatalf("一次解析展开出 %d 台主机，缺少上限保护: %q", len(hosts), s)
		}
	})
}

// FuzzParsePorts 端口表达式的边界（0、65536、反向区间、垃圾串）都在这里。
func FuzzParsePorts(f *testing.F) {
	seeds := []string{"80", "1-65535", "0", "65536", "100-1", "abc", "", "80,443,8000-8010", "1-"}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ports, err := ParsePorts(s)
		if err != nil {
			return
		}
		for _, p := range ports {
			if p <= 0 || p > 65535 {
				t.Fatalf("解析出非法端口 %d（输入 %q）", p, s)
			}
		}
	})
}
