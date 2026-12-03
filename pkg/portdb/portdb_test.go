package portdb

import (
	"strings"
	"testing"
)

// 常见端口的标签必须稳定：它同时出现在扫描输出的 open 行、资产清单的 service 列
// 和台账导出里，改了就是"同一台机器以前叫 http、现在叫别的"。
func TestPortDefaultProtocolKnown(t *testing.T) {
	cases := map[int]string{
		21:    "ftp",
		22:    "ssh",
		23:    "telnet",
		25:    "smtp",
		53:    "dns",
		80:    "http",
		139:   "netbios",
		443:   "https",
		445:   "Microsoft-DS",
		1433:  "Microsoft-SQL-Server",
		1521:  "Oracle8i Listener / nCube License Manager",
		1723:  "pptp",
		3306:  "mysql",
		3389:  "RDP",
		5432:  "psql",
		5900:  "vnc server",
		6379:  "redis", // 插件能打，端口表过去认不出（显示 unknown）
		6443:  "kubernetes",
		8080:  "http-proxy",
		8443:  "https-alt",
		9200:  "elasticsearch",
		11211: "Memcached",
		27017: "MongoDB",
	}
	for port, want := range cases {
		if got := PortDefaultProtocol(port); got != want {
			t.Errorf("PortDefaultProtocol(%d) = %q, want %q", port, got, want)
		}
	}
}

// 未知端口必须回落到 unknown（扫描输出与资产表都靠这个值判断"有没有识别出来"）。
func TestPortDefaultProtocolUnknown(t *testing.T) {
	for _, port := range []int{0, -1, 65001, 65535, 65536, 999999} {
		if got := PortDefaultProtocol(port); got != "unknown" {
			t.Errorf("PortDefaultProtocol(%d) = %q, want unknown", port, got)
		}
	}
}

// commonlist 优先于 detailedlist：常见端口要拿到短标签（"mysql"），
// 而不是详细库里的长描述（"MySQL"），否则终端输出会被描述撑爆。
func TestCommonListTakesPrecedence(t *testing.T) {
	if got := PortDefaultProtocol(3306); got != "mysql" {
		t.Fatalf("3306 = %q, 期望 commonlist 的短标签 mysql", got)
	}
	_, inCommon := commonlist[3306]
	_, inDetail := detailedlist[3306]
	if !inCommon || !inDetail {
		t.Fatal("3306 应同时存在于两张表，才能验证优先级")
	}
	if commonlist[3306] == detailedlist[3306] {
		t.Fatal("两张表的 3306 标签相同，测不出优先级")
	}
}

// 数据卫生：键必须在合法端口范围内，值不能为空、不能带首尾空白、不能是纯数字。
// 这类脏数据不会 panic，只会让输出里出现 "  http " 或者 "8080" 这种没法看的值。
func TestPortTablesAreSane(t *testing.T) {
	check := func(name string, m map[int]string) {
		for port, label := range m {
			if port < 1 || port > 65535 {
				t.Errorf("%s: 非法端口键 %d", name, port)
			}
			if strings.TrimSpace(label) == "" {
				t.Errorf("%s: 端口 %d 的标签为空", name, port)
			}
			if label != strings.TrimSpace(label) {
				t.Errorf("%s: 端口 %d 的标签带首尾空白 %q", name, port, label)
			}
			if strings.Trim(label, "0123456789") == "" {
				t.Errorf("%s: 端口 %d 的标签是纯数字 %q", name, port, label)
			}
		}
	}
	check("commonlist", commonlist)
	check("detailedlist", detailedlist)
	if len(commonlist) < 50 {
		t.Errorf("commonlist 只有 %d 条，像是被误删了", len(commonlist))
	}
	if len(detailedlist) < 3000 {
		t.Errorf("detailedlist 只有 %d 条，像是被误删了", len(detailedlist))
	}
}
