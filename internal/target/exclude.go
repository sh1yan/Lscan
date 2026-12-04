package target

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
)

// ExcludeSet 主机排除集合。
//
// 设计要点：**不展开**用户写的排除段。
//
// 排除 10.0.0.0/8 是内网实战里的常规操作（"跳过整个办公大段"）。如果照目标解析
// 的做法把 1677 万台主机展开成 map，光是这一条排除规则就要吃掉几百 MB，而且
// 每次扫描启动都要重新算一遍。这里把 CIDR/区间压成 [lo,hi] 的 uint32 区间表，
// 一条排除规则固定 8 字节，匹配是一次整数比较。
type ExcludeSet struct {
	ranges []ipRange
	hosts  map[string]struct{}
}

type ipRange struct {
	lo uint32
	hi uint32
}

// Empty 没有任何排除规则
func (x *ExcludeSet) Empty() bool {
	return x == nil || (len(x.ranges) == 0 && len(x.hosts) == 0)
}

// Match 判断某个目标是否被排除。
func (x *ExcludeSet) Match(host string) bool {
	if x.Empty() {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			v := binary.BigEndian.Uint32(v4)
			for _, r := range x.ranges {
				if v >= r.lo && v <= r.hi {
					return true
				}
			}
		}
		// IPv6 只做精确匹配
	}
	_, ok := x.hosts[strings.ToLower(host)]
	return ok
}

// BuildExclude 解析排除表达式与排除文件。
//
// exprs 来自 -eh（逗号分隔），file 来自 -ehf（每行一个，支持 # 注释）。
// 支持与目标同样的写法：单 IP、CIDR、10.0.0.1-100、10.0.0.1-10.0.0.100、域名。
func BuildExclude(exprs []string, file string) (*ExcludeSet, error) {
	x := &ExcludeSet{hosts: make(map[string]struct{}, 16)}
	all := make([]string, 0, len(exprs)+8)
	all = append(all, exprs...)

	if file != "" {
		lines, err := readExcludeFile(file)
		if err != nil {
			return nil, err
		}
		all = append(all, lines...)
	}

	for _, raw := range all {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if err := x.add(part); err != nil {
				return nil, err
			}
		}
	}
	return x, nil
}

func (x *ExcludeSet) add(expr string) error {
	// host:port 写法只取主机部分（排除的是主机，不是某个端口）
	if h, _, err := net.SplitHostPort(expr); err == nil && strings.TrimSpace(h) != "" {
		expr = h
	}

	// 纯 IP：精确匹配
	if ip := net.ParseIP(expr); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			v := binary.BigEndian.Uint32(v4)
			x.ranges = append(x.ranges, ipRange{lo: v, hi: v})
			return nil
		}
		x.hosts[strings.ToLower(expr)] = struct{}{}
		return nil
	}

	// 含 / 或 -：走 iprange 解析成地址段，直接压成区间
	if strings.ContainsAny(expr, "/*-") {
		list, err := parseIPRange(expr)
		if err == nil && len(list) > 0 {
			for _, r := range list {
				min, max := r.Min.To4(), r.Max.To4()
				if min == nil || max == nil {
					return fmt.Errorf("排除项 %q 暂不支持 IPv6 段写法", expr)
				}
				lo := binary.BigEndian.Uint32(min)
				hi := binary.BigEndian.Uint32(max)
				if hi < lo {
					return fmt.Errorf("排除项 %q 上下界颠倒", expr)
				}
				x.ranges = append(x.ranges, ipRange{lo: lo, hi: hi})
			}
			return nil
		}
		// 当成域名再试一次。
		//
		// 但"只由数字/点/横线/斜杠组成"的表达式不可能是域名——那显然是用户想写
		// IP 段却写错了（`10.0.0.1-`、`10.0.0/24`）。这类输入如果被当成域名接受，
		// 结果是"排除规则永远不匹配任何目标"：用户以为整段被跳过了，
		// 实际上一个都没跳过，而且全程没有任何报错。
		if looksNumericExpr(expr) {
			return fmt.Errorf("排除项格式非法: %q（应为 IP / CIDR / a-b 区间 / 域名）", expr)
		}
	}

	// "只由数字和点组成但不带 / - *"的写法（999.0.0.1）走到这里时，
	// ParseIP 已经失败了——它不可能是域名，只能是写错的 IP。
	// 当成域名接受的话，这条排除规则永远匹配不到任何目标，用户却以为生效了。
	if looksIPv4Literal(expr) {
		return fmt.Errorf("排除项 %q 不是合法 IP（每段取值应为 0-255）", expr)
	}

	// 域名：精确匹配（大小写不敏感）
	x.hosts[strings.ToLower(expr)] = struct{}{}
	return nil
}

// looksIPv4Literal 判断字符串"看起来像点分 IPv4"：只含数字和点，且至少一个点。
func looksIPv4Literal(s string) bool {
	if !strings.Contains(s, ".") {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

// readExcludeFile 读排除文件：一行一个表达式，# 开头为注释，行内 # 之后也忽略。
func readExcludeFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开排除文件失败: %w", err)
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("读取排除文件失败: %w", err)
	}
	return out, nil
}

// looksNumericExpr 判断表达式是否"看起来是在写 IP 段"。
//
// 判据：只由 0-9 . - / * 组成，且以数字开头。域名不可能满足这一条
// （域名必须以字母或数字开头但包含字母，纯数字顶级域是不允许的）。
func looksNumericExpr(s string) bool {
	if s == "" {
		return false
	}
	if s[0] < '0' || s[0] > '9' {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '/' || r == '*':
		default:
			return false
		}
	}
	return true
}

// ValidateExcludeExprs 只校验 -eh 里的表达式（不读文件、不建集合）。
//
// 排除项是参数：写错时用户期待的是「参数错误 + 退出码 2」，而不是打完横幅、
// 进到引擎准备阶段才报「扫描异常 + 退出码 1」。-ehf 文件里的内容仍在解析目标时
// 校验（与 -hf/-pf 的非法行同一处理位置），这里只管命令行上直接写的那份。
func ValidateExcludeExprs(exprs []string) error {
	x := &ExcludeSet{hosts: make(map[string]struct{}, 8)}
	for _, raw := range exprs {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if err := x.add(part); err != nil {
				return err
			}
		}
	}
	return nil
}
