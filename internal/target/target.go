// Package target 负责把用户输入解析成扫描目标集合。
//
// 支持：单 IP、CIDR、192.168.1.1-255、192.168.1.*、host:port、域名、逗号列表、
// 以及目标/端口/URL 文件。解析结果去重并保持顺序。
package target

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"Lscan/internal/config"
	"github.com/sh1yan/iprange"
)

// Set 扫描目标集合
type Set struct {
	Hosts []string // 去重后的主机（IP 或域名）
	Ports []int    // 待扫描端口（已排序去重）
	URLs  []string // 显式指定的 URL
	// HostPorts 来自 host:port 写法的"主机→专属端口"。
	// 引擎在端口阶段据此做逐主机约束（表里的主机只扫自己的端口，其余主机扫全局 Ports），
	// 所以这些端口不会并入 Ports——否则 10.0.0.5:8080 会让全网段都去扫 8080。
	HostPorts map[string][]int

	// exclude 本次生效的排除集合（供调用方回显"排除了多少"）
	exclude *ExcludeSet
	// ExcludedHosts 被排除规则挡掉的主机数（用于启动日志）
	ExcludedHosts int
	// ExcludedPorts 被 -ep 排除掉的端口
	ExcludedPorts []int
	// Warnings 解析阶段发现的"能跑但明显可疑"的输入（如 999.0.0.1 被当域名）。
	// 目标解析不返回错误——域名本身合法——但用户需要看到它被当成了什么。
	Warnings []string
}

// Exclude 返回本次生效的排除集合（只读，可能为 nil）
func (s *Set) Exclude() *ExcludeSet { return s.exclude }

// Build 解析配置生成目标集合
func Build(cfg *config.Config) (*Set, error) {
	s := &Set{HostPorts: make(map[string][]int)}

	// 排除集合在解析目标之前建好：目标是"先展开再过滤"，
	// 展开一个 /16 得到 6.5 万台主机再砍掉一半，白算还占内存；这里在 addHost
	// 入口就挡掉，被排除的主机永远不会进 s.Hosts。
	ex, err := BuildExclude(cfg.ExcludeHosts, cfg.ExcludeHostsFile)
	if err != nil {
		return nil, err
	}
	s.exclude = ex
	excluded := 0

	seenHost := make(map[string]struct{})
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if ex.Match(h) {
			excluded++
			return
		}
		if _, ok := seenHost[h]; ok {
			return
		}
		seenHost[h] = struct{}{}
		s.Hosts = append(s.Hosts, h)
	}

	// 主机来源
	if cfg.Host != "" {
		hosts, err := ParseHosts(cfg.Host)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			addHost(h)
		}
	}
	if cfg.HostFile != "" {
		hosts, hostPorts, err := ReadHostFile(cfg.HostFile)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			addHost(h)
		}
		for h, ports := range hostPorts {
			s.HostPorts[h] = append(s.HostPorts[h], ports...)
			// host:port 里的端口也纳入待扫端口，但仅对该主机生效（见 engine）
			addHost(h)
		}
	}

	// URL 来源
	if cfg.URL != "" {
		s.URLs = append(s.URLs, splitNonEmpty(cfg.URL, ",")...)
	}
	if cfg.URLFile != "" {
		lines, err := readLines(cfg.URLFile)
		if err != nil {
			return nil, err
		}
		s.URLs = append(s.URLs, lines...)
	}
	s.URLs = dedupeStrings(s.URLs)

	// 端口来源
	var ports []int
	switch {
	case cfg.Port != "":
		p, err := ParsePorts(cfg.Port)
		if err != nil {
			return nil, err
		}
		ports = p
	case cfg.PortFile != "":
		lines, err := readLines(cfg.PortFile)
		if err != nil {
			return nil, err
		}
		p, err := ParsePorts(strings.Join(lines, ","))
		if err != nil {
			return nil, err
		}
		ports = p
	case cfg.AllPorts:
		ports = rangePorts(1, 65535)
	default:
		p, err := ParsePorts(config.GeneralPorts)
		if err != nil {
			return nil, err
		}
		ports = p
	}
	// 注意：host:port 里的端口不并进全局端口表，由引擎按主机单独应用
	// （见 engine.hostPortOverrides），避免"一个主机的端口扩散到全网段"。
	s.Ports = dedupeInts(ports)

	// 排除端口：在端口表定稿之后统一砍。
	// 放在这里而不是各分支里，是为了让 -p / -pf / -apon / 默认端口表
	// 四种来源的行为完全一致（-ep 22 对任何一种都要生效）。
	if len(cfg.ExcludePorts) > 0 {
		drop := make(map[int]struct{}, len(cfg.ExcludePorts))
		for _, p := range cfg.ExcludePorts {
			drop[p] = struct{}{}
		}
		kept := make([]int, 0, len(s.Ports))
		for _, p := range s.Ports {
			if _, ok := drop[p]; ok {
				continue
			}
			kept = append(kept, p)
		}
		s.ExcludedPorts = append(s.ExcludedPorts, cfg.ExcludePorts...)
		s.Ports = kept
	}

	// 逐主机端口表也要过一遍 -ep，否则 host:port 写法会绕过排除规则
	// （用户写了 -ep 8080，目标文件里一行 10.0.0.5:8080 仍然会去扫它）。
	if len(s.HostPorts) > 0 {
		for h, ps := range s.HostPorts {
			if ex.Match(h) {
				delete(s.HostPorts, h)
				continue
			}
			if len(cfg.ExcludePorts) == 0 {
				continue
			}
			drop := make(map[int]struct{}, len(cfg.ExcludePorts))
			for _, p := range cfg.ExcludePorts {
				drop[p] = struct{}{}
			}
			kept := make([]int, 0, len(ps))
			for _, p := range ps {
				if _, ok := drop[p]; ok {
					continue
				}
				kept = append(kept, p)
			}
			s.HostPorts[h] = kept
		}
	}

	s.ExcludedHosts = excluded
	// "像 IPv4 却不是 IPv4"（999.0.0.1、10.0.0.256）只会被当域名去解析，
	// 结果必然是 0 存活；这种笔误在 -eh 里是硬报错的，目标侧至少要说一声。
	for _, h := range s.Hosts {
		if looksIPv4Literal(h) && net.ParseIP(h) == nil {
			s.Warnings = append(s.Warnings, fmt.Sprintf("目标 %q 不是合法 IP，已按域名处理（若写错了，扫描会 0 存活）", h))
		}
	}
	return s, nil
}

// ParseHosts 解析主机表达式
func ParseHosts(raw string) ([]string, error) {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// host:port 形式：只取 host，端口由调用方单独处理
		if h, _, err := net.SplitHostPort(part); err == nil {
			// ":8080" 这种只有端口没有主机的写法，SplitHostPort 会把 host 拆成空串。
			// 过去它会被当成一台"空主机"混进目标集，最后静默扫 0 个目标、退出码 0，
			// 用户完全不知道是自己写错了。
			if strings.TrimSpace(h) == "" {
				return nil, fmt.Errorf("目标缺少主机部分: %q", part)
			}
			part = h
		}
		hosts, err := expandOne(part)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			if _, ok := seen[h]; ok {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("目标解析为空: %q", raw)
	}
	return out, nil
}

func expandOne(s string) ([]string, error) {
	if net.ParseIP(s) != nil {
		return []string{s}, nil
	}
	if strings.ContainsAny(s, "/*-") {
		list, err := parseIPRange(s)
		if err == nil {
			// 先算规模再展开：iprange 的 Expand() 会把整段地址全量烤成 []net.IP，
			// 0.0.0.0/0 就是 42 亿个 IP，进程直接 OOM —— 那不是"报错"，是崩溃。
			total, cerr := countAddr(list)
			if cerr != nil {
				return nil, cerr
			}
			if total > maxExpandHosts {
				return nil, fmt.Errorf("目标段 %q 展开后有 %d 台主机，超过单次上限 %d；请拆成更小的段或用 -hf 分文件扫",
					s, total, maxExpandHosts)
			}
			ips := list.Expand()
			out := make([]string, 0, len(ips))
			for _, ip := range ips {
				out = append(out, ip.String())
			}
			if len(out) == 0 {
				return nil, fmt.Errorf("目标段无有效地址: %s", s)
			}
			return out, nil
		}
		// 无法按 IP 段解析时退回域名处理（例如含 "-" 的域名）。
		//
		// 但 / 和 * 从来不是合法域名，含这两个字符还解析失败就是用户写错了，
		// 报错比把它当域名去解析（DNS 必然失败、还白等一轮超时）更有用。
		if strings.ContainsAny(s, "/*") {
			return nil, fmt.Errorf("目标段格式非法: %q（%v）", s, err)
		}
		// 域名只允许字母数字、'-'、'.'，且不能以 '-' 开头/结尾
		if strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") || strings.Contains(s, "--") {
			return nil, fmt.Errorf("目标格式非法: %q", s)
		}
	}
	if strings.ContainsAny(s, " \t") {
		return nil, fmt.Errorf("目标格式非法: %q", s)
	}
	// 域名
	return []string{s}, nil
}

// parseIPRange 调第三方 iprange 解析器，并兜住它的 panic。
//
// iprange 是 yacc 生成的解析器，遇到 "-"、"-/" 这类输入会在
// binary.BigEndian.Uint32 上取空切片直接 index out of range。
// 目标是命令行/目标文件里随便写的东西，一个手抖的 "-" 不该让进程崩掉，
// 所以这里把 panic 转成普通错误。
func parseIPRange(s string) (list iprange.AddressRangeList, err error) {
	defer func() {
		if r := recover(); r != nil {
			list, err = nil, fmt.Errorf("IP 段解析失败: %v", r)
		}
	}()
	return iprange.ParseList(s)
}

// maxExpandHosts 单条目标表达式允许展开的最大主机数。
//
// 取值依据是"展开结果要装得进内存"：目标集合是 []string + map，每个主机大约
// 70~80 字节，419 万台上限对应约 330MB；再往上（/8 是 1677 万台、/0 是 42 亿台）
// iprange 的 Expand() 会把整段地址全量烤进内存，进程直接被 OOM 杀掉。
// 需要扫更大范围时分段跑，或用 -hf 分批喂目标文件。
const maxExpandHosts = 1 << 22

// countAddr 在展开前算出一个 IP 段列表覆盖多少地址。
//
// 顺带兜住 iprange 的另一个坑：空列表 Expand() 会在 normalize 里
// 对 src[0] 直接取值而 panic，所以这里先把"空"判掉。
func countAddr(list iprange.AddressRangeList) (int64, error) {
	var total int64
	for _, r := range list {
		min, max := r.Min.To4(), r.Max.To4()
		if min == nil || max == nil {
			return 0, fmt.Errorf("暂不支持 IPv6 段写法: %s-%s", r.Min, r.Max)
		}
		lo := binary.BigEndian.Uint32(min)
		hi := binary.BigEndian.Uint32(max)
		if hi < lo {
			return 0, fmt.Errorf("目标段上下界颠倒: %s-%s", r.Min, r.Max)
		}
		total += int64(hi-lo) + 1
		if total > maxExpandHosts { // 早退，别等到溢出
			return total, nil
		}
	}
	if total == 0 {
		return 0, fmt.Errorf("目标段无有效地址")
	}
	return total, nil
}

// ParsePorts 解析端口表达式：22 | 1-65535 | 22,80,3306 | 8000-8010,443
func ParsePorts(raw string) ([]int, error) {
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			segs := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(segs[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(segs[1]))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("端口范围格式非法: %q", part)
			}
			// 不再"悄悄修正"用户的输入：反向区间静默交换、越界静默夹到边界，
			// 都会让"我写了 100-1，怎么扫的是 1-100"这种事查无可查。
			if lo < 1 || hi > 65535 {
				return nil, fmt.Errorf("端口区间 %q 越界（合法范围 1-65535）", part)
			}
			if lo > hi {
				return nil, fmt.Errorf("端口区间左右颠倒: %q（应为 %d-%d）", part, hi, lo)
			}
			for p := lo; p <= hi; p++ {
				ports = append(ports, p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("端口非法: %q", part)
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("端口解析为空: %q", raw)
	}
	return dedupeInts(ports), nil
}

// ReadHostFile 读取目标文件，返回主机列表与 host:port 映射
func ReadHostFile(path string) ([]string, map[string][]int, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, nil, err
	}
	var hosts []string
	hp := make(map[string][]int)
	for _, line := range lines {
		if h, p, err := net.SplitHostPort(line); err == nil {
			port, convErr := strconv.Atoi(p)
			if convErr != nil || port < 1 || port > 65535 {
				continue
			}
			expanded, expErr := expandOne(h)
			if expErr != nil {
				continue
			}
			for _, e := range expanded {
				hosts = append(hosts, e)
				hp[e] = append(hp[e], port)
			}
			continue
		}
		expanded, expErr := expandOne(line)
		if expErr != nil {
			continue
		}
		hosts = append(hosts, expanded...)
	}
	return dedupeStrings(hosts), hp, nil
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开文件失败 %s: %w", path, err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func rangePorts(lo, hi int) []int {
	out := make([]int, 0, hi-lo+1)
	for p := lo; p <= hi; p++ {
		out = append(out, p)
	}
	return out
}

func splitNonEmpty(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func dedupeInts(in []int) []int {
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}
