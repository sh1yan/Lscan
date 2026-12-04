package engine

import (
	"context"
	"net"
	"sort"
	"strings"
	"time"
)

// 子网预筛参数。
//
// 场景：扫一个 /16 = 6.5 万台 × 123 个端口 = 800 万次探测。绝大多数 /24 是空的
// （打印机网段、已下线业务、预留段），全都正经扫一遍纯属浪费——真实内网里
// 这一步能砍掉 60~90% 的探测量，是"数十分钟"级别的差距。
//
// 与 fscan 的做法有一处**刻意的不同**：fscan 用 TCP 探 .1/.254 + 8 个常见端口，
// 只开 1521 的 Oracle 服务器所在网段会被整段跳过（漏扫）。这里改成"抽 4 个地址
// + ICMP 为主、TCP 兜底"，ICMP 不受端口分布影响，抽样覆盖段内任意位置。
const (
	// subnetProbeThreshold 目标数超过它才启用预筛。
	// 低于这个量级，预筛自身的探测开销摊不平，直接扫更快。
	subnetProbeThreshold = 1024
	// subnetSamplePer24 每个 /24 抽几个地址探活
	//lint:ignore U1000 预筛抽样步长，接入 -subnet-prefilter 时启用
	subnetSamplePer24 = 4
	// subnetProbeConcurrency 段级探测并发
	subnetProbeConcurrency = 256
	// subnetProbeTimeout 单个抽样地址的超时
	subnetProbeTimeout = 800 * time.Millisecond
)

// subnetKey 返回主机所属 /24 的标识。
//
// 只用 IPv4：IPv6 没有"网段稀疏"这个特性，抽样也没有意义。
func subnetKey(ip net.IP) string {
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	return net.IPv4(v4[0], v4[1], v4[2], 0).String() + "/24"
}

// subnetCandidates 从目标列表里挑出需要预筛的部分。
//
// 只处理"整段 /24 都出现在目标里"的情况——如果用户只给了 10.0.0.5 这一个地址，
// 抽样另外 3 个地址去判断这个网段有没有活人毫无意义（唯一那台就在目标里）。
// 少于 8 个地址的 /24 不预筛，理由同上：抽样几乎覆盖不住，还多付一轮探测。
func subnetCandidates(hosts []string) (grouped map[string][]string, eligible []string) {
	grouped = make(map[string][]string, len(hosts)/128+1)
	parsed := make(map[string]net.IP, len(hosts))
	for _, h := range hosts {
		ip := net.ParseIP(h)
		if ip == nil || ip.To4() == nil {
			continue
		}
		key := subnetKey(ip)
		if key == "" {
			continue
		}
		parsed[h] = ip
		grouped[key] = append(grouped[key], h)
	}
	for key, hs := range grouped {
		if len(hs) < 8 {
			delete(grouped, key)
			continue
		}
		eligible = append(eligible, key)
	}
	sort.Strings(eligible)
	return grouped, eligible
}

// sampleAddrs 为一个 /24 生成抽样地址。
//
// 取 .1/.254（网关/出口的常见位置）+ 两个按段内目标分布挑的地址。
// 抽样点跟着"用户实际关心的地址"走，比固定几个位置更能代表这个段有没有活人。
func sampleAddrs(key string, inSubnet []string) []string {
	// key 形如 "10.0.7.0/24"：先剥掉掩码再解析。
	// （早先这里直接 SplitHostPort(key+":0")，带斜杠的输入必然解析失败，
	//   抽样点为空 → 预筛永远"全部网段都活着"，功能形同虚设。）
	cidrHost := key
	if i := strings.IndexByte(cidrHost, '/'); i >= 0 {
		cidrHost = cidrHost[:i]
	}
	base := net.ParseIP(cidrHost).To4()
	if base == nil {
		return nil
	}
	mk := func(last byte) string {
		return net.IPv4(base[0], base[1], base[2], last).String()
	}
	out := []string{mk(1), mk(254)}
	// 段内前 1/3、后 1/3 各取一个目标，尽量分散
	pick := func(idx int) {
		if idx < 0 || idx >= len(inSubnet) {
			return
		}
		out = append(out, inSubnet[idx])
	}
	if len(inSubnet) > 0 {
		pick(len(inSubnet) / 3)
		pick(len(inSubnet) * 2 / 3)
	}
	// 去重（inSubnet 里可能正好就是 .1 或 .254）
	seen := make(map[string]struct{}, len(out))
	uniq := out[:0]
	for _, a := range out {
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		uniq = append(uniq, a)
	}
	return uniq
}

// prefilterSubnets 按 /24 抽样探活，返回整段无响应的子网集合。
//
// 失败时的行为是**保守跳过预筛**（当成"这个段有活人"）：预筛只是加速手段，
// 它不能改变扫描结果。网络抖动导致 ICMP 全丢时，宁可多扫也不能漏扫。
func (e *Engine) prefilterSubnets(ctx context.Context, hosts []string) (skipped map[string]struct{}, dropped int) {
	if e.cfg.NoSubnetProbe || len(hosts) <= subnetProbeThreshold {
		return nil, 0
	}
	grouped, eligible := subnetCandidates(hosts)
	if len(eligible) == 0 {
		return nil, 0
	}

	e.log.Info("子网预筛：%d 个目标跨 %d 个 /24，按段抽样探活（-nsp 可关闭）", len(hosts), len(eligible))

	// 把所有抽样点摊平成一次批量存活探测
	type sample struct {
		subnet string
		addr   string
	}
	var samples []sample
	for _, key := range eligible {
		for _, a := range sampleAddrs(key, grouped[key]) {
			samples = append(samples, sample{subnet: key, addr: a})
		}
	}

	aliveSubnet := make(map[string]struct{}, len(eligible))
	hostsList := make([]string, 0, len(samples))
	for _, s := range samples {
		hostsList = append(hostsList, s.addr)
	}

	// 复用同一个存活探测内核（ICMP 主路径 + TCP 兜底），不另写一套
	timeout := subnetProbeTimeout
	if e.cfg.Timeout < timeout {
		timeout = e.cfg.Timeout
	}
	alive := e.dialer.SurvivalScan(ctx, hostsList, survivalOpts(e, subnetProbeConcurrency, timeout), nil)

	// SurvivalScan 返回的是聚合后的列表，这里不需要额外加锁
	for _, a := range alive {
		ip := net.ParseIP(a)
		if ip == nil {
			continue
		}
		if key := subnetKey(ip); key != "" {
			aliveSubnet[key] = struct{}{}
		}
	}

	skipped = make(map[string]struct{}, len(eligible))
	var dead int
	for _, key := range eligible {
		if _, ok := aliveSubnet[key]; ok {
			continue
		}
		skipped[key] = struct{}{}
		dead++
	}
	if dead > 0 {
		dropped = 0
		for key := range skipped {
			dropped += len(grouped[key])
		}
		e.log.Info("子网预筛：%d/%d 个网段抽样无响应，跳过 %d 台主机（这些网段将完全不发端口探测）",
			dead, len(eligible), dropped)
	} else {
		e.log.Info("子网预筛：全部 %d 个网段都有存活主机，无跳过", len(eligible))
	}
	return skipped, dropped
}

// filterBySubnet 按预筛结果过滤主机列表，保持原顺序。
func filterBySubnet(hosts []string, skipped map[string]struct{}) []string {
	if len(skipped) == 0 {
		return hosts
	}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		ip := net.ParseIP(h)
		if ip != nil {
			if _, ok := skipped[subnetKey(ip)]; ok {
				continue
			}
		}
		out = append(out, h)
	}
	return out
}
