package engine

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"Lscan/internal/netx"
	"Lscan/internal/plugin"
	"Lscan/internal/target"
	"Lscan/pkg/portdb"
)

// stageSurvival 主机存活探测
func (e *Engine) stageSurvival(ctx context.Context, hosts []string) []string {
	e.log.Info("开始主机存活探测（%d 个目标）", len(hosts))
	start := time.Now()

	var (
		mu      sync.Mutex
		counter int
	)
	alive := e.dialer.SurvivalScan(ctx, hosts, survivalOpts(e, e.cfg.PortThreads, e.cfg.Timeout), func(h string) {
		mu.Lock()
		counter++
		n := counter
		mu.Unlock()
		e.log.Success("存活 %-16s (#%d)", h, n)
	})
	e.log.Info("存活探测完成：%d/%d，耗时 %s", len(alive), len(hosts), time.Since(start).Round(time.Millisecond))
	return alive
}

// survivalOpts 组装存活探测参数。
//
// -ntp 只关掉 TCP 兜底：ICMP 被防火墙拦掉的环境里，TCP 兜底是唯一能发现
// 存活主机的路径，但它的代价是每个目标多打 8 次 connect——在客户明确要求
// "别碰这些端口"或"只信 ICMP"的场景下需要能关。
func survivalOpts(e *Engine, threads int, timeout time.Duration) netx.SurvivalOptions {
	return netx.SurvivalOptions{
		Threads:     threads,
		Timeout:     timeout,
		FallbackTCP: !e.cfg.NoTCPProbe,
		Logf:        e.log.Warning,
	}
}

// hostPortOverrides 把 target.Set.HostPorts（-hf 里的 host:port 写法）翻译成
// 逐主机端口覆盖表，交给端口扫描按主机生效。
//
// 规则：
//   - 文件里带端口的行（10.0.0.5:8080）= 该主机的专属端口集合，只扫这些端口；
//   - 文件里不带端口的行 = 普通主机，沿用全局端口列表；
//   - 若用户另外显式给了 -p / -pf / -apon，说明这次明确要求扫这批端口，
//     绑定主机就扫「自己的端口 ∪ 全局端口」，避免“写了 -p 却只扫了一个端口”的意外。
//
// 返回 nil 表示没有任何逐主机约束，扫描走原来的均一路径（零额外开销）。
func (e *Engine) hostPortOverrides(set *target.Set) map[string][]int {
	if set == nil || len(set.HostPorts) == 0 {
		return nil
	}
	out := make(map[string][]int, len(set.HostPorts))
	for host, own := range set.HostPorts {
		list := uniquePorts(own)
		if len(list) == 0 {
			continue
		}
		if e.cfg.PortsExplicit {
			list = mergePorts(list, set.Ports)
		}
		out[host] = list
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// countProbes 计算本轮端口扫描实际要发多少个探测
func countProbes(hosts []string, ports []int, perHost map[string][]int) int64 {
	var n int64
	for _, h := range hosts {
		if per, ok := perHost[h]; ok {
			n += int64(len(per))
			continue
		}
		n += int64(len(ports))
	}
	return n
}

// stagePortScan 端口扫描。
// perHost 非空时按主机覆盖端口表（-hf 的 host:port），nil 时全部主机扫 ports。
//
// 这里只负责把配置传进内核、把结果翻译成日志与资产回调；三态判定、自适应
// 超时、链路档位、拥塞控制与断点续扫全部在 internal/netx 里实现。返回值仍是
// map[string][]int，assetHook 只对 open 触发（closed/filtered 不是资产）。
// 返回 (开放端口表, 错误)。错误只来自"扫不了"的配置问题（断点文件损坏/签名不匹配），
// 调用方必须把它往上抛：日志里打一行 ERROR 然后照常返回 exit 0 的话，
// 脚本里看到的是一次"成功但零结果"的扫描，问题被彻底吞掉。
func (e *Engine) stagePortScan(ctx context.Context, hosts []string, ports []int, perHost map[string][]int) (map[string][]int, error) {
	total := countProbes(hosts, ports, perHost)
	if len(perHost) > 0 {
		e.log.Info("开始端口扫描（%d 主机，其中 %d 台使用专属端口，共 %d 个探测，并发上限 %d）",
			len(hosts), len(perHost), total, e.cfg.PortThreads)
	} else {
		e.log.Info("开始端口扫描（%d 主机 × %d 端口，并发上限 %d）", len(hosts), len(ports), e.cfg.PortThreads)
	}
	start := time.Now()

	last := time.Now()
	var mu sync.Mutex
	opt := netx.PortScanOptions{
		Threads:     e.cfg.PortThreads,
		Timeout:     e.cfg.Timeout,
		Retries:     e.cfg.Retries,
		PerHost:     perHost,
		NoAdaptive:  e.cfg.NoAdaptiveTimeout,
		LinkProfile: e.cfg.LinkProfile,
		ResumeFile:  e.cfg.ResumeFile,
		Logf:        e.log.Info,
		Warnf:       e.log.Warning,
		Progress: func(done, total int64) {
			now := time.Now()
			mu.Lock()
			show := now.Sub(last) > 2*time.Second
			if show {
				last = now
			}
			mu.Unlock()
			if !show {
				return
			}
			pct := float64(done) * 100 / float64(total)
			e.log.Info("端口扫描进度 %d/%d (%.1f%%)", done, total, pct)
		},
		// -states 逐条上报 closed/filtered/unknown。默认只进 Debug：全端口
		// 扫描下这几类是数万条，用 Info 打会把真正的发现淹掉；open 本来就有
		// 独立的 Success 行，不在这里重复。
		OnState: func(host string, port int, st netx.PortState) {
			if !e.cfg.ReportStates || st == netx.StateOpen {
				return
			}
			// -states 是用户显式要求"逐条看判定"的开关，必须默认可见：
			// 早先这里走 Debug，-logl 3 下一条都不打，等于开关不存在。
			e.log.Info("%s %s", net.JoinHostPort(host, fmt.Sprint(port)), st)
		},
	}
	res, err := e.dialer.ScanPortsStates(ctx, hosts, ports, opt, func(host string, port int) {
		label := portdb.PortDefaultProtocol(port)
		e.log.Success("open %-22s %-18s", net.JoinHostPort(host, fmt.Sprint(port)), "["+label+"]")
		if e.assetHook != nil {
			e.assetHook(host, port)
		}
	})
	if err != nil && ctx.Err() == nil {
		// 断点文件签名不匹配/损坏会走到这里：错误信息里已经带上「删除文件或换路径」的指引
		return nil, err
	}

	elapsed := time.Since(start)
	var rate int
	if elapsed > 0 && res.Probes > 0 {
		rate = int(float64(res.Probes) / elapsed.Seconds())
	}
	// 被中止时不许写「端口扫描完成」：下面这些数字只覆盖已探过的部分，
	// 如实说是"部分结果"，否则日志读者会把 127/65536 当全量。
	if err := ctx.Err(); err != nil {
		e.log.Warning("端口扫描被中止（%s）：已探测 %d/%d 个，open=%d（以下为部分结果）",
			abortReason(err), res.Probes, total, countPorts(res.Open))
	} else {
		e.log.Info("端口扫描完成：开放 %d 个（closed=%d filtered=%d unknown=%d），耗时 %s，有效速率 %d/s，档位 %s",
			countPorts(res.Open), res.Counts[netx.StateClosed], res.Counts[netx.StateFiltered],
			res.Counts[netx.StateUnknown], elapsed.Round(time.Millisecond), rate, res.Profile.Class)
	}

	// 拥塞控制真的调过速率时给出最终值；扫描结束已恢复用户配置，避免拖慢后续阶段。
	if res.FinalRate > 0 && res.FinalRate != res.Profile.Rate {
		e.log.Info("拥塞控制：最终限速 %d/s（用户配置 %d/s，扫描结束已恢复）", res.FinalRate, res.Profile.Rate)
	}

	filtered := res.Counts[netx.StateFiltered]
	judged := res.Counts[netx.StateOpen] + res.Counts[netx.StateClosed] + filtered + res.Counts[netx.StateUnknown]
	if judged > 0 && filtered > 1000 && filtered*2 > judged {
		e.log.Warning("filtered 占比 %.0f%%（%d/%d）：目标可能在丢包或被防火墙过滤，建议提高 -time 或减少 -tps",
			float64(filtered)*100/float64(judged), filtered, judged)
	}
	return res.Open, nil
}

// runURLs 直接对 URL 跑 web 类插件
func (e *Engine) runURLs(ctx context.Context, urls []string) {
	wp, ok := plugin.Lookup("webtitle")
	if !ok || !e.webOn {
		e.log.Debug("未启用 webtitle 插件，忽略 %d 个 URL", len(urls))
		return
	}
	if e.cfg.NoModules != nil {
		for _, n := range e.cfg.NoModules {
			if strings.EqualFold(n, "webtitle") {
				return
			}
		}
	}
	e.log.Info("开始 URL 指纹识别（%d 个）", len(urls))
	var wg sync.WaitGroup
	for _, raw := range urls {
		u, err := url.Parse(normalizeURL(raw))
		if err != nil {
			e.log.Debug("URL 解析失败 %s: %v", raw, err)
			continue
		}
		port := 80
		if p := u.Port(); p != "" {
			fmt.Sscanf(p, "%d", &port)
		} else if u.Scheme == "https" {
			port = 443
		}
		t := plugin.Target{Host: u.Hostname(), Port: port, URL: u.String()}
		// 走 runAsync 而不是裸 goroutine：-uf 五万条 URL 就是五万个并发连接，
		// 之前这里完全没有阀门（HTTP 客户端也没有 MaxConnsPerHost 限制）。
		e.runAsync(ctx, &wg, wp, t)
	}
	wg.Wait()
}

func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	if !strings.Contains(raw, "://") {
		return "http://" + raw
	}
	return raw
}

// runSingle 单插件/单阶段模式（-m）
func (e *Engine) runSingle(ctx context.Context, set *target.Set) error {
	var (
		wantSurvival    bool
		wantPortscan    bool
		wantPOC         bool
		wantFingerprint bool
		plugs           []plugin.Plugin
	)
	for _, name := range strings.Split(e.cfg.Module, ",") {
		name = strings.TrimSpace(name)
		switch strings.ToLower(name) {
		case "":
			continue
		case "survival":
			wantSurvival = true
			continue
		case "portscan":
			wantPortscan = true
			continue
		case "fingerprint", "service":
			// 服务指纹是阶段而不是插件（结果里 plugin=fingerprint），
			// -m 里认这个名字，否则用户照着结果名写会得到"未知插件"。
			// 指纹要先有开放端口，所以顺带把端口阶段一起打开。
			wantFingerprint = true
			wantPortscan = true
			continue
		}
		p, ok := plugin.Lookup(name)
		if !ok {
			return fmt.Errorf("未知插件: %s（可用 -modules 查看）", name)
		}
		if p.Meta().Name == "poc" {
			wantPOC = true
			continue
		}
		plugs = append(plugs, p)
	}
	plugs = plugin.Exclude(plugs, e.cfg.NoModules)
	// -nm 对 PoC 同样生效：-m poc,webtitle -nm poc 时不该再跑 PoC 阶段。
	// resolvePlugins 已经把被排除的 poc 从 enabled 里去掉，这里以它为准。
	if wantPOC && !e.pocOn {
		wantPOC = false
	}

	hosts := set.Hosts
	if wantSurvival && !e.cfg.NoProbe {
		hosts = e.stageSurvival(ctx, set.Hosts)
	}
	// -np 或只跑插件阶段时，目标按“已知存活”计数；否则控制台会出现
	// “存活 0/1、端口 1”这种自相矛盾的进度。
	e.stat.setHostsAlive(len(hosts))
	if len(hosts) == 0 && len(set.URLs) == 0 {
		e.log.Warning("无存活主机")
		return nil
	}
	if wantSurvival && len(plugs) == 0 && !wantPortscan && !wantPOC {
		return nil
	}

	// 端口扫描：只有“用户显式 -p / 要求 portscan / POC 需要 web 端口”时才做。
	perHost := e.hostPortOverrides(set)
	var openMap map[string][]int
	if wantPortscan && len(hosts) > 0 {
		var perr error
		openMap, perr = e.stagePortScan(ctx, hosts, set.Ports, perHost)
		if perr != nil {
			return perr
		}
		e.stat.setPortsOpen(countPorts(openMap))
	} else if e.cfg.PortsExplicit && len(hosts) > 0 && (wantPOC || len(plugs) > 0) {
		var perr error
		openMap, perr = e.stagePortScan(ctx, hosts, set.Ports, perHost)
		if perr != nil {
			return perr
		}
		e.stat.setPortsOpen(countPorts(openMap))
	} else if wantPOC && len(hosts) > 0 {
		// 只跑 POC 时没必要扫全端口，扫 web 端口子集即可
		if ports := filterWebPorts(set.Ports); len(ports) > 0 {
			var perr error
			openMap, perr = e.stagePortScan(ctx, hosts, ports, perHost)
			if perr != nil {
				return perr
			}
			e.stat.setPortsOpen(countPorts(openMap))
		}
	}

	for _, p := range plugs {
		m := p.Meta()
		if !m.RequiresPort {
			om := openMap
			if om == nil {
				var perr error
				om, perr = e.stagePortScan(ctx, hosts, set.Ports, perHost)
				if perr != nil {
					return perr
				}
				e.stat.setPortsOpen(countPorts(om))
			}
			// 与下面的 RequiresPort 分支保持一致：这里也要并发。
			// 早先是裸循环，导致 -m webtitle / -m poc / -m snmp 这类
			// RequiresPort=false 的插件（恰好是最常用的单插件模式）逐个端口串行扫。
			var swg sync.WaitGroup
			for host, ports := range om {
				for _, port := range ports {
					e.runAsync(ctx, &swg, p, plugin.Target{Host: host, Port: port})
				}
			}
			swg.Wait()
			continue
		}
		ports := m.Ports
		if e.cfg.PortsExplicit {
			ports = set.Ports
		}
		if len(ports) == 0 {
			e.log.Warning("插件 %s 未声明默认端口，请用 -p 指定", m.Name)
			continue
		}
		e.log.Info("单插件模式: %s × %d 主机 × %d 端口", m.Name, len(hosts), len(ports))
		var wg sync.WaitGroup
		for _, host := range hosts {
			// 该主机在目标文件里写了专属端口时，只打这些端口
			hostPorts := ports
			if own, ok := perHost[host]; ok {
				hostPorts = own
			}
			for _, port := range hostPorts {
				e.runAsync(ctx, &wg, p, plugin.Target{Host: host, Port: port})
			}
		}
		wg.Wait()
	}

	// 服务指纹阶段：端口扫描完成后，对没有专属插件认领的端口做一次 banner 识别。
	// 放在 plugs 之后，避免和"未知端口交给 webtitle"的路由抢同一次探测预算。
	if wantFingerprint && len(openMap) > 0 {
		e.runFingerprintStage(ctx, openMap)
	}

	if wantPOC {
		e.stagePOC(ctx, set.URLs, openMap)
	}
	return nil
}

// runFingerprintStage 对开放端口做服务指纹探测（-m fingerprint 用）。
// probeService 内部已经处理了 -nosp、单机预算与并发阀门，这里只负责遍历。
func (e *Engine) runFingerprintStage(ctx context.Context, openMap map[string][]int) {
	if e.cfg.NoServiceProbe {
		e.log.Warning("-nosp 已关闭服务指纹，-m fingerprint 不会产生结果")
		return
	}
	n := 0
	for host, ports := range openMap {
		for _, port := range ports {
			if e.probeService(ctx, host, port) != nil {
				n++
			}
		}
	}
	if n == 0 {
		e.log.Info("服务指纹阶段：%d 个开放端口未识别出服务", countPorts(openMap))
	}
}

// filterWebPorts 从端口列表里挑出常见 Web 端口；结果为空时回落到默认 web 端口表。
func filterWebPorts(ports []int) []int {
	var out []int
	for _, p := range ports {
		if webPorts[p] {
			out = append(out, p)
		}
	}
	return out
}

// uniquePorts 端口去重 + 升序
func uniquePorts(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	out := make([]int, 0, len(in))
	seen := make(map[int]struct{}, len(in))
	for _, p := range in {
		if p < 1 || p > 65535 {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// mergePorts 两个已去重升序的端口表求并集
func mergePorts(a, b []int) []int {
	if len(b) == 0 {
		return a
	}
	out := make([]int, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] < b[j]:
			out = append(out, a[i])
			i++
		case a[i] > b[j]:
			out = append(out, b[j])
			j++
		default:
			out = append(out, a[i])
			i++
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}

// filterURLs 规范并过滤 URL：只保留 http/https（无 scheme 的补 http://）。
// 返回 (可用, 被丢弃)。
func filterURLs(raw []string) (good, bad []string) {
	for _, u := range raw {
		s := normalizeURL(u)
		parsed, err := url.Parse(s)
		if err != nil || parsed.Host == "" {
			bad = append(bad, u)
			continue
		}
		switch strings.ToLower(parsed.Scheme) {
		case "http", "https":
			good = append(good, s)
		default:
			bad = append(bad, u)
		}
	}
	return good, bad
}
