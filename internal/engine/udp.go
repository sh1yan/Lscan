package engine

import (
	"context"
	"sync"

	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

// UDP 插件分发。
//
// 为什么需要单独一条路径：端口扫描是基于 TCP connect 的，UDP 没有"连接成功"
// 这个概念，探不到开放也不代表没有服务（ICMP port unreachable 经常被防火墙吞掉）。
// 所以 UDP 不能走"先扫端口再分发"的老路，只能按插件的声明直接发探测包。
//
// 早先的实现里 `Metadata.UDPPorts` 只是给 `-modules` 显示用的：snmp 声明了
// UDPPorts{161}，但引擎从来不看这个字段，结果**默认模式下 SNMP 一次都没被调度过**，
// 只有在 `-m snmp` 单插件模式里才跑得到。这里补上默认模式的 UDP 分发。
//
// 代价与取舍：每个存活主机 × 每个 UDP 插件发一个探测包。1 个 C 段 + 4 个 UDP 插件
// 是 254×4 ≈ 1000 个包，相对 TCP 端口扫描（254×123）可以忽略。所以不做"UDP 端口
// 预扫描"，直接发——这也是 fscan 的做法。
// scoped 是"用户显式指定的端口集合"。为 nil 表示用户没有限制端口
// （没写 -p/-pf/-apon），此时按插件声明的 UDP 端口全量发。
//
// 为什么要看这个：用户写 `-p 22` 是一个明确的授权范围声明。在这一步还去
// 打 161/623/69/47808 这些他没提到的 UDP 端口，属于越界——不只是"多发包"，
// 而是把扫描范围扩到了用户没有要求的地方。写了 -p 就只打 -p 里出现的 UDP 端口。
func (e *Engine) dispatchUDP(ctx context.Context, hosts []string, scoped map[int]bool) {
	if len(e.udpList) == 0 || len(hosts) == 0 {
		return
	}
	if e.cfg.AliveOnly {
		return
	}

	// 用户用 -ep 排掉的 UDP 端口要尊重
	excluded := make(map[int]struct{}, len(e.cfg.ExcludePorts))
	for _, p := range e.cfg.ExcludePorts {
		excluded[p] = struct{}{}
	}

	type job struct {
		p    plugin.Plugin
		port int
	}
	var jobs []job
	for _, p := range e.udpList {
		for _, port := range p.Meta().UDPPorts {
			if _, skip := excluded[port]; skip {
				continue
			}
			if scoped != nil && !scoped[port] {
				continue
			}
			jobs = append(jobs, job{p: p, port: port})
		}
	}
	if len(jobs) == 0 {
		return
	}

	e.log.Info("开始 UDP 插件分发（%d 主机 × %d 个 UDP 探测）", len(hosts), len(jobs))

	var wg sync.WaitGroup
	for _, h := range hosts {
		for _, j := range jobs {
			if ctx.Err() != nil {
				break
			}
			e.runAsync(ctx, &wg, j.p, plugin.Target{Host: h, Port: j.port})
		}
	}
	e.waitBounded(ctx, &wg, "UDP 插件分发")
}

// explicitPortSet 返回用户显式指定的端口集合；没有显式指定时返回 nil。
//
// nil 与空 map 的语义不同：nil = "没有限制"（全量发 UDP），
// 空 map = "限制了但一个都没有"（一个都不发）。
func explicitPortSet(cfg *config.Config, ports []int) map[int]bool {
	if cfg == nil || !cfg.PortsExplicit {
		return nil
	}
	out := make(map[int]bool, len(ports))
	for _, p := range ports {
		out[p] = true
	}
	return out
}
