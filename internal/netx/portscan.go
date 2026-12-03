package netx

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultPortThreads 是未显式设置 -tps 时的并发
	defaultPortThreads = 1000
	// maxPortThreads 是并发硬上限：再往上只会撞 fd/连接跟踪表上限，不会更快
	maxPortThreads = 8192
	// hostRetryOffTimeouts 是「该主机连续超时多少次后关闭重试」。
	//
	// 5 次足够区分「策略性丢包」与「偶发抖动」：链路抖动是概率性的，连续 5 个
	// 探测全超时极罕见；而防火墙静默丢弃的端口是 100% 丢包。对这类主机，
	// 每个被丢弃的端口都要付「首探 + 重试升级」两三段成本，而重试换回的
	// 覆盖率是零——探测不是随机丢的，是设备按策略不回包。
	hostRetryOffTimeouts = 5
)

// PortScanOptions 端口扫描参数
type PortScanOptions struct {
	Threads  int           // 并发数
	Timeout  time.Duration // 单端口超时（自适应首次尝试的上界）
	Retries  int           // 超时重试次数（仅对超时错误重试，拒绝连接不重试）
	Progress func(done, total int64)
	// PerHost 逐主机端口覆盖表：命中该表的主机只扫它自己的端口，未命中的主机用 Ports。
	// 语义是「覆盖」而不是「追加」——把某个主机的扫描范围收窄到它声明的端口，
	// 用于 -hf 里的 host:port 写法（10.0.0.5:8080 不该让全网段都去扫 8080）。
	PerHost map[string][]int

	// OnState 每完成一个探测回调一次（含 open），供上层按需逐条上报状态。
	// 调用发生在 worker goroutine 中，实现必须并发安全。
	OnState func(host string, port int, st PortState)
	// DialFn 注入拨号实现（测试用）。nil 时走 d 自己的拨号路径（含代理与限速）。
	// 签名里的 timeout 是「本次尝试的预算」，实现方应把它当超时上限。
	DialFn func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)

	// NoAdaptive 关闭按主机 RTT 折算超时（-no-adaptive）
	NoAdaptive bool
	// LinkProfile 链路档位 auto|lan|metro|wan（-link-profile）
	LinkProfile string
	// ResumeFile 断点文件路径（-resume），空表示不读写进度
	ResumeFile string

	// Logf 普通信息日志（档位、断点续扫、拥塞调整）。内核不持有 logger，
	// 由 engine 注入，避免 netx 反向依赖 logging。
	Logf func(format string, args ...any)
	// Warnf 需要用户注意的一次性提示（例如某主机被关闭重试）
	Warnf func(format string, args ...any)
}

// OpenPort 开放端口
type OpenPort struct {
	Host string
	Port int
}

// scanPlan 把「主机 × 端口」展开成可随机访问的任务序列。
//
// 两种形态：
//   - 均一形态（PerHost 为空）：第 idx 个任务 = hosts[idx/len(ports)] × ports[idx%len(ports)]，
//     一次除法一次取模，退化成本与老实现完全一致；
//   - 逐主机形态（PerHost 非空）：prefix 记录每台主机的累计任务数，
//     二分定位主机后再取该主机的第几个端口。只多一个 O(log n) 查找，内存是 O(主机数)。
//
// 两种形态下同一主机的任务都是连续区间，断点续扫的 host 完成判定与 cursor
// 前推都依赖这一点。
type scanPlan struct {
	hosts  []string
	ports  []int   // 均一形态的端口表
	prefix []int64 // prefix[i+1]-prefix[i] = 第 i 台主机的端口数
	eff    [][]int // 逐主机形态下每台主机实际要扫的端口
	total  int64
}

func newScanPlan(hosts []string, ports []int, perHost map[string][]int) *scanPlan {
	p := &scanPlan{hosts: hosts}
	if len(perHost) == 0 {
		if len(ports) == 0 {
			return p
		}
		p.ports = ports
		p.total = int64(len(hosts)) * int64(len(ports))
		return p
	}
	p.eff = make([][]int, len(hosts))
	p.prefix = make([]int64, len(hosts)+1)
	for i, h := range hosts {
		list := ports
		if own, ok := perHost[h]; ok {
			list = own
		}
		p.eff[i] = list
		p.prefix[i+1] = p.prefix[i] + int64(len(list))
	}
	p.total = p.prefix[len(hosts)]
	return p
}

// indexAt 返回第 idx 个任务的主机下标与端口
func (p *scanPlan) indexAt(idx int64) (int, int) {
	if p.prefix == nil {
		n := int64(len(p.ports))
		return int(idx / n), p.ports[idx%n]
	}
	hi := sort.Search(len(p.hosts), func(i int) bool { return p.prefix[i+1] > idx })
	return hi, p.eff[hi][int(idx-p.prefix[hi])]
}

// at 返回第 idx 个任务的目标主机与端口
func (p *scanPlan) at(idx int64) (string, int) {
	hi, port := p.indexAt(idx)
	return p.hosts[hi], port
}

// hostPortCount 返回第 i 台主机本次要扫的端口数
func (p *scanPlan) hostPortCount(i int) int {
	if p.prefix == nil {
		return len(p.ports)
	}
	return len(p.eff[i])
}

// rangeOf 返回第 i 台主机占用的任务区间 [start, end)
func (p *scanPlan) rangeOf(i int) (int64, int64) {
	if p.prefix == nil {
		n := int64(len(p.ports))
		return int64(i) * n, int64(i+1) * n
	}
	return p.prefix[i], p.prefix[i+1]
}

// ScanPorts 并发端口扫描。
//
// 与老版本的差异：
//  1. 老版本用 `make(chan string, len(ip)*len(port))` 预先分配巨大的 channel，
//     /24 段扫全端口就是 1677 万个元素的缓冲，内存直接打满；这里用原子游标
//     遍历，零 channel 缓冲、零额外分配；
//  2. 老版本把 *包级* addressChan/addressList 当全局状态，第二次调用会串数据；
//  3. 老版本没有 context，无法中断；这里全部走 ctx，Ctrl-C 立即收敛；
//  4. 老版本只有 open / not open 二元判断。三态、自适应超时、档位与断点续扫
//     都在 ScanPortsStates 里实现；这个函数保持原签名与返回值，engine 与
//     dispatch 不需要改动。
//
// opt.PerHost 非空时按主机覆盖端口表（见 PortScanOptions.PerHost）。
func (d *Dialer) ScanPorts(ctx context.Context, hosts []string, ports []int, opt PortScanOptions, onOpen func(host string, port int)) (map[string][]int, error) {
	res, err := d.ScanPortsStates(ctx, hosts, ports, opt, onOpen)
	if res.Open == nil {
		return map[string][]int{}, err
	}
	return res.Open, err
}

// ScanPortsStates 是端口扫描内核的完整形态：返回全量三态统计与每主机画像。
//
// 设计取向是「单机、内存友好」：
//   - 任务用原子游标展开，不为探测建队列；
//   - 每主机只保留一个几十字节的计数结构，不为端口建集合；
//   - 断点文件只记主机完成标记 + 开放端口 + 连续完成前缀（见 portresume.go）。
func (d *Dialer) ScanPortsStates(ctx context.Context, hosts []string, ports []int, opt PortScanOptions, onOpen func(host string, port int)) (PortScanResult, error) {
	res := newPortScanResult()
	if len(hosts) == 0 {
		return res, nil
	}
	if opt.Threads <= 0 {
		opt.Threads = defaultPortThreads
	}
	if opt.Timeout <= 0 {
		opt.Timeout = d.timeout
	}
	if opt.Retries < 0 {
		opt.Retries = 0
	}
	if opt.Threads > maxPortThreads {
		opt.Threads = maxPortThreads
	}

	plan := newScanPlan(hosts, ports, opt.PerHost)
	total := plan.total
	// 档位先算出来再判空：即使一个端口都没有（例如端口表为空），上层汇总
	// 里也应该有一个可读的档位，而不是空字符串。
	prof := deriveSpeedProfile(opt.LinkProfile, hosts, total, opt.Threads, opt.Timeout, d.limiter.Rate())
	res.Profile = prof
	res.FinalRate = prof.Rate
	if total <= 0 {
		return res, nil
	}
	start := time.Now()
	res.Total = total
	if opt.Logf != nil {
		opt.Logf("端口扫描档位：%s", prof.String())
	}

	// 扫描本地节奏器：用户没设 -rate 时由档位速率兜底。用户显式设了 -rate 时
	// 不再叠加第二道闸——否则调高 -rate 也提不了速，那个参数就名存实亡。
	var pace *Limiter
	if prof.Pacing {
		pace = NewLimiter(prof.Rate)
		defer pace.Close()
	}

	// restored 记录从断点恢复出来的开放端口（host -> port 集合），
	// 本轮不再重探这些 (host, port)，避免重复计数/重复回调。
	var restored map[string]map[int]struct{}

	// 断点续扫：同一个文件既读又写。
	resume, err := OpenPortResume(opt.ResumeFile, PortScanSignature(hosts, ports, opt.PerHost),
		PortOrderSignature(hosts), total, opt.Logf)
	if err != nil {
		return res, err
	}
	tracker := newResumeTracker(resume, plan)
	if tracker != nil {
		defer tracker.close()
		restored = make(map[string]map[int]struct{})
		st := resume.Stats()
		skipHosts, skipProbes := countSkipped(resume, plan)
		if st.Resumed && opt.Logf != nil {
			since := ""
			if st.Created != "" {
				since = "，断点创建于 " + st.Created
			}
			opt.Logf("断点续扫：跳过 %d 台主机 / %d 个探测，已恢复 %d 个开放端口（%s%s）",
				skipHosts, skipProbes, st.Opens, opt.ResumeFile, since)
		}
		// 已记录的开放端口直接回填，保证报告/资产台账不缺上一轮的结果。
		//
		// restored 同时用于本轮 worker：上一轮已经确认开放的 (host, port) 不再重探。
		// 否则「回填 + 本轮再 append」会让同一端口被记录两次（Counts[open] 虚高、
		// onOpen 触发两次、报告/资产表里出现重复行）。
		for host, list := range st.OpensByHost {
			sort.Ints(list)
			seen := make(map[int]struct{}, len(list))
			for _, p := range list {
				if _, dup := seen[p]; dup {
					continue // 旧断点文件可能已有重复记录，这里顺手去重
				}
				seen[p] = struct{}{}
				res.Open[host] = append(res.Open[host], p)
				restored[host] = seen
				res.Counts[StateOpen]++
				res.Restored++
				if onOpen != nil {
					onOpen(host, p)
				}
			}
		}
	}

	workers := prof.Concurrency
	if int64(workers) > total {
		workers = int(total)
	}
	if workers < 1 {
		workers = 1
	}

	var (
		cursor   atomic.Int64
		done     atomic.Int64
		probes   atomic.Int64
		resultMu sync.Mutex
		counts   [4]atomic.Int64
		hostMap  sync.Map // host -> *hostStat
	)

	getStat := func(host string) *hostStat {
		if v, ok := hostMap.Load(host); ok {
			return v.(*hostStat)
		}
		actual, _ := hostMap.LoadOrStore(host, &hostStat{})
		return actual.(*hostStat)
	}

	record := func(host string, port int, st PortState) {
		hs := getStat(host)
		hs.probes.Add(1)
		counts[int(st)].Add(1)
		switch st {
		case StateOpen:
			hs.open.Add(1)
			resultMu.Lock()
			res.Open[host] = append(res.Open[host], port)
			resultMu.Unlock()
			if onOpen != nil {
				onOpen(host, port)
			}
		case StateClosed:
			hs.closed.Add(1)
			hs.consecTimeouts.Store(0)
		case StateFiltered:
			hs.filtered.Add(1)
			if hs.consecTimeouts.Add(1) >= hostRetryOffTimeouts && hs.retryOff.CompareAndSwap(false, true) {
				if opt.Warnf != nil {
					opt.Warnf("主机 %s 连续 %d 次超时，已关闭其重试（策略性丢包时重试无法提高发现率，只会拖慢扫描）",
						host, hostRetryOffTimeouts)
				}
			}
		default:
			hs.unknown.Add(1)
			hs.consecTimeouts.Store(0)
		}
		if opt.OnState != nil {
			opt.OnState(host, port, st)
		}
	}

	// 拥塞控制只在用户设了 -rate（全局限速器存在）时启用，见 portprofile.go。
	cong := newCongestionController(d.limiter, opt.Logf)
	cong.start()

	worker := func() {
		for {
			if ctx.Err() != nil {
				return
			}
			idx := cursor.Add(1) - 1
			if idx >= total {
				return
			}
			hi, port := plan.indexAt(idx)
			host := hosts[hi]

			// 断点命中：已完成主机或 cursor 前缀内的任务直接跳过。
			// 跳过也要 note：host 完成标记与 cursor 需要靠这些任务推进，
			// 否则上一轮“扫完但没来得及写 host 记录”的主机会被反复重扫。
			if tracker.skip(idx, host) {
				tracker.note(idx, hi, host, port, StateUnknown)
				if n := done.Add(1); opt.Progress != nil && n%256 == 0 {
					opt.Progress(n, total)
				}
				continue
			}
			// 断点里已确认开放的端口：不再重探，只推进进度。
			if ps, ok := restored[host]; ok {
				if _, open := ps[port]; open {
					tracker.note(idx, hi, host, port, StateUnknown)
					if n := done.Add(1); opt.Progress != nil && n%256 == 0 {
						opt.Progress(n, total)
					}
					continue
				}
			}

			if pace != nil {
				if err := pace.Wait(ctx); err != nil {
					return
				}
			}

			addr := net.JoinHostPort(host, strconv.Itoa(port))
			hs := getStat(host)
			st, rtt := d.probePort(ctx, addr, hs, &opt)
			if ctx.Err() != nil {
				// 被取消的探测既不是端口状态也不是目标行为，不计入任何统计
				return
			}
			probes.Add(1)
			if st == StateClosed && cong != nil {
				// 只有 RST 的往返时间能反映链路负载，见 portprofile.go
				cong.observe(rtt)
			}
			record(host, port, st)
			if tracker != nil {
				tracker.note(idx, hi, host, port, st)
			}
			if n := done.Add(1); opt.Progress != nil && n%256 == 0 {
				opt.Progress(n, total)
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			worker()
		}()
	}
	wg.Wait()

	if opt.Progress != nil {
		opt.Progress(total, total)
	}
	if cong != nil {
		res.FinalRate = cong.stop()
	}

	res.Probes = probes.Load()
	res.Elapsed = time.Since(start)
	for i := range counts {
		// 累加而不是覆盖：res.Counts[open] 里已经含从断点恢复的开放端口
		res.Counts[PortState(i)] += counts[i].Load()
	}
	hostMap.Range(func(k, v any) bool {
		host := k.(string)
		res.PerHost[host] = v.(*hostStat).score(host)
		return true
	})

	if err := ctx.Err(); err != nil {
		return res, err
	}
	return res, nil
}

// probePort 完成一次端口探测（含按需重试），返回最终状态与最近一次尝试的耗时。
//
// 超时策略：
//   - 首次尝试用「4×srtt」的自适应预算（-no-adaptive 时固定用满 -time）；
//   - 重试用满 base 并逐级放大（base + i*base/2）：首探超时往往只是拥塞/丢包，
//     给重试更多时间能把慢主机/限速设备救回来，而不是直接判死；
//   - 只有超时才重试。RST 与本地错误重试不会改变结果，只会把成本翻倍。
func (d *Dialer) probePort(ctx context.Context, addr string, hs *hostStat, opt *PortScanOptions) (PortState, time.Duration) {
	base := opt.Timeout
	retries := opt.Retries
	if retries > 0 && hs.retryOff.Load() {
		retries = 0
	}
	var lastDur time.Duration
	for i := 0; i <= retries; i++ {
		to := base
		if i == 0 {
			to = attemptTimeoutFor(hs, base, opt.NoAdaptive)
		} else {
			to = base + time.Duration(i)*base/2
		}
		start := time.Now()
		conn, err := d.dialProbe(ctx, addr, to, opt.DialFn)
		dur := time.Since(start)
		lastDur = dur
		if err == nil {
			_ = conn.Close()
			// 成功的握手同样是一次真实往返，参与 srtt 估计
			hs.observeRTT(dur)
			return StateOpen, dur
		}
		if ctx.Err() != nil {
			return StateUnknown, dur
		}
		st := classifyDialError(err)
		if st != StateFiltered {
			hs.observeRTT(dur)
			return st, dur
		}
		hs.timeoutAttempts.Add(1)
	}
	return StateFiltered, lastDur
}

// dialProbe 执行一次带预算的拨号。
//
// 两点刻意的处理：
//  1. 限速等待在计时开始之前完成。若把令牌等待算进探测预算，低速率下一次
//     排队 3 秒就会被判成 filtered——那是限速器的延迟，不是目标的状态；
//  2. 不复用 d.base。d.base.Timeout 是 -time，用它会让“重试升级到 1.5×base”
//     重新被压回 base，升级白做。这里按每次尝试的预算单独构造 dialer。
func (d *Dialer) dialProbe(ctx context.Context, addr string, timeout time.Duration, fn func(context.Context, string, time.Duration) (net.Conn, error)) (net.Conn, error) {
	if err := d.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	if fn != nil {
		return fn(ctx, addr, timeout)
	}
	if timeout <= 0 {
		timeout = d.timeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if d.socksDialer != nil {
		return d.dialTransport(cctx, "tcp", addr)
	}
	dl := &net.Dialer{KeepAlive: 0}
	return dl.DialContext(cctx, "tcp", addr)
}

// countSkipped 计算断点能跳过多少台主机、多少个探测。
//
// cursor 覆盖的是连续前缀；已完成主机若落在 cursor 之外（上次运行乱序完成），
// 它们的任务也要算进来——两者取并集，且区间互不重叠，所以一次顺序扫描就够。
func countSkipped(pr *PortResume, plan *scanPlan) (hosts int, probes int64) {
	if pr == nil || plan == nil {
		return 0, 0
	}
	n := pr.Cursor()
	if n > plan.total {
		n = plan.total
	}
	for i, host := range plan.hosts {
		if !pr.HostDone(host) {
			continue
		}
		hosts++
		hs, he := plan.rangeOf(i)
		if he <= n {
			continue
		}
		if hs < n {
			hs = n
		}
		n += he - hs
	}
	return hosts, n
}
