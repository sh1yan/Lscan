package netx

import (
	"sync/atomic"
	"time"
)

// PortState 是端口探测的最终判定。
//
// 从「open / not open」的二元判断升级成三态，是为了不再把两类完全不同的
// 事实混为一谈：
//   - closed：对端回了 RST。主机在线、端口确定关闭，是比 ICMP 更硬的存活证据；
//   - filtered：探测超时。可能是防火墙静默丢包，也可能是链路慢/主机过载，
//     两者从本机不可区分，所以既不能算 open，也绝不能算 closed；
//   - unknown：其它本地/路由错误（network unreachable、no route、fd 耗尽……），
//     它不描述目标端口的任何状态，因此单独归类，不参与该主机的超时统计。
//
// 老实现把「非 open」一律当关闭，导致被防火墙过滤的端口在报告里看起来像
// “确认关闭”，后续阶段也就无从判断“这是目标在丢包”。
type PortState int

const (
	StateOpen PortState = iota
	StateClosed
	StateFiltered
	StateUnknown
)

// String 返回日志/报告里使用的字面量
func (s PortState) String() string {
	switch s {
	case StateOpen:
		return "open"
	case StateClosed:
		return "closed"
	case StateFiltered:
		return "filtered"
	default:
		return "unknown"
	}
}

// HostScore 是单台主机的探测画像。
//
// 只保留计数与 RTT 估计，不保留端口集合：一台主机扫 65535 个端口时，
// 这里仍然是固定大小（几十字节），/24 全端口也不会随探测数增长内存。
type HostScore struct {
	Host     string
	SRTT     time.Duration // 非超时结果的 EWMA（丢包不参与估计）
	Probes   int64         // 实际发出的探测数（不含断点跳过）
	Open     int64
	Closed   int64
	Filtered int64
	Unknown  int64
	// Timeouts 是「超时尝试次数」，含重试：一个被丢弃的端口在 -retry 1 下
	// 会贡献 2 次超时尝试，而 Filtered 只记 1 个端口。两者分开是为了让
	// 「丢包多」与「端口多」在日志里可区分。
	Timeouts   int64
	RetriesOff bool
}

// PortScanResult 是一次端口扫描的全部产出。
//
// Open 与老 ScanPorts 的返回完全一致，保证 engine/dispatch 不需要改；
// Counts/PerHost 是新内核的观测面，用于汇总、告警与断点统计。
type PortScanResult struct {
	Open    map[string][]int
	Counts  map[PortState]int64
	PerHost map[string]HostScore

	Total    int64 // 计划探测数（含被断点跳过的）
	Probes   int64 // 本次实际发出的探测数（不含被断点跳过的）
	Restored int   // 从断点文件恢复的开放端口数
	Elapsed  time.Duration
	Profile  SpeedProfile
	// FinalRate 是扫描结束时的限速值。用户设了 -rate 时拥塞控制器会在
	// [rate/4, rate] 区间内调整，这里给出最终值（结束时会恢复用户配置）。
	FinalRate int
}

func newPortScanResult() PortScanResult {
	return PortScanResult{
		Open:    make(map[string][]int),
		Counts:  map[PortState]int64{StateOpen: 0, StateClosed: 0, StateFiltered: 0, StateUnknown: 0},
		PerHost: make(map[string]HostScore),
	}
}

// hostStat 是单台主机的运行期统计。字段全部走原子操作：
// 同一主机的多个端口会被不同 worker 并发探测。
type hostStat struct {
	srttNs          atomic.Int64 // 非超时结果的 EWMA（纳秒）
	probes          atomic.Int64
	open            atomic.Int64
	closed          atomic.Int64
	filtered        atomic.Int64
	unknown         atomic.Int64
	timeoutAttempts atomic.Int64
	consecTimeouts  atomic.Int32
	retryOff        atomic.Bool
}

// observeRTT 把一个实测往返时间折进该主机的平滑估计（EWMA，alpha=1/8）。
//
// 只喂非超时结果：超时是「没测到 RTT」，把它当样本会让预算随丢包自我抬高——
// 越丢包 → srtt 越大 → 超时预算越大 → 越慢，形成正反馈。实测里被防火墙
// 静默过滤的主机会一路把这个估计推到上限，所以它必须被排除在外。
func (s *hostStat) observeRTT(d time.Duration) {
	if d <= 0 {
		return
	}
	ns := d.Nanoseconds()
	for {
		cur := s.srttNs.Load()
		var next int64
		if cur == 0 {
			next = ns
		} else {
			next = cur - cur/8 + ns/8
		}
		if s.srttNs.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (s *hostStat) score(host string) HostScore {
	return HostScore{
		Host:       host,
		SRTT:       time.Duration(s.srttNs.Load()),
		Probes:     s.probes.Load(),
		Open:       s.open.Load(),
		Closed:     s.closed.Load(),
		Filtered:   s.filtered.Load(),
		Unknown:    s.unknown.Load(),
		Timeouts:   s.timeoutAttempts.Load(),
		RetriesOff: s.retryOff.Load(),
	}
}

// adaptiveFloor 是自适应首探的地板。1s 不是拍脑袋：真实服务（NAT 端口映射、
// 安全设备后面的数据库/远程桌面、SYN 队列打满）完成三次握手的耗时与主机 RTT
// 不成比例，地板给低了会把它们判成 filtered，而且漏报是按端口类型分布的，
// 很难事后发现。用户把 -time 调到 1s 以下时地板不能超过预算，否则“自适应”
// 会把超时放大到比用户配置还大。
const adaptiveFloor = time.Second

// attemptTimeoutFor 返回某主机「首次尝试」的连接超时。
//
// 快主机不需要每秒的耐心，按 4×srtt 折算可以显著加快大段扫描；慢主机则保留
// 足够余量，避免把“握手慢”误判成“被过滤”。srtt 未知（该主机还没回过包）时
// 直接用用户预算，不做猜测。
func attemptTimeoutFor(st *hostStat, base time.Duration, noAdaptive bool) time.Duration {
	if noAdaptive || st == nil {
		return base
	}
	srtt := st.srttNs.Load()
	if srtt <= 0 {
		return base
	}
	t := time.Duration(srtt) * 4
	floor := adaptiveFloor
	if floor > base {
		floor = base
	}
	if t < floor {
		t = floor
	}
	if t > base {
		t = base
	}
	return t
}

// classifyDialError 把拨号错误映射成端口状态。
//
// 顺序很重要：先看 refused（RST 是目标主动回话，最强信号），再看超时
// （丢包/慢链路），最后才是 unknown。所有分支互斥，不存在“又超时又拒绝”。
func classifyDialError(err error) PortState {
	if err == nil {
		return StateOpen
	}
	switch {
	case IsRefused(err):
		return StateClosed
	case IsTimeout(err):
		return StateFiltered
	default:
		return StateUnknown
	}
}
