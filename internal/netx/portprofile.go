package netx

import (
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// 链路档位参数表。
//
// 预算的语义是「单主机全端口扫描的目标耗时」：速率由「本次探测数 ÷ 预算」
// 反推，而不是拍一个固定 CPS。这样 -p 1-100 的短扫描不会被低速率拖慢，
// -apon 的全端口扫描也不会因为速率太低跑到二十分钟以上。
//
// 三档的差异来自链路特性而非主观偏好：
//   - lan：同网段/一跳，RTT 亚毫秒，丢包几乎只来自目标自身，可以激进；
//   - metro：同城/跨机房，RTT 个位数毫秒，安全设备常见，留一倍余量；
//   - wan：公网，RTT 几十到几百毫秒且抖动大，误判成本最高，最保守。
//
// 上限防止小端口集被反推成离谱的瞬时速率（例如 3 个端口 / 120s 反推出
// 0.025cps 再取整成 1，扫描会变得比必要还慢）；下限保证短扫描不会因为
// 预算大而慢下来。
const (
	lanBudgetSeconds   = 120
	metroBudgetSeconds = 180
	wanBudgetSeconds   = 300

	lanFloorCPS   = 300
	lanMaxCPS     = 4000
	metroFloorCPS = 200
	metroMaxCPS   = 2500
	wanFloorCPS   = 120
	wanMaxCPS     = 800

	// speedConcurrencyHeadroom 是并发相对「速率×超时」的余量系数：并发必须
	// 能覆盖一个完整超时预算内持续发起的探测，否则一批超时端口会把并发槽
	// 全占住，限速值再高也打不满。
	speedConcurrencyHeadroom = 1.2
	speedConcurrencyFloor    = 32
)

// SpeedProfile 是本次端口扫描采用的档位、预算与速率/并发。
//
// 导出是为了让 engine 把「档位、预算、速率、并发」打进启动日志和结束汇总，
// 而不是让内核自己往标准输出写日志（内核不持有 logger）。
type SpeedProfile struct {
	Class       string        // lan / metro / wan
	Budget      time.Duration // 单主机全端口的目标耗时
	MinCPS      int           // 档位速率下界
	MaxCPS      int           // 档位速率上界
	CPS         int           // 档位反推出来的速率
	Rate        int           // 本次实际生效速率：用户 -rate 优先，否则等于 CPS
	Concurrency int
	// Pacing 为真表示由档位速率做扫描本地节奏控制（用户没设 -rate）。
	// 用户显式设了 -rate 时不再叠加第二道闸：用户的值优先，否则调高 -rate
	// 也提不了速，配置会变得没有意义。
	Pacing bool
}

// String 便于日志输出
func (p SpeedProfile) String() string {
	return "档位 " + p.Class + "，预算 " + p.Budget.String() +
		"，速率 " + strconv.Itoa(p.Rate) + "/s，并发 " + strconv.Itoa(p.Concurrency)
}

// targetsArePrivate 判断目标是否全部为私网/回环/链路本地地址。
//
// 目标可能带端口或 IPv6 方括号，先剥掉再解析；解析失败（域名）按公网处理——
// 域名后面可能是任何东西，保守起步不会漏报，只是慢一点。
func targetsArePrivate(hosts []string) bool {
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		host := h
		if hh, _, err := net.SplitHostPort(h); err == nil {
			host = hh
		}
		host = strings.Trim(host, "[]")
		ip := net.ParseIP(host)
		if ip == nil {
			return false
		}
		if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return false
		}
	}
	return true
}

// resolveClass 把配置里的档位解析成实际档位。
//
// auto 只看「目标是否全为私网」：能拿到目标地址就不需要探测网关（很多网关
// 根本不回包），私网就按 lan、否则按 wan。metro 只由用户显式指定——自动判定
// 需要网关 RTT，而网关不可达时猜出来的档位只会让结果不可复现。
func resolveClass(linkProfile string, hosts []string) string {
	switch strings.ToLower(strings.TrimSpace(linkProfile)) {
	case "lan":
		return "lan"
	case "metro":
		return "metro"
	case "wan":
		return "wan"
	}
	if targetsArePrivate(hosts) {
		return "lan"
	}
	return "wan"
}

// deriveSpeedProfile 按档位、探测数与并发上限推导本次扫描的速率与并发。
//
// 参数：
//   - probes：本次计划探测总数（主机 × 端口，含逐主机覆盖后的真实数量）；
//   - threads：用户 -tps，作为并发天花板（用户显式设的值优先）；
//   - userRate：用户 -rate，>0 时它才是速率权威，档位只决定预算与日志。
func deriveSpeedProfile(linkProfile string, hosts []string, probes int64, threads int, timeout time.Duration, userRate int) SpeedProfile {
	class := resolveClass(linkProfile, hosts)
	var seconds, floorCPS, maxCPS int
	switch class {
	case "lan":
		seconds, floorCPS, maxCPS = lanBudgetSeconds, lanFloorCPS, lanMaxCPS
	case "metro":
		seconds, floorCPS, maxCPS = metroBudgetSeconds, metroFloorCPS, metroMaxCPS
	default:
		class = "wan"
		seconds, floorCPS, maxCPS = wanBudgetSeconds, wanFloorCPS, wanMaxCPS
	}

	if probes <= 0 {
		probes = 1
	}
	cps := int((probes + int64(seconds) - 1) / int64(seconds))
	if cps < floorCPS {
		cps = floorCPS
	}
	if cps > maxCPS {
		cps = maxCPS
	}

	rate := cps
	pacing := true
	if userRate > 0 {
		rate = userRate
		pacing = false
	}

	if threads <= 0 {
		threads = defaultPortThreads
	}
	if threads > maxPortThreads {
		threads = maxPortThreads
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	conc := int(float64(rate)*timeout.Seconds()*speedConcurrencyHeadroom) + speedConcurrencyFloor
	if conc < speedConcurrencyFloor {
		conc = speedConcurrencyFloor
	}
	if conc > threads {
		conc = threads
	}
	if conc < 1 {
		conc = 1
	}

	return SpeedProfile{
		Class:       class,
		Budget:      time.Duration(seconds) * time.Second,
		MinCPS:      floorCPS,
		MaxCPS:      maxCPS,
		CPS:         cps,
		Rate:        rate,
		Concurrency: conc,
		Pacing:      pacing,
	}
}

// 拥塞控制参数。
//
// 窗口 2s 是「够长到不被单次抖动带偏、够短到降速及时」的折中；warmup 3s
// 让扫描先跑起来，避免刚起步的几百个探测就触发降速。
const (
	congestionWindow       = 2 * time.Second
	congestionWarmup       = 3 * time.Second
	congestionDecrease     = 0.7 // 乘性降
	congestionIncrease     = 8   // 加性升（每次 +8/s）
	congestionHighRatio    = 3.0 // RTT 相对基线抬升到这个倍数就降速
	congestionLowRatio     = 1.5 // 低于这个倍数才敢加回来
	congestionWarnInterval = 30 * time.Second
	congestionMinSamples   = 200 // 样本不足时不做判断
)

// congestionController 用 AIMD 在运行时调整全局连接速率。
//
// 信号只认「收到 RST 的主机 srtt 全局 EWMA 相对基线的抬升倍率」。
//
// 为什么不看 timeout / filtered 比例：目标不回包有两种相反的原因——本机出口
// 堵了，或者目标/中间设备按策略静默过滤。后者在扫公网时是常态（一个全过滤的
// 目标丢包率恒为 100%），此时本机链路可以完全健康。拿丢包率当拥塞信号，等于
// 对每个被过滤的目标误报一次降速，而且这种误判会长期存在——被过滤的目标不会
// 因为降速就开始回包，速率永远涨不回去（afrog 的 congestion.go 注释里记着这
// 段教训，这里沿用同一判断）。
//
// 反过来，RST 是目标主动回话：它能回来就说明路径通、目标活着，此时 RTT 抬升
// 只可能来自链路拥塞或本机出口排队，是干净信号。基线取自 warmup 结束时的
// EWMA，之后冻结——基线若跟着涨，拥塞就会被自己平均掉。
type congestionController struct {
	limiter *Limiter
	maxRate int // 天花板 = 用户配置值
	minRate int // 地板 = 用户速率/4（不小于 100）

	rttNs      atomic.Int64 // 全局 RST RTT EWMA（纳秒）
	samples    atomic.Int64
	baselineNs atomic.Int64 // 基线，只写一次

	lastDir  atomic.Int32 // -1 降 / 0 未调整 / +1 升
	lastWarn atomic.Int64 // unix nano

	logf  func(format string, args ...any)
	stopC chan struct{}
	doneC chan struct{}
}

// newCongestionController 只在用户设了 -rate（即全局限速器存在）时创建。
// -rate 0 表示用户显式要求不限速，此时没有任何“上限”可调，控制器不介入。
func newCongestionController(limiter *Limiter, logf func(format string, args ...any)) *congestionController {
	if limiter == nil {
		return nil
	}
	maxRate := limiter.Rate()
	if maxRate <= 0 {
		return nil
	}
	floor := maxRate / 4
	if floor < 100 {
		floor = 100
	}
	if floor > maxRate {
		floor = maxRate
	}
	return &congestionController{
		limiter: limiter,
		maxRate: maxRate,
		minRate: floor,
		logf:    logf,
		stopC:   make(chan struct{}),
		doneC:   make(chan struct{}),
	}
}

func (c *congestionController) start() {
	if c == nil {
		return
	}
	go func() {
		defer close(c.doneC)
		warm := time.NewTimer(congestionWarmup)
		defer warm.Stop()
		select {
		case <-c.stopC:
			return
		case <-warm.C:
		}
		ticker := time.NewTicker(congestionWindow)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopC:
				return
			case <-ticker.C:
				c.tick()
			}
		}
	}()
}

// stop 结束控制循环，把限速恢复到用户配置值，返回最终速率。
//
// 恢复是必要的：限速器属于整个 Dialer，端口阶段结束后插件阶段还要用它。
// 让拥塞留下的低速率一直生效，会把后续 web/爆破阶段一起拖慢。
func (c *congestionController) stop() int {
	if c == nil {
		return 0
	}
	select {
	case <-c.stopC:
	default:
		close(c.stopC)
	}
	<-c.doneC
	final := c.limiter.Rate()
	if final != c.maxRate {
		c.limiter.SetRate(c.maxRate)
		if c.logf != nil {
			c.logf("拥塞控制结束：最终限速 %d/s，已恢复用户配置 %d/s", final, c.maxRate)
		}
	}
	return final
}

// observe 记录一次 RST 往返时间（alpha=1/8）。只有 closed 结果调用这里。
func (c *congestionController) observe(rtt time.Duration) {
	if c == nil || rtt <= 0 {
		return
	}
	ns := rtt.Nanoseconds()
	for {
		cur := c.rttNs.Load()
		var next int64
		if cur == 0 {
			next = ns
		} else {
			next = cur - cur/8 + ns/8
		}
		if c.rttNs.CompareAndSwap(cur, next) {
			break
		}
	}
	c.samples.Add(1)
}

func (c *congestionController) tick() {
	if c.limiter == nil {
		return
	}
	cur := c.limiter.Rate()
	if cur <= 0 {
		return
	}
	if c.samples.Load() < congestionMinSamples {
		return
	}
	rtt := c.rttNs.Load()
	if rtt <= 0 {
		return
	}
	base := c.baselineNs.Load()
	if base <= 0 {
		// 基线只写一次：早期样本里混着冷启动（ARP、路由缓存），
		// 让它多累积一点再冻结，比立刻取第一个 RTT 稳。
		if c.baselineNs.CompareAndSwap(0, rtt) && c.logf != nil {
			c.logf("拥塞控制基线：RST 往返 RTT %s（样本 %d）", time.Duration(rtt).Round(time.Microsecond), c.samples.Load())
		}
		return
	}
	ratio := float64(rtt) / float64(base)

	if ratio >= congestionHighRatio {
		next := int(float64(cur) * congestionDecrease)
		if next < c.minRate {
			next = c.minRate
		}
		if next < cur {
			c.limiter.SetRate(next)
			c.notice(cur, next, ratio)
		}
		return
	}
	if ratio < congestionLowRatio && cur < c.maxRate {
		next := cur + congestionIncrease
		if next > c.maxRate {
			next = c.maxRate
		}
		if next > cur {
			c.limiter.SetRate(next)
			c.notice(cur, next, ratio)
		}
	}
}

// notice 打一条速率变化日志并按 30s 限流：持续劣化时终端上每 2s 一条会刷屏，
// 但方向翻转（开始降速/开始恢复）必须立刻可见。
func (c *congestionController) notice(old, next int, ratio float64) {
	dir := int32(1)
	if next < old {
		dir = -1
	}
	prev := c.lastDir.Swap(dir)
	now := time.Now()
	last := c.lastWarn.Load()
	if prev == dir && last > 0 && now.Sub(time.Unix(0, last)) < congestionWarnInterval {
		return
	}
	c.lastWarn.Store(now.UnixNano())
	if c.logf == nil {
		return
	}
	if dir < 0 {
		c.logf("拥塞控制：RST 往返 RTT 抬升 %.1f 倍，限速 %d → %d/s", ratio, old, next)
	} else {
		c.logf("拥塞控制：链路恢复（RTT 倍率 %.1f），限速 %d → %d/s", ratio, old, next)
	}
}
