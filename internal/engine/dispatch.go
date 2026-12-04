package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"Lscan/internal/config"
	"Lscan/internal/fingerprint"
	"Lscan/internal/plugin"
)

// dispatch 把开放端口分发给关心它的插件。
//
// 分发完全由插件元信息驱动：
//   - 端口命中 Metadata.Ports → 该端口上的所有相关插件全部执行（例如 445 → smb/ms17010/smbghost）；
//   - 端口没有任何插件声明 → 若启用了 webtitle，则当作 web 服务做指纹识别
//     （与老版本行为一致，但不再需要手写 PortForFunc 表）。
func (e *Engine) dispatch(ctx context.Context, openMap map[string][]int) {
	e.log.Info("开始插件分发")
	webPlugin, hasWeb := plugin.Lookup("webtitle")

	var wg sync.WaitGroup
	for host, ports := range openMap {
		for _, port := range ports {
			plugins := e.portMap[port]
			if len(plugins) == 0 {
				// 没有专属插件：先做服务指纹，能识别出 SSH/MySQL 之类的服务时
				// 把请求路由给对应插件（这解决了“服务跑在非标准端口”的漏扫问题）。
				// 探测本身也是并发的：早先这里同步调用，单个陌生端口最坏 2.2s,
				// 每主机上限 32 个，整段分发会被串行拖死。
				e.dispatchUnknownPort(ctx, &wg, host, port, webPlugin, hasWeb)
				continue
			}
			for _, p := range plugins {
				e.runAsync(ctx, &wg, p, plugin.Target{Host: host, Port: port})
			}
		}
	}
	// wg.Wait() 换成有界等待。
	//
	// 插件里的阻塞式读（等 banner、等 TLS 握手、等某个库自己实现的超时）不受
	// ctx 控制，`wg.Wait()` 会一直等下去：Ctrl-C / -gt 到点后进程仍然不退出，
	// 表现成"按了 Ctrl-C 卡住不动"。这里等到 ctx 结束后再给一个宽限期，
	// 超时就放弃等待并把还挂着的数量报出来——宁可带着几个 goroutine 退出，
	// 也不能让整个进程僵死。
	e.waitBounded(ctx, &wg, "插件分发")
}

// dispatchUnknownPort 处理"没有专属插件的开放端口"。
//
// 三步：并发阀门内做服务指纹 → 命中已知服务就路由到对应插件 → 否则退回 webtitle。
// 全程不阻塞 dispatch 的主循环。
func (e *Engine) dispatchUnknownPort(ctx context.Context, wg *sync.WaitGroup, host string, port int, webPlugin plugin.Plugin, hasWeb bool) {
	if ctx.Err() != nil {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		res := e.probeService(ctx, host, port)
		if res == nil {
			if hasWeb && e.webOn {
				e.runAsync(ctx, wg, webPlugin, plugin.Target{Host: host, Port: port})
			}
			return
		}
		if fingerprint.IsWeb(res.Service) {
			if p, ok := plugin.Lookup("webtitle"); ok && e.webOn {
				e.runAsync(ctx, wg, p, plugin.Target{Host: host, Port: port})
			}
			return
		}
		name := res.Service
		if alias, ok := servicePluginAlias[name]; ok {
			if alias == "" {
				return
			}
			name = alias
		}
		p, ok := plugin.Lookup(name)
		if !ok {
			return
		}
		m := p.Meta()
		if m.Dangerous || !e.enabledSet[strings.ToLower(m.Name)] {
			return
		}
		target := net.JoinHostPort(host, strconv.Itoa(port))
		e.log.Info("端口 %s 识别为 %s，路由到插件 %s", target, res.Service, m.Name)
		e.runAsync(ctx, wg, p, plugin.Target{
			Host: host,
			Port: port,
			Extra: map[string]string{
				"service": res.Service,
				"product": res.Product,
				"version": res.Version,
			},
		})
	}()
}

// maxFingerprintPerHost 单主机服务指纹探测上限（超出后回落到 webtitle）
const maxFingerprintPerHost = 32

// servicePluginAlias 把指纹服务名映射到插件名。
//
// 两边名字不一致的在这里对齐；名字一致的也要显式列出来——
// 空字符串表示"识别出来但没有对应插件"（这类服务只上报指纹，不继续处理）。
// 漏写一项的后果是：指纹认出来了、插件却没跑，表现为"非标准端口上的
// 服务永远扫不到东西"，而且没有任何报错。
var servicePluginAlias = map[string]string{
	// 名字不一致的
	"postgresql":    "postgres",
	"elasticsearch": "elastic",
	"amqp":          "rabbitmq",
	"stomp":         "activemq",
	"bolt":          "neo4j",

	// 名字一致、但需要参与非标准端口路由的
	"mongodb":   "mongodb",
	"memcached": "memcached",
	"smtp":      "smtp",
	"pop3":      "pop3",
	"imap":      "imap",
	"telnet":    "telnet",
	"vnc":       "vnc",
	"rsync":     "rsync",
	"nfs":       "nfs",
	"rpcbind":   "nfs", // rpcbind 探到的往往是 NFS 的 RPC 端口
	"ldap":      "ldap",
	"jdwp":      "jdwp",
	"ipmi":      "ipmi",
	"kafka":     "kafka",
	"cassandra": "cassandra",
	"rabbitmq":  "rabbitmq",
	"activemq":  "activemq",
	"modbus":    "modbus",
	"bacnet":    "bacnet",
	"mqtt":      "mqtt",
	"dns":       "dns",
	"tftp":      "tftp",
	"socks5":    "", // 识别即可，Lscan 没有 socks5 服务端插件
}

// probeService 对没有专属插件的端口做一次服务指纹探测，命中则上报一条发现。
//
// 只负责"探测 + 上报"，路由决策在 dispatchUnknownPort 里：探测本身要占并发阀门，
// 而路由触发的插件执行会再拿一次阀门，两件事分开才不会在阀门满时自锁。
// 返回 nil 表示没识别出服务。
func (e *Engine) probeService(ctx context.Context, host string, port int) *fingerprint.Result {
	if e.prober == nil || e.cfg.NoServiceProbe {
		return nil
	}
	// 信息收集模式保持轻量：只做端口/标题，不额外发十几个探测包。
	if e.cfg.Mode == config.ModeInfo {
		return nil
	}
	// 每台主机最多探测 maxFingerprintPerHost 个陌生端口：端口列表很大时，
	// 逐个端口做 banner 探测会把整轮扫描拖成“按秒计”的等待。
	e.fpMu.Lock()
	if e.fpCount[host] >= maxFingerprintPerHost {
		e.fpMu.Unlock()
		return nil
	}
	e.fpCount[host]++
	e.fpMu.Unlock()

	// 探测本身占用 discovery 阀门：闲置端口可能有几千个，不设上限会把
	// HTTP 线程池和 fd 一起吃掉。
	if !e.acquire(ctx, e.discSem) {
		return nil
	}
	res := e.prober.Probe(ctx, host, port)
	e.release(e.discSem)
	if res == nil || res.Service == "" {
		return nil
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	detail := strings.TrimSpace(res.Product)
	if res.Version != "" {
		if detail != "" {
			detail += " " + res.Version
		} else {
			detail = res.Version
		}
	}
	data := map[string]any{
		"service":    res.Service,
		"confidence": res.Confidence,
	}
	if detail != "" {
		data["product"] = detail
	}
	if res.Banner != "" {
		data["banner"] = res.Banner
	}
	if res.TLS {
		data["tls"] = true
	}
	e.sink.Emit(plugin.Result{
		Target:   target,
		Port:     port,
		Plugin:   "fingerprint",
		Kind:     plugin.KindDiscovery,
		Severity: plugin.SeverityInfo,
		Title:    "服务指纹",
		Detail:   detail,
		Data:     data,
	})
	e.log.Debug("服务指纹 %s -> %s（置信度 %d）", target, res.Service, res.Confidence)
	return res
}

// acquire/release 是并发阀门的成对封装：拿不到时返回 false（ctx 结束）。
func (e *Engine) acquire(ctx context.Context, sem chan struct{}) bool {
	if sem == nil {
		return true
	}
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (e *Engine) release(sem chan struct{}) {
	if sem == nil {
		return
	}
	<-sem
}

// semFor 按插件类别选择并发阀门
func (e *Engine) semFor(kind plugin.Kind) chan struct{} {
	switch kind {
	case plugin.KindAuth:
		return e.authSem
	case plugin.KindVuln:
		return e.vulnSem
	default:
		return e.discSem
	}
}

func (e *Engine) runAsync(ctx context.Context, wg *sync.WaitGroup, p plugin.Plugin, t plugin.Target) {
	if ctx.Err() != nil {
		return
	}
	sem := e.semFor(p.Meta().Kind)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if !e.acquire(ctx, sem) {
			return
		}
		defer e.release(sem)
		e.runPlugin(ctx, p, t)
	}()
}

// runPlugin 执行单个插件（含 panic 保护与按类别的执行预算）
func (e *Engine) runPlugin(ctx context.Context, p plugin.Plugin, t plugin.Target) {
	if ctx.Err() != nil {
		return
	}
	m := p.Meta()
	// 预算按插件类别分：
	//   - 口令类（KindAuth）可能跑很久，不给整体超时；
	//   - 漏洞类（KindVuln，含 PoC）按 -vuln-budget，默认 10m：
	//     1608 条模板 / 8 并发在慢目标上会超过 2 分钟，早先共用 2 分钟硬上限，
	//     一旦打穿就静默截断，表现成“扫完了 0 命中”，根本查不出来；
	//   - 其余（信息收集）仍是 2 分钟，防止个别目标拖死流水线。
	var (
		runCtx  = ctx
		cancel  context.CancelFunc
		budget  time.Duration
		budgets bool
	)
	switch m.Kind {
	case plugin.KindAuth:
		// 不设预算
	case plugin.KindVuln:
		budget = e.cfg.VulnBudget
		if budget <= 0 {
			budget = 10 * time.Minute
		}
		budgets = true
	default:
		budget = 2 * time.Minute
		budgets = true
	}
	if budgets {
		runCtx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}

	pc := plugin.NewContext(runCtx, t, e.cfg, e.log, e.dialer, e.http, e.brute, e.sink.Emit).Clone(m, t)
	e.stat.incPlugin()

	err := safeRun(p, pc)
	if err != nil && runCtx.Err() == nil {
		e.log.Verbose("插件 %s 处理 %s 失败: %v", m.Name, t.Addr(), err)
	}
	// 预算打穿必须可见：这是唯一一类“工具自己把结果吃掉”的失败。
	if budgets && errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		e.stat.incBudgetHit()
		e.log.Warning("插件 %s 在 %s 上超出 %s 执行预算，已中止（该目标本次可能漏扫；用 -vuln-budget 调整）",
			m.Name, t.Addr(), budget)
	}
}

// safeRun 隔离插件 panic，避免单个目标崩溃拖垮整轮扫描
func safeRun(p plugin.Plugin, c *plugin.Context) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("plugin panic: %v\n%s", r, debug.Stack())
			c.Log.Error("插件 %s 在 %s 上 panic: %v", c.Meta.Name, c.Target.Addr(), r)
		}
	}()
	return p.Run(c)
}
