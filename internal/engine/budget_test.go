package engine

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"Lscan/internal/plugin"
)

// slowPlugin 是"跑得比预算久"的插件，用来验证预算真的生效。
type slowPlugin struct {
	name string
	kind plugin.Kind
	cost time.Duration
	ran  time.Duration
}

func (p *slowPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{Name: p.name, Kind: p.kind}
}

func (p *slowPlugin) Run(c *plugin.Context) error {
	start := time.Now()
	defer func() { p.ran = time.Since(start) }()
	t := time.NewTimer(p.cost)
	defer t.Stop()
	select {
	case <-t.C:
	case <-c.Ctx.Done():
	}
	return nil
}

// 漏洞类插件（含 PoC）必须吃 -vuln-budget，而不是过去那个 2 分钟硬上限；
// 超预算要计入 budgetHits（收尾日志会据此告警）。
func TestRunPluginVulnBudget(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-np", "-m", "webtitle", "-vuln-budget", "50ms")
	p := &slowPlugin{name: "slowvuln", kind: plugin.KindVuln, cost: 2 * time.Second}

	start := time.Now()
	eng.runPlugin(context.Background(), p, plugin.Target{Host: "127.0.0.1", Port: 1})
	elapsed := time.Since(start)

	if elapsed > time.Second {
		t.Fatalf("预算没有生效：插件跑了 %s（期望 ~50ms 被中止）", elapsed.Round(time.Millisecond))
	}
	if got := eng.stat.snapshot().budgetHits; got != 1 {
		t.Fatalf("budgetHits=%d, want 1（超预算必须可统计）", got)
	}
}

// 口令类插件不设整体预算：字典大时本来就要跑很久。
func TestRunPluginAuthHasNoBudget(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-np", "-m", "webtitle", "-vuln-budget", "50ms")
	p := &slowPlugin{name: "slowauth", kind: plugin.KindAuth, cost: 120 * time.Millisecond}

	eng.runPlugin(context.Background(), p, plugin.Target{Host: "127.0.0.1", Port: 1})

	if p.ran < 100*time.Millisecond {
		t.Fatalf("auth 插件被提前中止：只跑了 %s", p.ran.Round(time.Millisecond))
	}
	if got := eng.stat.snapshot().budgetHits; got != 0 {
		t.Fatalf("auth 插件不该计入 budgetHits（实际 %d）", got)
	}
}

// 信息收集类仍保留 2 分钟上限（这里用 50ms 之外的默认值验证不会被 -vuln-budget 影响）。
func TestRunPluginDiscoveryUsesDefaultBudget(t *testing.T) {
	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "1", "-np", "-m", "webtitle", "-vuln-budget", "10ms")
	p := &slowPlugin{name: "slowdisc", kind: plugin.KindDiscovery, cost: 100 * time.Millisecond}

	eng.runPlugin(context.Background(), p, plugin.Target{Host: "127.0.0.1", Port: 1})

	if p.ran < 80*time.Millisecond {
		t.Fatalf("discovery 插件不该吃 -vuln-budget：只跑了 %s", p.ran.Round(time.Millisecond))
	}
	if got := eng.stat.snapshot().budgetHits; got != 0 {
		t.Fatalf("discovery 未超 2 分钟不该计 budgetHits（实际 %d）", got)
	}
}

// countingPlugin 记录自己被并发执行了几次，用来验证单插件模式不再串行。
type countingPlugin struct {
	mu    sync.Mutex
	inRun int
	peak  int
	cost  time.Duration
}

func (p *countingPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{Name: "zz-concurrency-probe", Kind: plugin.KindDiscovery}
}

func (p *countingPlugin) Run(c *plugin.Context) error {
	p.mu.Lock()
	p.inRun++
	if p.inRun > p.peak {
		p.peak = p.inRun
	}
	p.mu.Unlock()
	time.Sleep(p.cost)
	p.mu.Lock()
	p.inRun--
	p.mu.Unlock()
	return nil
}

// -m 模式下 RequiresPort=false 的插件过去是裸循环串行跑，现在必须并发。
func TestRunSinglePluginIsConcurrent(t *testing.T) {
	probe := &countingPlugin{cost: 60 * time.Millisecond}
	// 注册到全局表：该插件没有 DefaultInfo/DefaultAttack，也没有端口，
	// 因此不会被默认模式或端口分发选中，只是本测试用它走 -m 路径。
	plugin.Register(probe)

	// 起 4 个真实监听端口，让端口扫描能发现它们
	var ports []string
	for i := 0; i < 4; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		ports = append(ports, portStr)
	}

	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", strings.Join(ports, ","),
		"-np", "-m", "zz-concurrency-probe", "-time", "2s")
	start := time.Now()
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	elapsed := time.Since(start)

	probe.mu.Lock()
	peak := probe.peak
	probe.mu.Unlock()
	if peak < 2 {
		t.Fatalf("插件并发度为 %d，仍是串行执行（耗时 %s）", peak, elapsed.Round(time.Millisecond))
	}
	if time.Since(start) > 4*probe.cost {
		t.Fatalf("单插件模式耗时 %s，并发没生效", elapsed.Round(time.Millisecond))
	}
}
