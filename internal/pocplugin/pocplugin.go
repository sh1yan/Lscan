// Package pocplugin 把 PoC 引擎接入 Lscan 的插件体系。
//
// 它不做端口分发：PoC 只对「确认是 Web 的目标」执行（由引擎收集：-u 输入的 URL、
// webtitle 识别出的 web、常见 web 端口兜底）。这样内网里一堆 445/3306 不会白白吃
// 几百条 HTTP 模板请求，也不会把 SQL 注入模板打到 MySQL 原生协议端口上。
package pocplugin

import (
	"net/url"
	"strings"
	"sync"

	"Lscan/internal/logging"
	"Lscan/internal/netx"
	"Lscan/internal/plugin"
	"Lscan/internal/pocengine"
	"Lscan/pkg/poc"
)

// Plugin PoC 扫描插件
type Plugin struct {
	col     *poc.Collection
	engine  *pocengine.Engine
	log     *logging.Logger
	threads int

	// techIndex 目标 → 技术栈（来自 -fprules 的指纹结果），用于 requires 门控。
	// 为空表示没有技术栈信息，此时不做门控（保守放行）。
	techIndex map[string][]string
}

// New 构造插件
func New(col *poc.Collection, eng *pocengine.Engine, log *logging.Logger, threads int) *Plugin {
	if threads <= 0 {
		threads = 8
	}
	return &Plugin{col: col, engine: eng, log: log, threads: threads}
}

// Meta 插件元信息
func (p *Plugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "poc",
		Aliases:       []string{"webpoc", "vuln", "pocs"},
		Kind:          plugin.KindVuln,
		Description:   "Web 漏洞 PoC 扫描（xray v2 兼容模板）",
		Tags:          []string{"web", "vuln", "poc"},
		DefaultInfo:   false,
		DefaultAttack: true,
		RequiresPort:  false,
	}
}

// Meta 返回 poc 插件的静态元信息。
//
// 模板是「按需加载」的：`-modules`、纯端口扫描都不加载 1697 条模板，
// 但插件清单里仍要能看到 poc —— 展示用这个函数，不要构造一个空 Plugin。
func Meta() plugin.Metadata { return (&Plugin{}).Meta() }

// SetTechIndex 设置「目标 → 技术栈」索引（由引擎从 webtitle 结果汇总）。
func (p *Plugin) SetTechIndex(idx map[string][]string) {
	p.techIndex = idx
}

// TechTargets 返回当前技术栈索引（只读，便于引擎打印统计）
func (p *Plugin) TechTargets() map[string][]string {
	if p == nil {
		return nil
	}
	return p.techIndex
}

// Gated 返回带 requires 条件的模板数量
func (p *Plugin) Gated() int {
	if p == nil || p.col == nil {
		return 0
	}
	n := 0
	for _, pc := range p.col.Pocs {
		if len(pc.Info.Requires) > 0 {
			n++
		}
	}
	return n
}

// techsFor 取目标对应的技术栈；未识别到则返回 nil（不门控）。
func (p *Plugin) techsFor(rawURL string) []string {
	if len(p.techIndex) == 0 {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	key := scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
	return p.techIndex[key]
}

// gatedPocs 按技术栈过滤模板；技术栈未知时全量放行。
func (p *Plugin) gatedPocs(techs []string) []*poc.Poc {
	if len(techs) == 0 {
		return p.col.Pocs
	}
	out := make([]*poc.Poc, 0, len(p.col.Pocs))
	for _, pc := range p.col.Pocs {
		if ok, _ := pc.RequireContext(techs); ok {
			out = append(out, pc)
		}
	}
	return out
}

// Count 已加载模板数
func (p *Plugin) Count() int {
	if p == nil || p.col == nil {
		return 0
	}
	return len(p.col.Pocs)
}

// Skipped 被跳过的模板数
func (p *Plugin) Skipped() int {
	if p == nil || p.col == nil {
		return 0
	}
	return len(p.col.Skipped)
}

// Run 在单个 web 目标上执行全部模板。
func (p *Plugin) Run(c *plugin.Context) error {
	if p == nil || p.col == nil || len(p.col.Pocs) == 0 {
		return nil
	}
	rawURL := c.Target.URL
	if rawURL == "" {
		scheme := "http"
		if c.Target.Port != 0 {
			scheme = c.Dialer.GuessScheme(c.Target.Host, c.Target.Port, c.Timeout())
		}
		rawURL = netx.JoinTarget(c.Target.Host, c.Target.Port)
		if scheme == "https" {
			rawURL = "https://" + rawURL
		} else {
			rawURL = "http://" + rawURL
		}
	}
	target, err := pocengine.TargetFromURL(rawURL)
	if err != nil {
		c.Miss("PoC 跳过目标 %s: %v", rawURL, err)
		return nil
	}

	pocs := p.gatedPocs(p.techsFor(target.String()))
	if len(pocs) == 0 {
		c.Miss("目标 %s 的技术栈不满足任何模板的 requires，跳过", target.String())
		return nil
	}
	if len(pocs) < p.col.Count() {
		c.Miss("目标 %s 按技术栈门控：%d/%d 条模板待执行", target.String(), len(pocs), p.col.Count())
	}
	// 单目标内用固定 worker 池，而不是「每个模板一个 goroutine」：
	// 上千条模板 × 几十个目标时，后者会产生数万个阻塞协程。
	limit := p.threads
	if limit > len(pocs) {
		limit = len(pocs)
	}
	if limit < 1 {
		limit = 1
	}
	jobs := make(chan *poc.Poc)
	var wg sync.WaitGroup
	for i := 0; i < limit; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pp := range jobs {
				if c.Ctx.Err() != nil {
					return
				}
				out := p.engine.RunPoc(c.Ctx, pp, target)
				if out == nil || !out.Hit {
					if out != nil && len(out.Errors) > 0 {
						c.Miss("PoC %s 未命中（%s）", pp.ID, strings.Join(out.Errors, "; "))
					}
					continue
				}
				p.emit(c, target, out)
			}
		}()
	}
	for _, pp := range pocs {
		select {
		case jobs <- pp:
		case <-c.Ctx.Done():
		}
		if c.Ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	return nil
}

func (p *Plugin) emit(c *plugin.Context, target pocengine.Target, out *pocengine.Outcome) {
	data := map[string]any{
		"poc":  out.PocID,
		"url":  out.URL,
		"rule": out.Rule,
	}
	if len(out.Extracted) > 0 {
		for k, v := range out.Extracted {
			data["ext_"+k] = v
		}
	}
	if ev := pickEvidence(out); ev != nil {
		data["request"] = ev.Request
		data["response"] = ev.Response
	}
	if out.Duration > 0 {
		data["cost"] = out.Duration.Round(0).String()
	}
	detail := ""
	if out.CVE != "" {
		detail = out.CVE
		data["cve"] = out.CVE
	}
	c.Emit(plugin.Result{
		Target:   target.String(),
		Plugin:   "poc",
		Kind:     plugin.KindVuln,
		Severity: toSeverity(out.Severity),
		Title:    out.PocName,
		Detail:   detail,
		Data:     data,
	})
}

// pickEvidence 选择最能说明命中的那条证据：
//   - 带外反连（Rule=="oob"）是独立于目标 HTTP 响应的硬证据，优先展示。
//     否则 OOB 规则命中时，报告会挑到 r0 的 HTTP 响应（常见是 404/500），
//     看起来像“404 也被判成功”，真正的回连记录反而没进报告；
//   - 其次选择「最终判定命中那条规则」的证据：多规则模板
//     （如 r0() && r1()）里，最后命中的才是真正的判定点。
func pickEvidence(out *pocengine.Outcome) *pocengine.Evidence {
	if out == nil || len(out.Evidences) == 0 {
		return nil
	}
	for i := range out.Evidences {
		if out.Evidences[i].Rule == "oob" {
			return &out.Evidences[i]
		}
	}
	for i := range out.Evidences {
		if out.Evidences[i].Rule == out.Rule {
			return &out.Evidences[i]
		}
	}
	return &out.Evidences[0]
}

func toSeverity(s poc.Severity) plugin.Severity {
	switch s {
	case poc.SeverityCritical:
		return plugin.SeverityCritical
	case poc.SeverityHigh:
		return plugin.SeverityHigh
	case poc.SeverityMedium:
		return plugin.SeverityMedium
	case poc.SeverityLow:
		return plugin.SeverityLow
	default:
		return plugin.SeverityInfo
	}
}
