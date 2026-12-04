package engine

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"Lscan/internal/config"
	"Lscan/internal/plugin"
	"Lscan/internal/pocengine"
	"Lscan/internal/pocplugin"
	"Lscan/pkg/poc"
)

// webPorts 常见 Web 端口：当用户显式扫这些端口、而 webtitle 又没给出 URL 时，
// 仍然把 http(s)://host:port 交给 PoC 阶段。非标准端口由 webtitle/fingerprint 发现。
var webPorts = map[int]bool{
	80: true, 81: true, 82: true, 88: true, 443: true, 444: true,
	800: true, 8000: true, 8001: true, 8008: true, 8080: true, 8081: true,
	8088: true, 8090: true, 8181: true, 8443: true, 8888: true, 9000: true,
	9001: true, 9080: true, 9090: true, 9443: true, 10000: true, 10443: true,
	18080: true,
}

// loadPocs 加载 PoC 模板并注册 poc 插件。
func (e *Engine) loadPocs() error {
	path := strings.TrimSpace(e.cfg.PocPath)
	explicit := path != ""
	if path == "" {
		path = strings.TrimSpace(e.cfg.PocDir)
	}
	if path == "" {
		e.stopAutoOOB("没有配置 PoC 目录")
		return nil
	}
	moduleWantsPoc := strings.Contains(strings.ToLower(e.cfg.Module), "poc")
	if _, err := os.Stat(path); err != nil {
		if explicit {
			return fmt.Errorf("PoC 路径不可用 %s: %w", path, err)
		}
		// -m poc 是"我就是要跑模板"的显式要求：目录不存在时如果只告警后继续，
		// poc 伪模块不会被注册，随后 resolvePlugins 会报「未知插件: poc」——
		// 把"目录没找对"伪装成"插件不存在"，用户会往完全错误的方向排查。
		if moduleWantsPoc {
			e.stopAutoOOB("PoC 目录不可用")
			return fmt.Errorf("PoC 目录不可用 %s：-m poc 需要有效的模板目录（在仓库根目录运行，或用 -pocdir/-poc 指定）", path)
		}
		// 默认目录不存在时过去只打 Debug：-satt 用的是默认 ./pocs，
		// 在别的目录里跑就"一条模板都没加载"却一个字都不提示，
		// 用户以为 1608 条模板全跑过了。这次扫描确实需要 PoC 时至少给一条 Warning。
		if e.cfg.Mode == config.ModeAttack {
			e.log.Warning("未找到 PoC 目录 %s：本次不会跑任何 Web 漏洞模板（请在仓库根目录运行，或用 -pocdir/-poc 指定）", path)
		} else {
			e.log.Debug("未找到 PoC 目录 %s，跳过 PoC 扫描（可用 -poc/-pocdir 指定）", path)
		}
		e.stopAutoOOB("PoC 目录不可用")
		return nil
	}

	start := time.Now()
	// OOB 模板是否放行只取决于“有没有反连平台地址”：地址在但没有监听时，
	// 模板照样发得出去、命中照样查得到（内网专用收集器拓扑）。
	// 反连是否可用，以"扫描侧真的拿到可用客户端"为准（自动模式下的地址是
	// 引擎按目标探测出来的，不是用户填的 cfg.OOBServer）。
	allowOOB := e.oobURL != ""
	dnsSuffix := strings.TrimSpace(e.cfg.OOBDNSSuffix)
	col, err := poc.LoadPath(path, poc.LoadOptions{
		Severities:  e.cfg.PocSeverity,
		Tags:        e.cfg.PocTags,
		Keyword:     e.cfg.PocKeyword,
		MaxPocs:     e.cfg.PocMax,
		AllowOOB:    allowOOB,
		AllowDNSOOB: allowOOB && dnsSuffix != "",
	})
	if err != nil {
		return err
	}
	if len(col.Pocs) == 0 {
		e.stopAutoOOB("没有可执行的 PoC 模板")
		reason := pocEmptyReason(col, e.cfg)
		if explicit || moduleWantsPoc {
			return fmt.Errorf("PoC 模板为空（%s）：%s", path, reason)
		}
		e.log.Warning("未加载到可用 PoC 模板（扫描 %d 个文件）：%s", col.Files, reason)
		return nil
	}

	// 注意 typed-nil：*oob.Client 直接赋给接口会让 OOB != nil 成立，
	// 必须显式只在客户端可用时赋值。
	var oobr pocengine.OOBer
	if e.oobClient != nil {
		oobr = e.oobClient
	}
	eng := pocengine.NewEngine(e.http, e.dialer, e.log, pocengine.Options{
		Timeout:          e.cfg.WebTimeout,
		MaxBody:          2 << 20,
		BruteMaxRequests: 3000,
		Debugf:           e.log.Debug,
		OOB:              oobr,
		OOBDNSSuffix:     dnsSuffix,
		OOBWait:          e.cfg.OOBWait,
		RequestCache:     e.cfg.PocCache,
	})
	e.pocPlugin = pocplugin.New(col, eng, e.log, e.cfg.PocThreads)
	plugin.Register(e.pocPlugin)

	msg := fmt.Sprintf("已加载 %d 条 PoC 模板（扫描 %d 个文件，耗时 %s）", len(col.Pocs), col.Files, time.Since(start).Round(time.Millisecond))
	if allowOOB {
		oobCount := 0
		for _, p := range col.Pocs {
			if p.RequiresOOB {
				oobCount++
			}
		}
		if oobCount > 0 {
			msg += fmt.Sprintf("，其中 %d 条依赖反连", oobCount)
		}
	}
	if len(col.Skipped) > 0 {
		msg += fmt.Sprintf("，跳过 %d 条（%s）", len(col.Skipped), col.ReasonSummary())
	}
	e.log.Info("%s", msg)
	return nil
}

// stagePOC 对所有确认是 Web 的目标执行 PoC 模板。
func (e *Engine) stagePOC(ctx context.Context, extraURLs []string, openMap map[string][]int) {
	if !e.pocOn || e.pocPlugin == nil || e.pocPlugin.Count() == 0 {
		return
	}
	urls := e.collectWebTargets(extraURLs, openMap)
	if len(urls) == 0 {
		e.log.Info("未发现 Web 目标，跳过 PoC 扫描")
		return
	}
	// 技术栈门控：目标有指纹画像（内置库或 -fprules 都算）时才生效，
	// 没识别到技术栈的目标不做门控，避免“没认出来就全跳过”的误杀。
	e.pocPlugin.SetTechIndex(e.collectTechIndex())
	if gated := e.pocPlugin.Gated(); gated > 0 && len(e.pocPlugin.TechTargets()) > 0 {
		e.log.Info("requires 门控已启用：%d 条模板带技术栈条件，%d 个目标有指纹画像",
			gated, len(e.pocPlugin.TechTargets()))
	}
	e.log.Info("开始 Web 漏洞 PoC 扫描：%d 个目标 × %d 条模板（单目标并发 %d）",
		len(urls), e.pocPlugin.Count(), e.cfg.PocThreads)
	start := time.Now()

	var done int64
	total := len(urls)
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				d := atomic.LoadInt64(&done)
				e.log.Info("PoC 扫描进度 %d/%d (%.0f%%)", d, total, float64(d)*100/float64(total))
			}
		}
	}()

	var wg sync.WaitGroup
	for _, raw := range urls {
		if ctx.Err() != nil {
			break
		}
		t, err := pocengine.TargetFromURL(raw)
		if err != nil {
			e.log.Debug("PoC 目标解析失败 %s: %v", raw, err)
			atomic.AddInt64(&done, 1)
			continue
		}
		tgt := plugin.Target{Host: t.Host, Port: t.Port, URL: t.BaseURL}
		wg.Add(1)
		go func(target plugin.Target) {
			defer wg.Done()
			e.runPocTarget(ctx, target)
			atomic.AddInt64(&done, 1)
		}(tgt)
	}
	wg.Wait()
	close(stop)
	e.log.Info("PoC 扫描完成：%d 个目标，耗时 %s", total, time.Since(start).Round(time.Millisecond))
}

// runPocTarget 在受 vuln 阀门限制的前提下执行单个目标的 PoC 扫描。
func (e *Engine) runPocTarget(ctx context.Context, t plugin.Target) {
	select {
	case e.vulnSem <- struct{}{}:
		defer func() { <-e.vulnSem }()
	case <-ctx.Done():
		return
	}
	e.runPlugin(ctx, e.pocPlugin, t)
}

// collectTechIndex 从 webtitle 结果汇总「目标 → 技术栈」，用于 requires 门控。
// 只采信外部指纹库（data.tech）的结果，内置 banner 的覆盖太窄，容易误杀。
func (e *Engine) collectTechIndex() map[string][]string {
	idx := map[string][]string{}
	for _, r := range e.sink.Records() {
		if r.Plugin != "webtitle" {
			continue
		}
		rawURL, _ := r.Data["url"].(string)
		techStr, _ := r.Data["tech"].(string)
		if rawURL == "" || techStr == "" {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Hostname() == "" {
			continue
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
		for _, t := range strings.Split(techStr, ",") {
			if t = strings.TrimSpace(t); t != "" {
				idx[key] = append(idx[key], t)
			}
		}
	}
	return idx
}

// collectWebTargets 汇总所有值得跑 PoC 的 Web 目标：
//  1. 用户显式给的 -u/-uf
//  2. webtitle 已识别出的最终 URL（含跳转后的地址）
//  3. 端口扫描结果里落在常见 Web 端口上的地址
//
// 目标身份是「origin + 应用根目录」，不是纯 origin：子目录部署的业务系统
// （内网常态）如果用 -u 指定，路径必须带到 PoC 里，否则所有模板都打在站点根上。
// 例如 -u http://h/app/v1/index.php 会变成目标 http://h/app/v1/，
// 模板里 path 写 /admin 时请求 http://h/app/v1/admin；想强制回到站点根，
// 模板里把 path 写成 ^/admin（xray v2 的 ^ 约定）。
func (e *Engine) collectWebTargets(extraURLs []string, openMap map[string][]int) []string {
	var out []string
	seen := map[string]struct{}{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return
		}
		scheme := strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Hostname())
		port := u.Port()
		if port == "" {
			if scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		key := scheme + "://" + net.JoinHostPort(host, port) + webBaseDir(u)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}

	for _, u := range extraURLs {
		add(u)
	}
	for _, r := range e.sink.Records() {
		if r.Plugin != "webtitle" {
			continue
		}
		if v, ok := r.Data["url"].(string); ok && v != "" {
			add(v)
		}
	}
	for host, ports := range openMap {
		for _, port := range ports {
			if !webPorts[port] {
				continue
			}
			scheme := "http"
			switch port {
			case 443, 8443, 9443, 6443, 10443:
				scheme = "https"
			}
			add(fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, fmt.Sprint(port))))
		}
	}
	return out
}

// webBaseDir 把用户给的 URL 折成"应用根目录"，作为 PoC 请求的前缀。
//
//	/                     → ""       站点根（与端口扫描产出的目标同一身份）
//	/app/                 → "/app/"
//	/app                  → "/app/"  最后一段没有扩展名，按目录处理
//	/app/v1/index.php     → "/app/v1/"  最后一段像文件名，去掉它
//	/index.php            → ""       目录就是站点根
//
// 这里只按 URL 结构推导，**不做任何"探测 Web 根"的猜测**：猜错会让模板打到
// 不存在的位置，而且不可复现。想要绝对路径的模板统一用 ^ 前缀回到站点根。
func webBaseDir(u *url.URL) string {
	if u == nil {
		return ""
	}
	p := u.EscapedPath()
	if p == "" || p == "/" {
		return ""
	}
	if strings.HasSuffix(p, "/") {
		return p
	}
	i := strings.LastIndex(p, "/")
	last := p[i+1:]
	if !strings.Contains(last, ".") {
		// 没有扩展名：当成目录（/app → /app/）
		return p + "/"
	}
	if i <= 0 {
		// 形如 /index.php、/login.jsp：目录就是站点根
		return ""
	}
	return p[:i+1]
}

// pocEmptyReason 说明"为什么一条模板都没剩下"。
// 早先直接拼 ReasonSummary()：过滤条件（-pocsev/-poctag/-pockw）把模板全排除时
// Skipped 里根本没有记录，于是报错变成「PoC 模板为空（pocs）：」——冒号后面什么都没有；
// 跑真实模板目录时更糟：44 条 DNS-OOB 的跳过原因会冒充"原因"，把人带去查反连配置。
func pocEmptyReason(col *poc.Collection, cfg *config.Config) string {
	var parts []string
	if col.Filtered > 0 {
		var conds []string
		if len(cfg.PocSeverity) > 0 {
			conds = append(conds, "-pocsev "+strings.Join(cfg.PocSeverity, ","))
		}
		if len(cfg.PocTags) > 0 {
			conds = append(conds, "-poctag "+strings.Join(cfg.PocTags, ","))
		}
		if kw := strings.TrimSpace(cfg.PocKeyword); kw != "" {
			conds = append(conds, "-pockw "+kw)
		}
		if len(conds) > 0 {
			parts = append(parts, fmt.Sprintf("有 %d 条模板被过滤条件排除（%s）", col.Filtered, strings.Join(conds, " ")))
		} else {
			parts = append(parts, fmt.Sprintf("有 %d 条模板被过滤条件排除", col.Filtered))
		}
	}
	if s := col.ReasonSummary(); s != "" {
		parts = append(parts, "跳过原因："+s)
	}
	if len(parts) == 0 {
		if col.Files == 0 {
			return "目录里没有 .yaml/.yml 模板文件"
		}
		return fmt.Sprintf("扫描 %d 个文件，没有可执行的模板", col.Files)
	}
	return strings.Join(parts, "；")
}
