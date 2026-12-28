// Package pocengine 执行 pkg/poc 加载的漏洞模板。
//
// 分工：
//   - pkg/poc     只管“模板长什么样”；
//   - 本包          只管“怎么把模板打在目标上”：变量渲染、请求、表达式求值、提取器、爆破、证据。
//
// 语义对齐 xray v2 的核心子集（详见 docs/POC_GUIDE.md）：
//
//	rules 顺序执行；每条规则一次（或按 brute 组合多次）请求 + 表达式判定；
//	stop_if_match / stop_if_mismatch 立即定值；
//	模板级 expression 常用 r0() || r1()，因此对纯 && / 纯 || 形态做短路优化，
//	避免明明第一条规则就失败还去打后面的请求。
package pocengine

import (
	"context"
	"fmt"
	"math/rand"
	"net/url"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"Lscan/internal/logging"
	"Lscan/internal/netx"
	"Lscan/internal/oob"
	"Lscan/pkg/expr"
	"Lscan/pkg/poc"
)

// Target 扫描目标（web 场景）
type Target struct {
	Host    string
	Port    int
	Scheme  string
	BaseURL string
}

// String 返回基地址
func (t Target) String() string {
	if t.BaseURL != "" {
		return t.BaseURL
	}
	scheme := t.Scheme
	if scheme == "" {
		scheme = "http"
	}
	if t.Port <= 0 {
		return fmt.Sprintf("%s://%s", scheme, t.Host)
	}
	return fmt.Sprintf("%s://%s", scheme, netx.JoinTarget(t.Host, t.Port))
}

// TargetFromURL 把用户输入的 URL 归一化成 Target。
func TargetFromURL(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, fmt.Errorf("空 URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, err
	}
	if u.Hostname() == "" {
		return Target{}, fmt.Errorf("URL 缺少主机: %s", raw)
	}
	port := 0
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	if port == 0 {
		if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	return Target{
		Host:    u.Hostname(),
		Port:    port,
		Scheme:  strings.ToLower(u.Scheme),
		BaseURL: strings.TrimRight(raw, "/"),
	}, nil
}

// TargetFromHostPort 用主机 + 端口构造 Target。
func TargetFromHostPort(host string, port int, scheme string) Target {
	if scheme == "" {
		scheme = "http"
	}
	t := Target{Host: host, Port: port, Scheme: scheme}
	t.BaseURL = t.String()
	return t
}

// Options 执行参数
type Options struct {
	// Timeout 单请求超时
	Timeout time.Duration
	// MaxBody 响应体上限（字节）
	MaxBody int64
	// BruteMaxRequests 单条规则爆破请求上限（0 不限）
	BruteMaxRequests int
	// FollowRedirectsDefault 模板未显式设置 follow_redirects 时是否跟随
	FollowRedirectsDefault bool
	// Debugf debug 日志（可为 nil）
	Debugf func(format string, args ...any)
	// OOB 反连探测能力（nil 表示未启用 -oob-server：oobCheck 恒 false）
	OOB OOBer
	// OOBDNSSuffix 反连域名的后缀（-oob-dns-suffix，如 oob.example.com）。
	// 非空时 {{oob.DNS}} 渲染成「token.后缀」，供自建权威 DNS 收集器核对；
	// 为空则退回 host 形式，而只用 DNS 的模板会在加载阶段被跳过。
	OOBDNSSuffix string
	// OOBWait 滞后校验等待时间：模板渲染过反连地址但没等到命中时，
	// 跑完再等这么久，命中则补记结果。0 表示不做滞后校验。
	OOBWait time.Duration
	// RequestCache 同一目标内对相同的 GET 请求做短 TTL 复用（-poc-cache）。
	// 会改变“每个模板都真的发了请求”的语义，默认关。
	RequestCache bool
	// RequestCacheTTL 响应缓存有效期（0 用默认 5s）。
	RequestCacheTTL time.Duration
}

// OOBer 是引擎对反连能力的最小依赖面。
//
// 这里刻意用接口而不是直接依赖 *oob.Client：
//   - 单测可以完全脱网注入假实现，不依赖收集器进程；
//   - 内网自建收集器只要实现同样的 hit API，换掉 Client 即可，引擎不用动。
type OOBer interface {
	// Token 为一次 (模板 × 目标) 生成独立 token
	Token() string
	// URL 返回完整反连地址（模板里写作 {{oob.URL}}）
	URL(token string) string
	// Host 返回 host 形式（DNS 语义；本地 mock 只有 HTTP）
	Host(token string) string
	// Check 查询一次命中
	Check(ctx context.Context, token string) ([]oob.Hit, error)
	// Wait 在 wait 内轮询，命中即返回
	Wait(ctx context.Context, token string, wait time.Duration) []oob.Hit
}

func (o *Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 5 * time.Second
}

// Evidence 一条命中证据
type Evidence struct {
	Rule     string
	Request  string
	Response string
	Latency  time.Duration
}

// Outcome 单条 PoC 对单目标的结果
type Outcome struct {
	Hit      bool
	Target   string
	URL      string
	PocID    string
	PocName  string
	CVE      string
	Severity poc.Severity
	Rule     string
	// Extracted 提取到的变量（字符串形式，便于落报告）
	Extracted map[string]string
	Evidences []Evidence
	Duration  time.Duration
	Requests  int
	// Errors 表达式/网络错误（命中与否都会记录，便于排查模板）
	Errors []string
}

// Engine 复用 HTTP 客户端/拨号器执行一批 PoC
type Engine struct {
	httpc  *netx.HTTPClient
	dialer *netx.Dialer
	log    *logging.Logger
	opt    Options
	cache  *respCache // -poc-cache 时的响应缓存，nil 表示不缓存
}

// NewEngine 构造执行引擎
func NewEngine(httpc *netx.HTTPClient, dialer *netx.Dialer, log *logging.Logger, opt Options) *Engine {
	e := &Engine{httpc: httpc, dialer: dialer, log: log, opt: opt}
	if opt.RequestCache {
		e.cache = newRespCache(opt.RequestCacheTTL)
	}
	return e
}

// RunPoc 在单个目标上执行一条 PoC。永不 panic。
func (e *Engine) RunPoc(ctx context.Context, p *poc.Poc, t Target) *Outcome {
	out := &Outcome{
		Target:    t.String(),
		URL:       t.String(),
		PocID:     p.ID,
		PocName:   p.Name(),
		CVE:       strings.TrimSpace(p.Info.Classification.CVEID),
		Severity:  p.SeverityOf(),
		Extracted: map[string]string{},
	}
	start := time.Now()
	defer func() {
		out.Duration = time.Since(start)
		if r := recover(); r != nil {
			out.Hit = false
			out.Errors = append(out.Errors, fmt.Sprintf("panic: %v", r))
			if e.log != nil {
				e.log.Debug("PoC %s 执行 panic: %v\n%s", p.ID, r, debug.Stack())
			}
		}
	}()

	r := &runner{eng: e, poc: p, target: t, out: out, ctx: ctx}
	r.init()
	res := r.run(ctx)
	// 滞后校验放在收尾：盲打类漏洞的请求往往“先发出去、后回调”，
	// 规则执行完立刻判定会漏；但只有模板真的用过反连才等，避免拖慢普通模板。
	r.finalizeOOB(ctx)
	out.Evidences = selectEvidences(r.evidences, out.Rule)
	return res
}

// programCache 表达式编译缓存（模板数量有限，缓存可避免每条目标重复编译）
type programCacheEntry struct {
	prog *expr.Program
	err  error
}

// maxProgramCache 缓存上限。
//
// key 是「渲染后」的表达式：模板里写 {{host}} 时，每个目标都会产生一个新 key，
// 无上限缓存在大网段扫描下会让内存单调增长。这里用环形淘汰把上界固定住。
const maxProgramCache = 4096

type programCacheT struct {
	mu   sync.Mutex
	m    map[string]programCacheEntry
	keys []string // 淘汰顺序（环形），长度不超过 maxProgramCache
	next int
}

var programCache = &programCacheT{m: make(map[string]programCacheEntry, 256)}

func (c *programCacheT) get(src string) (programCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.m[src]
	return ent, ok
}

func (c *programCacheT) put(src string, ent programCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.m[src]; exists {
		c.m[src] = ent
		return
	}
	if len(c.keys) < maxProgramCache {
		c.keys = append(c.keys, src)
	} else {
		delete(c.m, c.keys[c.next])
		c.keys[c.next] = src
		c.next = (c.next + 1) % maxProgramCache
	}
	c.m[src] = ent
}

func (c *programCacheT) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

func getProgram(src string) (*expr.Program, error) {
	if ent, ok := programCache.get(src); ok {
		return ent.prog, ent.err
	}
	prog, err := expr.Compile(src)
	programCache.put(src, programCacheEntry{prog: prog, err: err})
	return prog, err
}

// runner 单次 (PoC × 目标) 的执行上下文
type runner struct {
	eng    *Engine
	poc    *poc.Poc
	target Target
	out    *Outcome

	ctx      context.Context
	vars     map[string]any
	lastResp map[string]any
	lastReq  map[string]any
	ruleHits map[string]bool
	// trustedHits 本次执行中拿到可信证据的规则数（非 404、显式接受 404、OOB）。
	trustedHits int
	// neutralHits / neutralRules 记录只在 404 上靠常量 true 过关的前置门：
	// 它们可以继续参与 && 链，但不能单独把整条模板抬成命中。
	neutralHits  int
	neutralRules map[string]bool
	// evidences 只保留最近几条，避免内存膨胀
	evidences []Evidence

	// 反连状态：token 每次执行唯一；used 表示模板真的渲染过反连地址或调用过
	// oobCheck；hit 表示已经拿到命中（拿到后不再重复等待）。
	oobToken string
	oobUsed  bool
	oobHit   bool
	// oobHitRule 记录是哪条规则等到的回连；只有它才能凭 OOB 证据在 404 上命中。
	currentRule string
	oobHitRule  string
}

func (r *runner) debug(format string, args ...any) {
	if r.eng.opt.Debugf != nil {
		r.eng.opt.Debugf(format, args...)
	}
}

func (r *runner) addErr(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if len(r.out.Errors) < 8 {
		r.out.Errors = append(r.out.Errors, msg)
	}
	r.debug("PoC %s: %s", r.poc.ID, msg)
}

func (r *runner) init() {
	base := r.target.String()
	r.vars = map[string]any{
		"target":        base,
		"fulltarget":    base,
		"host":          r.target.Host,
		"hostname":      r.target.Host,
		"Host":          netx.JoinTarget(r.target.Host, r.target.Port),
		"Port":          int64(r.target.Port),
		"scheme":        r.target.Scheme,
		"randstr":       randomStr(8),
		"randbody":      randomStr(10),
		"rboundary":     "----lscan" + randomStr(10),
		"rfilename":     randomStr(6),
		"response_text": "",
	}
	// 初始 request.url 指向目标本身：模板里的 request.url.host / domain / port
	// 在发第一个请求之前就应该可用（与 xray v2 同语义）。
	r.vars["request"] = requestMap(&netx.RequestSpec{URL: base, Method: "GET"}, nil)
	r.vars["response"] = responseMap(nil)
	r.ruleHits = map[string]bool{}
	r.neutralRules = map[string]bool{}

	// 反连变量要在 set 之前注入：模板的 set 里也可能直接拼 {{oob.URL}}
	r.initOOB()

	// set：按书写顺序求值，后面的变量可引用前面的结果
	for _, sv := range r.poc.Set {
		r.vars[sv.Key] = r.evalValue(sv.Value)
	}
	// payloads：与 set 同样入变量表（xray 的 payloads 语义是一次性变量）
	for _, sv := range r.poc.Payloads {
		r.vars[sv.Key] = r.evalValue(sv.Value)
	}
}

// evalValue 把 set/payloads/brute 里的“值”转成变量值。
// 字符串先尝试当表达式求值（randomLowercase(6)），失败则按字面量处理。
// initOOB 注入反连变量与 oobCheck 函数。
//
// 变量形状对齐 xray v2 的约定：oob.URL / oob.Host / oob.DNS / oob.ProtocolHTTP /
// oob.ProtocolDNS。表达式引擎的 call() 支持从 vars 里取函数值，所以 oobCheck
// 直接作为一个 func(...any)(any,error) 注入即可，不需要改 pkg/expr。
func (r *runner) initOOB() {
	o := r.eng.opt.OOB
	if o == nil {
		// 未启用反连时也给一份空命名空间：模板若因为 AllowOOB 误开而进来，
		// 渲染出空地址、oobCheck 恒 false，而不是让表达式报“未知变量 oob”
		// 把每条目标都刷成错误日志。这类模板本应在加载阶段被跳过。
		r.vars["oob"] = map[string]any{
			"URL":          "",
			"Host":         "",
			"HTTP":         "",
			"DNS":          "",
			"ProtocolHTTP": "http",
			"ProtocolDNS":  "dns",
		}
		r.vars["oobCheck"] = func(args ...any) (any, error) { return false, nil }
		return
	}
	token := o.Token()
	r.oobToken = token
	// oob.DNS 的语义：配了 -oob-dns-suffix 时渲染成「token.后缀」这种真域名
	// （自建权威 DNS 收集器才收得到）；没配则退回 host 形式，此时语料里
	// 只用 DNS 的模板已在加载阶段被跳过（见 poc.LoadOptions.AllowDNSOOB）。
	dnsValue := o.Host(token)
	if suffix := strings.Trim(strings.TrimSpace(r.eng.opt.OOBDNSSuffix), "."); suffix != "" {
		dnsValue = token + "." + suffix
	}
	r.vars["oob"] = map[string]any{
		"URL":  o.URL(token),
		"Host": o.Host(token),
		// oob.HTTP 是 xray 语料里对完整 HTTP 反连地址的写法（语料内 46 条），
		// 与 oob.URL 等价。早先漏了这个键，占位符会被原样发出去。
		"HTTP":         o.URL(token),
		"DNS":          dnsValue,
		"ProtocolHTTP": "http",
		"ProtocolDNS":  "dns",
	}
	r.vars["oobCheck"] = func(args ...any) (any, error) { return r.oobCheck(args) }
}

// oobCheck 实现 xray 风格的 oobCheck(protocol, seconds)：无命中 false，命中 true。
//
// 不按第一个参数过滤协议：本地 mock 只产生 http 命中，如果严格按 dns 过滤，
// 所有 oobCheck(oob.ProtocolDNS, N) 的模板在离线环境里永远不可能命中。
// 协议参数仍然会被解析并记进 debug 日志，便于排查模板写错的情况。
func (r *runner) oobCheck(args []any) (any, error) {
	o := r.eng.opt.OOB
	if o == nil || r.oobToken == "" {
		return false, nil
	}
	r.oobUsed = true

	proto := "http"
	if len(args) > 0 {
		if s := strings.TrimSpace(expr.ToString(args[0])); s != "" {
			proto = strings.ToLower(s)
		}
	}
	wait := 3
	if len(args) > 1 {
		if n, err := strconv.Atoi(strings.TrimSpace(expr.ToString(args[1]))); err == nil {
			wait = n
		}
	}
	if wait < 0 {
		wait = 0
	}
	if wait > 30 {
		wait = 30 // 单次判定最多等 30s，避免模板写错把整条扫描拖死
	}
	r.debug("PoC %s: oobCheck(protocol=%s, wait=%ds)", r.poc.ID, proto, wait)

	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	// 外层 ctx 多给 1s：Wait 自己按 deadline 收尾，这里只兜底防挂死
	wctx, cancel := context.WithTimeout(ctx, time.Duration(wait)*time.Second+time.Second)
	defer cancel()
	hits := o.Wait(wctx, r.oobToken, time.Duration(wait)*time.Second)
	if len(hits) == 0 {
		return false, nil
	}
	r.oobHit = true
	r.oobHitRule = r.currentRule
	r.addOOBEvidence(hits[0])
	return true, nil
}

// finalizeOOB 滞后校验：模板渲染过反连地址、但跑到结束都没命中时再等一次。
//
// 为什么不能只靠 oobCheck：很多模板把反连地址塞进请求体（Log4j2 的 JNDI、
// SSRF 的 url 参数），命中发生在目标异步回连时，请求返回时后台可能还没访问；
// 跑完统一再等 OOBWait，比重试请求便宜得多。
func (r *runner) finalizeOOB(ctx context.Context) {
	o := r.eng.opt.OOB
	if o == nil || r.oobToken == "" || !r.oobUsed || r.oobHit || r.out.Hit {
		return
	}
	wait := r.eng.opt.OOBWait
	if wait <= 0 {
		return
	}
	hits := o.Wait(ctx, r.oobToken, wait)
	if len(hits) == 0 {
		return
	}
	r.oobHit = true
	r.out.Hit = true
	r.addOOBEvidence(hits[0])
	r.debug("PoC %s: 滞后校验命中反连 %s %s %s", r.poc.ID, hits[0].Remote, hits[0].Method, hits[0].Path)
}

// addOOBEvidence 记录反连证据。放在最前面：Outcome 只保留最近 5 条证据，
// 反连命中是最有说服力的那条，不能被后面的响应证据挤掉。
func (r *runner) addOOBEvidence(h oob.Hit) {
	text := fmt.Sprintf("oob hit: %s %s %s %s", h.Remote, h.Method, h.Path, h.At.Format(time.RFC3339))
	for _, old := range r.evidences {
		if old.Response == text {
			return
		}
	}
	ev := Evidence{
		Rule:     "oob",
		Request:  fmt.Sprintf("oob://%s/%s", h.Protocol, r.oobToken),
		Response: text,
	}
	r.evidences = append([]Evidence{ev}, r.evidences...)
}

func (r *runner) evalValue(v any) any {
	switch x := v.(type) {
	case string:
		if x == "" {
			return ""
		}
		rendered := r.render(x)
		if prog, err := getProgram(rendered); err == nil {
			if val, err2 := prog.Eval(r.vars); err2 == nil {
				return val
			}
		}
		return rendered
	case []any:
		out := make([]any, 0, len(x))
		for _, it := range x {
			out = append(out, r.evalValue(it))
		}
		return out
	default:
		return v
	}
}

var placeholderRe = regexp.MustCompile(`\{\{(.+?)\}\}`)

// render 渲染 {{...}}：先按变量名精确查表，再尝试当表达式求值；都失败则原样保留。
func (r *runner) render(s string) string {
	if !strings.Contains(s, "{{") {
		return s
	}
	return placeholderRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := strings.TrimSpace(m[2 : len(m)-2])
		if inner == "" {
			return m
		}
		// 渲染出反连地址 = 这条模板确实用了 OOB，滞后校验据此决定是否要等
		if r.oobToken != "" && strings.HasPrefix(strings.ToLower(inner), "oob.") {
			r.oobUsed = true
		}
		if v, ok := r.vars[inner]; ok {
			switch f := v.(type) {
			case func() bool:
				return strconv.FormatBool(f())
			default:
				return expr.ToString(v)
			}
		}
		prog, err := getProgram(inner)
		if err != nil {
			return m
		}
		v, err := prog.Eval(r.vars)
		if err != nil {
			return m
		}
		return expr.ToString(v)
	})
}

func (r *runner) run(ctx context.Context) *Outcome {
	// 纯 && / 纯 || 的模板级表达式可以短路，省掉后续请求。
	//
	// 但"纯"必须按语法结构判断，不能看子串：早先用 strings.Contains 判，
	// 只要表达式文本里出现 "||"（哪怕只写在正则/字符串字面量里，
	// 如 response.body.bcontains(b"a||b")）就被当成 first_match，
	// 于是第一条规则一旦 matched 就直接判命中，表达式根本不求值——
	// 任意 200 页面都会报 high。现在只对 "r0() || r1()" 这种纯规则链短路，
	// 其它一律完整求值。
	mode := shortCircuitMode(r.poc.Expression)

	for _, rule := range r.poc.Rules {
		if ctx.Err() != nil {
			r.addErr("上下文取消: %v", ctx.Err())
			return r.out
		}
		if rule.BeforeSleep > 0 {
			time.Sleep(time.Duration(minInt(rule.BeforeSleep, 10)) * time.Second)
		}
		matched := r.runRule(ctx, rule)
		r.ruleHits[rule.Key] = matched
		// 规则函数：r0() -> 该规则是否命中（只读）
		hit := matched
		r.vars[rule.Key] = func() bool { return hit }

		if matched {
			r.out.Rule = rule.Key
		}
		if rule.StopIfMismatch && !matched {
			r.out.Hit = false
			return r.out
		}
		if rule.StopIfMatch && matched {
			// stop_if_match 只表示"不再跑后续规则"，不等价于"整条模板命中"：
			// 模板级 expression 仍是唯一的判定口径。早先这里直接 return Hit=true，
			// 让 expression 里对前置规则（如 r0() 的存在性确认）的引用彻底失效，
			// 结果就是 shiro-key 这类"先确认是不是 Shiro、再爆破 key"的模板
			// 在任意 200 站点上误报。
			break
		}
		if mode == "first_mismatch" && !matched {
			r.out.Hit = false
			return r.out
		}
		if mode == "first_match" && matched {
			// 只有拿到可信证据才提前定值为命中。若当前只是 404 上的常量 true
			// 前置门（neutral），继续跑后面的规则，最后仍由模板级表达式定值。
			if r.trustedHits > 0 {
				r.applyExtractors(r.poc.Extractors)
				r.out.Hit = true
				return r.out
			}
		}
	}

	// 模板级提取器在最终表达式之前执行，表达式里可以引用提取结果
	r.applyExtractors(r.poc.Extractors)
	if strings.TrimSpace(r.poc.Expression) == "" {
		r.out.Hit = len(r.ruleHits) > 0 && anyTrue(r.ruleHits)
		r.guardFinalHit()
		return r.out
	}
	prog, err := getProgram(r.poc.Expression)
	if err != nil {
		r.addErr("模板表达式编译失败: %v", err)
		return r.out
	}
	v, err := prog.Eval(r.vars)
	if err != nil {
		r.addErr("模板表达式求值失败: %v", err)
		return r.out
	}
	b, ok := v.(bool)
	if !ok {
		r.addErr("模板表达式结果不是 bool: %s", expr.TypeName(v))
		return r.out
	}
	r.out.Hit = b
	r.guardFinalHit()
	return r.out
}

// addEvidence 记录命中证据（同一请求只记一次）
func (r *runner) addEvidence(rule string) {
	ev := r.snapshotEvidence(rule)
	if ev == nil {
		return
	}
	for _, old := range r.evidences {
		if old.Request == ev.Request && old.Response == ev.Response {
			return
		}
	}
	r.evidences = append(r.evidences, *ev)
}

func anyTrue(m map[string]bool) bool {
	for _, v := range m {
		if v {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// runRule 执行单条规则；brute 存在时按组合逐个尝试。
//
// 返回的是“有效命中”：404 上的纯正文匹配不算命中；非 404、显式接受 404
// 或 OOB 回连才计入 trustedHits，常量 true 在 404 上只作为中性前置门。
func (r *runner) runRule(ctx context.Context, rule poc.Rule) bool {
	r.currentRule = rule.Key
	base := cloneRequest(rule.Request)
	combos := r.bruteCombos(rule.Brute)
	if len(combos) == 0 {
		req := r.prepareRequest(base)
		r.out.Requests++
		if !r.send(ctx, req) {
			return false
		}
		if !r.evalRule(rule) {
			return false
		}
		switch r.classifyRuleHit(rule) {
		case hitTrusted:
			r.trustedHits++
			r.applyRuleEffects(rule)
			r.addEvidence(rule.Key)
			return true
		case hitNeutral:
			r.neutralHits++
			r.neutralRules[rule.Key] = true
			r.applyRuleEffects(rule)
			return true
		default:
			r.debug("PoC %s 规则 %s: 404 响应上的命中缺少状态码约束或带外证据，已忽略", r.poc.ID, rule.Key)
			return false
		}
	}

	maxReq := r.eng.opt.BruteMaxRequests
	sent := 0
	matched := false
	trusted := false
	neutral := false
	var winner bool
	var winnerEv *Evidence
	winnerTrusted := false
	for _, combo := range combos {
		if ctx.Err() != nil {
			break
		}
		if maxReq > 0 && sent >= maxReq {
			r.debug("PoC %s 规则 %s 触发爆破上限 %d", r.poc.ID, rule.Key, maxReq)
			break
		}
		for k, v := range combo {
			r.vars[k] = v
		}
		req := r.prepareRequest(base)
		if !r.send(ctx, req) {
			sent++
			continue
		}
		sent++
		if r.evalRule(rule) {
			kind := r.classifyRuleHit(rule)
			if kind == hitNone {
				r.debug("PoC %s 规则 %s: 404 响应上的命中缺少状态码约束或带外证据，已忽略", r.poc.ID, rule.Key)
				continue
			}
			r.applyRuleEffects(rule)
			matched = true
			if kind == hitTrusted {
				trusted = true
			} else {
				neutral = true
			}
			ev := r.snapshotEvidence(rule.Key)
			switch rule.Brute.Commit {
			case "last":
				// 同一规则里可能先命中 404 上的常量门、后命中可信响应；
				// 报告证据优先保留可信的那次。
				if kind == hitTrusted || winnerEv == nil {
					winnerEv = ev
					winnerTrusted = kind == hitTrusted
				}
			case "none":
				for k := range combo {
					delete(r.vars, k)
				}
			default: // winner / first
				if !winner {
					winnerEv = ev
					winnerTrusted = kind == hitTrusted
					winner = true
				} else if kind == hitTrusted && !winnerTrusted {
					winnerEv = ev
					winnerTrusted = true
				}
			}
			if !rule.Brute.Continue {
				break
			}
		}
	}
	if matched {
		if trusted {
			r.trustedHits++
		} else if neutral {
			r.neutralHits++
			r.neutralRules[rule.Key] = true
		}
	}
	// 常量 true 在 404 上只是前置门，不作为命中证据写进报告。
	if matched && trusted && winnerEv != nil && winnerTrusted {
		r.evidences = append(r.evidences, *winnerEv)
	}
	r.out.Requests += sent
	return matched
}

// prepareRequest 渲染一条规则的请求字段（深拷贝后再改，避免污染模板）
func (r *runner) prepareRequest(req poc.Request) poc.Request {
	// Headers/Steps 是切片：按值传参只复制了 slice header，直接写 []i 会改到
	// 调用方 base 的底层数组。brute 循环每轮都拿同一个 base 调这里，第二轮起
	// 拿到的就是第一轮渲染后的字面量（{{token}} 已经变成 alice 的 token）。
	// 这里先拷一层，保证「每轮从模板原文重新渲染」。
	if len(req.Headers) > 0 {
		req.Headers = append([]poc.Header(nil), req.Headers...)
	}
	if len(req.Steps) > 0 {
		steps := make([]poc.Step, len(req.Steps))
		for i, s := range req.Steps {
			if s.Write != nil {
				w := *s.Write
				steps[i].Write = &w
			}
			if s.Read != nil {
				rd := *s.Read
				steps[i].Read = &rd
			}
		}
		req.Steps = steps
	}
	req.Path = r.render(req.Path)
	req.Host = r.render(req.Host)
	req.Body = r.render(req.Body)
	req.Raw = r.render(req.Raw)
	req.Data = r.render(req.Data)
	for i := range req.Headers {
		req.Headers[i].Value = r.render(req.Headers[i].Value)
	}
	for i := range req.Steps {
		if req.Steps[i].Write != nil {
			req.Steps[i].Write.Data = r.render(req.Steps[i].Write.Data)
		}
	}
	return req
}

func cloneRequest(in poc.Request) poc.Request {
	out := in
	out.Headers = append([]poc.Header(nil), in.Headers...)
	out.Steps = make([]poc.Step, len(in.Steps))
	for i, s := range in.Steps {
		step := poc.Step{}
		if s.Write != nil {
			w := *s.Write
			step.Write = &w
		}
		if s.Read != nil {
			rd := *s.Read
			step.Read = &rd
		}
		out.Steps[i] = step
	}
	return out
}

// evalRule 只做原始布尔求值：expressions 为 OR 语义，否则看 expression。
// 是否算有效命中（404 证据分级）由 classifyRuleHit 决定，写变量/提取字段
// 由 applyRuleEffects 在确认有效后执行，避免 404 的正文匹配产生副作用。
func (r *runner) evalRule(rule poc.Rule) bool {
	if len(rule.Expressions) > 0 {
		for _, src := range rule.Expressions {
			if strings.TrimSpace(src) == "" {
				continue
			}
			prog, err := getProgram(src)
			if err != nil {
				r.addErr("规则 %s 表达式编译失败: %v", rule.Key, err)
				continue
			}
			v, err := prog.Eval(r.vars)
			if err != nil {
				r.addErr("规则 %s 表达式求值失败: %v", rule.Key, err)
				continue
			}
			if b, ok := v.(bool); ok && b {
				return true
			}
		}
		return false
	}
	src := strings.TrimSpace(rule.Expression)
	if src == "" {
		// 没有表达式但用 stop_if_match 的模板：请求成功即视为命中（指纹类写法）
		if rule.StopIfMatch && r.lastResp != nil {
			return true
		}
		return false
	}
	prog, err := getProgram(src)
	if err != nil {
		r.addErr("规则 %s 表达式编译失败: %v", rule.Key, err)
		return false
	}
	v, err := prog.Eval(r.vars)
	if err != nil {
		r.addErr("规则 %s 表达式求值失败: %v", rule.Key, err)
		return false
	}
	b, ok := v.(bool)
	if !ok {
		r.addErr("规则 %s 表达式结果不是 bool: %s", rule.Key, expr.TypeName(v))
		return false
	}
	return b
}

// applyOutputs 旧式 output：只写变量表，不进报告。
func (r *runner) applyOutputs(list []poc.Extractor) {
	for _, e := range list {
		if v, ok := r.extractOne(e); ok {
			r.vars[e.Name] = v
		}
	}
}

// applyExtractors 新式 extractors：写变量表 + 结果提取字段。
func (r *runner) applyExtractors(list []poc.Extractor) {
	for _, e := range list {
		if e.Name == "" {
			continue
		}
		v, ok := r.extractOne(e)
		if !ok {
			continue
		}
		r.vars[e.Name] = v
		if len(r.out.Extracted) < 32 {
			r.out.Extracted[e.Name] = stringifyExtract(v)
		}
	}
}

func stringifyExtract(v any) string {
	switch x := v.(type) {
	case []any:
		parts := make([]string, 0, len(x))
		for _, it := range x {
			parts = append(parts, expr.ToString(it))
		}
		return strings.Join(parts, ",")
	case map[string]any:
		var b strings.Builder
		for k, val := range x {
			if b.Len() > 0 {
				b.WriteString(",")
			}
			b.WriteString(k)
			b.WriteString("=")
			b.WriteString(expr.ToString(val))
		}
		return b.String()
	default:
		return expr.ToString(v)
	}
}

func randomStr(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rand.Intn(len(alphabet))]
	}
	return string(b)
}
