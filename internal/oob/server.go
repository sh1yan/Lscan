// Package oob 提供离线可用的反连（OOB）能力：一个本地 mock 收集器 + 一个跑扫描时用的客户端。
//
// 为什么自己做而不是接 ceye/dnslog：Lscan 的定位是“离线可用”的内网扫描器，
// 公网反连平台在内网/断网环境里根本不可达，导致所有盲打类漏洞（SSRF、盲 RCE、
// Log4j2、JNDI、XXE 外带…）永远无法验证。这里把反连拆成两个可独立部署的角色：
//
//	收集器（Server）：-oob-listen 在本机起，或在内网任意一台可控主机上起；
//	客户端（Client）：-oob-server 指向收集器，模板渲染 {{oob.URL}} / oobCheck()。
//
// 两者之间只有一条极简 HTTP 契约（见 docs/OOB.md），所以自建 DNS 权威收集器
// 只要实现同样的 /_oob/api/hits，就能无缝替换本地 mock。
//
// 安全边界：收集器只记录“谁在什么时间访问了哪条带 token 的路径”，从不执行、
// 解析或回连载荷内容；命中按 token 分桶并带 TTL/条数上限，避免长时间扫描吃内存。
package oob

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// 默认参数：一次扫描通常几分钟到几小时，30 分钟 TTL + 每 token 200 条足够
// 覆盖单条模板的滞后校验窗口，又不会在长跑时无限增长。
const (
	DefaultTTL         = 30 * time.Minute
	DefaultMaxPerToken = 200
	DefaultMaxTotal    = 10000

	// apiPrefix 管理接口前缀。命中路径可以是任意值，所以管理接口必须有一个
	// 足够“不像攻击载荷”的保留前缀，且优先级高于 token 解析。
	apiPrefix = "/_oob/"
)

// Hit 一次反连命中。
//
// 字段命名与 hit API 的 JSON 完全一致：收集器、客户端、将来的自建收集器
// 共用同一份形状，避免三方各写一套序列化。
type Hit struct {
	Protocol  string    `json:"protocol"`   // http / dns（本地 mock 只产生 http）
	Remote    string    `json:"remote"`     // 来源地址 host:port
	Method    string    `json:"method"`     // HTTP 方法；dns 场景可为空
	Path      string    `json:"path"`       // 含 query 的请求路径
	UserAgent string    `json:"user_agent"` // UA（便于区分是浏览器手工验证还是模板触发）
	At        time.Time `json:"at"`         // RFC3339
}

// ServerOptions 收集器参数，零值回落到默认值。
type ServerOptions struct {
	// Listen 监听地址，如 0.0.0.0:9999
	Listen string
	// TTL 命中保留时长（默认 30 分钟）
	TTL time.Duration
	// MaxPerToken 单个 token 的命中条数上限（默认 200）
	MaxPerToken int
	// MaxTotal 全局命中条数上限（默认 10000）
	MaxTotal int
}

// Server 本地 mock 反连收集器：内存存储 + 固定 TTL + 两级条数上限。
// 所有导出方法都可并发调用。
type Server struct {
	listen      string
	ttl         time.Duration
	maxPerToken int
	maxTotal    int

	mu    sync.Mutex
	hits  map[string][]Hit
	order []string // token 首次出现的顺序，仅用于全局上限的 FIFO 淘汰
	total int

	// now 可在测试里替换，便于验证 TTL 而不真的 sleep
	now func() time.Time
}

// NewServer 构造收集器；参数零值使用默认值。
func NewServer(opt ServerOptions) *Server {
	s := &Server{
		listen:      strings.TrimSpace(opt.Listen),
		ttl:         opt.TTL,
		maxPerToken: opt.MaxPerToken,
		maxTotal:    opt.MaxTotal,
		hits:        make(map[string][]Hit),
		now:         time.Now,
	}
	if s.ttl <= 0 {
		s.ttl = DefaultTTL
	}
	if s.maxPerToken <= 0 {
		s.maxPerToken = DefaultMaxPerToken
	}
	if s.maxTotal <= 0 {
		s.maxTotal = DefaultMaxTotal
	}
	return s
}

// Listen 绑定监听地址。单独暴露是为了让调用方（engine.New）能同步拿到端口占用
// 这类错误并中止启动，而不是在 goroutine 里 panic 或静默失败。
func (s *Server) Listen() (net.Listener, error) {
	addr := s.listen
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("反连服务监听失败 %s: %w", addr, err)
	}
	return ln, nil
}

// Serve 绑定 s.listen 并阻塞运行，ctx 结束时优雅退出（等待存量请求收尾）。
func (s *Server) Serve(ctx context.Context, logf func(format string, args ...any)) error {
	ln, err := s.Listen()
	if err != nil {
		return err
	}
	return s.ServeListener(ctx, ln, logf)
}

// ServeListener 在已绑定的 listener 上运行，便于调用方先同步 Listen 再异步 Serve。
func (s *Server) ServeListener(ctx context.Context, ln net.Listener, logf func(format string, args ...any)) error {
	srv := &http.Server{Handler: s.Handler()}
	if logf != nil {
		logf("mock 反连服务已启动：http://%s（命中接口 %sapi/hits）", ln.Addr().String(), apiPrefix)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case <-ctx.Done():
		// 扫描结束时不要让残留连接拖住进程；3s 足够本地流量收尾。
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		<-errc
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("反连服务异常退出: %w", err)
	}
}

// Handler 返回收集器的完整路由：/_oob/* 是管理接口，其余路径一律视为命中。
//
// 不用 http.ServeMux 的正则/前缀匹配，是因为命中路径必须“任意”：
// 攻击载荷可能带 /a/b/c?x=1、/favicon.ico、甚至畸形路径，固定路由会漏记。
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 先 purge 再处理：把过期数据清掉，命中/查询看到的都是一致快照。
		s.purge()
		if strings.HasPrefix(r.URL.Path, apiPrefix) {
			s.handleAPI(w, r)
			return
		}
		s.handleHit(w, r)
	})
}

func (s *Server) handleHit(w http.ResponseWriter, r *http.Request) {
	token := firstSegment(r.URL.Path)
	if token != "" {
		// RemoteAddr 已经足够定位来源；这里不再反查 X-Forwarded-For，
		// 因为反连平台的语义就是“TCP 层谁连过来的”，转发头可以被任意伪造。
		hit := Hit{
			Protocol:  "http",
			Remote:    r.RemoteAddr,
			Method:    r.Method,
			Path:      r.URL.RequestURI(),
			UserAgent: r.UserAgent(),
			At:        s.now().UTC(),
		}
		s.record(token, hit)
	}
	// 固定一句纯文本：载荷只负责“打到这里”，响应内容不影响判定。
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	switch strings.TrimPrefix(r.URL.Path, apiPrefix) {
	case "api/health":
		s.writeJSON(w, http.StatusOK, s.health())
	case "api/hits":
		token := strings.TrimSpace(r.URL.Query().Get("token"))
		s.writeJSON(w, http.StatusOK, s.hitsResponse(token))
	default:
		s.writeJSON(w, http.StatusNotFound, map[string]string{"error": "未知管理接口"})
	}
}

type healthPayload struct {
	Status  string `json:"status"`
	Tokens  int    `json:"tokens"`
	Hits    int    `json:"hits"`
	TTLSecs int    `json:"ttl_seconds"`
}

func (s *Server) health() healthPayload {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
	return healthPayload{
		Status:  "ok",
		Tokens:  len(s.hits),
		Hits:    s.total,
		TTLSecs: int(s.ttl / time.Second),
	}
}

type hitsPayload struct {
	Token string `json:"token"`
	Hits  []Hit  `json:"hits"`
}

func (s *Server) hitsResponse(token string) hitsPayload {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
	if token != "" {
		return hitsPayload{Token: token, Hits: cloneHits(s.hits[token])}
	}
	// token 为空时返回全量（调试用），按 token 出现顺序拼接，便于人工核对。
	var all []Hit
	for _, tk := range s.order {
		all = append(all, s.hits[tk]...)
	}
	return hitsPayload{Token: "", Hits: all}
}

func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// record 写入一条命中并执行三级约束：token 内上限、全局上限、TTL（由 purge 负责）。
func (s *Server) record(token string, hit Hit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())

	hs, existed := s.hits[token]
	hs = append(hs, hit)
	if drop := len(hs) - s.maxPerToken; drop > 0 {
		// 丢弃最旧的若干条；切片是追加序，天然按时间有序。
		// total 必须同步扣减，否则 health 报的命中数会越跑越虚。
		hs = append([]Hit(nil), hs[drop:]...)
		s.total -= drop
	}
	s.hits[token] = hs
	if !existed {
		s.order = append(s.order, token)
	}
	s.total++

	// 全局上限：按 token 出现顺序淘汰最旧命中。token 数本身受 maxTotal 约束
	// （每个 token 至少 1 条命中），所以 order 不会无限增长。
	for s.total > s.maxTotal && len(s.order) > 0 {
		head := s.order[0]
		hs := s.hits[head]
		if len(hs) == 0 {
			delete(s.hits, head)
			s.order = s.order[1:]
			continue
		}
		hs = hs[1:]
		s.total--
		if len(hs) == 0 {
			delete(s.hits, head)
			s.order = s.order[1:]
			continue
		}
		s.hits[head] = hs
	}
}

// purge 清理过期命中
func (s *Server) purge() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
}

func (s *Server) purgeLocked(now time.Time) {
	cut := now.Add(-s.ttl)
	kept := s.order[:0]
	total := 0
	for _, token := range s.order {
		hs := s.hits[token]
		i := 0
		for i < len(hs) && hs[i].At.Before(cut) {
			i++
		}
		if i > 0 {
			hs = append([]Hit(nil), hs[i:]...)
		}
		if len(hs) == 0 {
			delete(s.hits, token)
			continue
		}
		s.hits[token] = hs
		kept = append(kept, token)
		total += len(hs)
	}
	s.order = kept
	s.total = total
}

// Hits 返回某个 token 的命中快照（副本），测试与程序内查询用。
func (s *Server) Hits(token string) []Hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
	return cloneHits(s.hits[token])
}

// Tokens 返回当前有命中的 token 列表（按出现顺序）。
func (s *Server) Tokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(s.now())
	out := make([]string, len(s.order))
	copy(out, s.order)
	return out
}

func cloneHits(in []Hit) []Hit {
	if len(in) == 0 {
		return []Hit{}
	}
	out := make([]Hit, len(in))
	copy(out, in)
	return out
}

func firstSegment(p string) string {
	p = strings.TrimPrefix(p, "/")
	if i := strings.IndexByte(p, '/'); i >= 0 {
		p = p[:i]
	}
	return strings.TrimSpace(p)
}
