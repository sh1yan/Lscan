// Package console 是 Lscan 的本地 Web 控制台。
//
// 一个二进制、一个端口、无外部依赖：在浏览器里建扫描任务、看实时进度与命中，
// 结果直接记进本地 SQLite 台账。
//
// 设计取向：
//   - 只有一套界面。`-web` 打开的就是它，视觉沿用深色扫描控制台
//     （左侧分区导航 + 顶部实例条 + 卡片式指标 + 表格），但页面与功能全部对应
//     Lscan 自己的能力：扫描任务、命中报告、漏洞台账、漏洞库（PoC）、设置。
//     不存在"两套界面"两个入口，也不存在假接口。
//   - 前端零构建：ui/ 下一个 index.html + app.css + app.js，全部 embed 进二进制，
//     不引用 CDN、不引框架，断网可用。
//   - 任务执行进程内：直接调 internal/engine，和命令行同一条代码路径；控制台只是
//     把表单拼成 CLI argv，因此两边行为一致。
//   - 鉴权用 -web-pass：登录换 HttpOnly Cookie（同源页面用），同时返回 Bearer
//     token（脚本/API 客户端用）。密码派生会话密钥，固定密码时重启不掉登录。
//
// 路由一览：
//
//	GET  /                              控制台页面（单页，前端 hash 路由）
//	GET  /app.css /app.js /favicon.svg  内置静态资源
//	GET  /console                       旧地址，302 到 /
//	POST /api/login                     密码换会话
//	POST /api/logout                    退出登录
//	GET  /api/me                        当前实例信息（版本/台账/并发/运行中）
//	GET  /api/health                    健康检查（免登录）
//	GET  /api/overview                  概览（统计 + 资产概览 + 最近任务 + 最近命中）
//	GET  /api/tasks                     任务列表（?project= 按项目过滤，-1 = 未分组）
//	POST /api/tasks                     新建扫描任务（异步执行，可带 project_id）
//	GET  /api/tasks/{id}                任务详情（进度 + 日志 + 命中 + 本次资产）
//	DELETE /api/tasks/{id}              删除任务（先停再收尾，清出现记录与资产记录）
//	POST /api/tasks/{id}/stop           停止任务
//	POST /api/tasks/{id}/project        把任务改挂到别的项目
//	GET  /api/tasks/{id}/report.html    该任务的单文件 HTML 报告
//	GET  /api/tasks/{id}/results.jsonl  该任务的 JSONL 结果
//	GET  /api/assets                    资产发现（开放端口清单，可过滤/分页/排序）
//	GET  /api/assets/export.csv         资产导出 CSV
//	GET  /api/projects                  项目列表（带任务数/台账数/最近扫描）
//	POST /api/projects                  新建项目
//	GET  /api/projects/{id}             项目详情 + 该项目任务
//	POST /api/projects/{id}             改名/改备注/改默认目标
//	DELETE /api/projects/{id}           删项目（任务退回未分组）
//	GET  /api/schedules                 计划扫描列表
//	POST /api/schedules                 新建计划（项目 + 参数 + 间隔）
//	DELETE /api/schedules/{id}          删除计划
//	POST /api/schedules/{id}/toggle     启停计划
//	POST /api/schedules/{id}/run        立即执行一次
//	GET  /api/occurrences               命中报告（每条命中一条，可按任务/级别过滤）
//	GET  /api/occurrences/{id}          单条命中的请求/响应证据
//	GET  /api/findings                  台账列表（状态/级别/关键字过滤 + 分页）
//	GET  /api/findings/export.csv       台账导出 CSV
//	GET  /api/findings/{id}             台账详情（含出现记录与证据）
//	POST /api/findings/{id}/status      更新台账状态与备注
//	GET  /api/pocs                      漏洞库（本地 PoC 清单）
//	GET  /api/pocs/stats                漏洞库统计
//	GET  /api/pocs/{id}                 PoC 详情（含 YAML 原文）
package console

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"Lscan/internal/ledger"
	"Lscan/internal/logging"
)

//go:embed all:ui
var uiFS embed.FS

// Options 控制台启动参数
type Options struct {
	// Ledger 台账（必填，控制台的一切读写都走它）
	Ledger *ledger.DB
	// Addr 监听地址，默认 127.0.0.1:8899
	Addr string
	// Log 控制台自身的日志（启动信息、任务异常）
	Log *logging.Logger
	// Password 控制台访问密码（空 = 随机生成并在启动时打印）
	Password string
	// PocDir PoC 模板目录（漏洞库页读它），默认 ./pocs
	PocDir string
	// BaseURL 对外地址（实例信息里展示），空则按监听地址推断
	BaseURL string
}

// Server Web 控制台
type Server struct {
	led   *ledger.DB
	addr  string
	log   *logging.Logger
	mgr   *Manager
	mux   *http.ServeMux
	start time.Time

	// 计划扫描调度器：控制台进程内跑，随 Serve 启动
	schedStop     chan struct{}
	schedStart    sync.Once
	schedStopOnce sync.Once
	schedMu       sync.Mutex

	pass       string
	jwtKey     []byte
	instanceID string
	baseURL    string
	// guard 登录失败限速（按来源 IP），见 loginguard.go
	guard *loginGuard

	// revoked 已登出的 token（sha256 -> 过期时间）。JWT 本身无状态，
	// 不给一个"登出即失效"的名单，用户会以为退出登录把会话收回了。
	revokedMu sync.Mutex
	revoked   map[string]int64

	pocDir   string
	pocOnce  sync.Once
	pocCache []pocItem
	pocIndex map[string]pocItem
}

// New 构造控制台
func New(opt Options) (*Server, error) {
	if opt.Ledger == nil {
		return nil, errors.New("控制台需要台账：请先 Open 一个 SQLite 文件")
	}
	if opt.Log == nil {
		opt.Log = logging.New(3, true, false)
	}
	if opt.Addr == "" {
		opt.Addr = "127.0.0.1:8899"
	}
	pass := opt.Password
	if pass == "" {
		b := make([]byte, 12)
		_, _ = rand.Read(b)
		pass = hex.EncodeToString(b)
	} else if !isLoopbackListen(opt.Addr) && !strongEnough(pass) {
		// -web-pass 允许自定义口令，-web-addr 允许对整个局域网开放；两件事同时发生时，
		// 弱口令就是唯一防线。这里直接拒绝，而不是打一条没人看的警告。
		return nil, fmt.Errorf("控制台密码太短（%d 个字符）：监听 %s 时要求至少 %d 个字符；"+
			"或改用 -web-addr 127.0.0.1 只开本机", len([]rune(pass)), opt.Addr, minConsolePassLen)
	}
	// 签名密钥由访问密码派生：固定 -web-pass 时，重启后旧会话仍有效，
	// 不会因为进程重启把已登录的浏览器踢出去。
	sum := sha256.Sum256([]byte("lscan-console-session|" + pass))
	key := sum[:]
	baseURL := opt.BaseURL
	if baseURL == "" {
		baseURL = browsableURL(opt.Addr)
	}
	s := &Server{
		led:        opt.Ledger,
		addr:       opt.Addr,
		log:        opt.Log,
		start:      time.Now(),
		pass:       pass,
		jwtKey:     key,
		instanceID: newServerID(),
		baseURL:    baseURL,
		pocDir:     opt.PocDir,
		guard:      newLoginGuard(),
		revoked:    map[string]int64{},
		pocIndex:   map[string]pocItem{},
		schedStop:  make(chan struct{}),
	}
	if s.pocDir == "" {
		s.pocDir = "pocs"
	}
	s.mgr = NewManager(opt.Ledger, opt.Log)
	s.mux = http.NewServeMux()
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	// 页面与静态资源
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.Handle("/app.css", s.staticFile("ui/app.css", "text/css; charset=utf-8"))
	s.mux.Handle("/theme.js", s.staticFile("ui/theme.js", "application/javascript; charset=utf-8"))
	s.mux.Handle("/app.js", s.staticFile("ui/app.js", "application/javascript; charset=utf-8"))
	s.mux.Handle("/favicon.svg", s.staticFile("ui/favicon.svg", "image/svg+xml"))
	s.mux.Handle("/fonts/", http.StripPrefix("/fonts/", http.FileServer(http.FS(mustSub(uiFS, "ui/fonts")))))

	// 旧的原生界面地址：合并成一套后统一回到 /
	s.mux.HandleFunc("/console", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusFound)
	})
	s.mux.HandleFunc("/console/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusFound)
	})

	// 会话
	s.mux.HandleFunc("/api/login", s.handleLogin)
	s.mux.HandleFunc("/api/logout", s.handleLogout)
	s.mux.HandleFunc("/api/me", s.handleMeta)
	s.mux.HandleFunc("/api/session", s.handleSession)
	s.mux.HandleFunc("/api/health", s.handleHealth)

	// 概览
	s.mux.HandleFunc("/api/overview", s.handleOverview)

	// 任务
	s.mux.HandleFunc("/api/tasks", s.handleTasks)
	s.mux.HandleFunc("/api/tasks/", s.handleTaskItem)

	// 项目（把任务按资产/业务线归档）
	s.mux.HandleFunc("/api/projects", s.handleProjects)
	s.mux.HandleFunc("/api/projects/", s.handleProjectItem)

	// 计划扫描（按固定节奏重扫某个项目）
	s.mux.HandleFunc("/api/schedules", s.handleSchedules)
	s.mux.HandleFunc("/api/schedules/", s.handleScheduleItem)

	// 命中报告（每条命中一条）
	s.mux.HandleFunc("/api/occurrences", s.handleOccurrences)
	s.mux.HandleFunc("/api/occurrences/", s.handleOccurrenceItem)

	// 资产发现（开放端口清单）
	s.mux.HandleFunc("/api/assets", s.handleAssets)
	s.mux.HandleFunc("/api/assets/export.csv", s.handleAssetsCSV)

	// 漏洞台账（按身份去重后的行）
	s.mux.HandleFunc("/api/findings", s.handleFindings)
	s.mux.HandleFunc("/api/findings/export.csv", s.handleFindingsCSV)
	s.mux.HandleFunc("/api/findings/", s.handleFindingItem)

	// 漏洞库
	s.mux.HandleFunc("/api/pocs", s.handlePocs)
	s.mux.HandleFunc("/api/pocs/", s.handlePocItem)

	// 没匹配上的 /api/* 明确 404 JSON，避免前端把 HTML 当 JSON 解析
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "未知接口: "+r.URL.Path)
	})
}

// ServeHTTP 让 Server 可直接当 Handler（测试里用 httptest）。
// /api/* 除登录与探活外都要求会话（Cookie 或 Bearer token）。
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.authMiddleware(s.mux).ServeHTTP(w, r)
}

// Addr 监听地址
func (s *Server) Addr() string { return s.addr }

// Serve 启动 HTTP 服务并阻塞到 ctx 结束
func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", s.addr, err)
	}
	srv := s.httpServer()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	s.log.Always("控制台已启动: http://%s  台账: %s", browsableAddr(s.addr), s.led.Path())
	s.log.Always("访问密码: %s", s.pass)
	s.log.Info("按 Ctrl+C 退出；扫描任务会随进程一起结束")
	s.startScheduler(ctx)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// httpServer 构造真正监听用的 http.Server。
//
// 四个超时一个都不能少：早先只设了 ReadHeaderTimeout，一个慢连接（声明
// Content-Length: 100 却只发 1 字节）就能把 goroutine 一直挂着——默认只绑
// 127.0.0.1 时无所谓，用 -web-addr 0.0.0.0 对外就是现成的连接耗尽入口。
// 控制台没有 SSE / 长轮询接口（日志靠普通 GET 拉取），WriteTimeout 给 60s
// 对导出几千条 CSV 也够用。
func (s *Server) httpServer() *http.Server {
	return &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// Close 停止所有任务并释放资源
func (s *Server) Close() {
	s.stopScheduler()
	s.mgr.StopAll()
}

// browsableURL 把监听地址转成浏览器可直接打开的 URL
func browsableURL(addr string) string { return "http://" + browsableAddr(addr) }

// minConsolePassLen 控制台对外开放时的最小密码长度。
const minConsolePassLen = 12

// strongEnough 判断口令是否够长（按 rune 计，中文口令同样有效）。
func strongEnough(pass string) bool {
	return len([]rune(pass)) >= minConsolePassLen
}

// isLoopbackListen 判断监听地址是否只对本机开放。
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" { // ":8899" 等于全接口监听
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// browsableAddr 把监听地址转成浏览器可直接打开的地址
func browsableAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// ---------------------------------------------------------------- 静态资源

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	// 单页应用：只有 / 和 /index.html 是页面，其它路径给 404
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	data, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "页面资源缺失", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	// 页面只加载自身资源，不连外部域名
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; connect-src 'self'")
	_, _ = w.Write(data)
}

func (s *Server) staticFile(name, contentType string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := uiFS.ReadFile(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(data)
	})
}

// mustSub 取嵌入目录的子目录（ui/fonts 目录一定存在，失败即为打包错误）
func mustSub(f fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(f, dir)
	if err != nil {
		panic("内置资源缺失: " + dir)
	}
	return sub
}

// ---------------------------------------------------------------- 通用工具

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("请求体不是合法 JSON: %w", err)
	}
	return nil
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return n
}

// severityList 把 ?severity= 解析成小写级别列表，并校验取值。
//
// 早先这里直接 splitCSV 丢给查询：写错一个字母（severity=hig）就得到空列表 +
// 200，看起来像"没有数据"。CLI 对 -pocsev 是明确报错的，两边口径要一致。
func severityList(raw string) ([]string, error) {
	parts := splitCSV(raw)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		lv := strings.ToLower(strings.TrimSpace(p))
		switch lv {
		case "critical", "high", "medium", "low", "info":
			out = append(out, lv)
		default:
			return nil, fmt.Errorf("未知级别 %q（可用 critical,high,medium,low,info）", p)
		}
	}
	return out, nil
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// csvEscape 按 RFC 4180 转义，并顺手中和 CSV 公式注入。
//
// 资产标题、页面 title、任务名这些都是**被扫描目标**能影响的内容：一个内网页面
// 把 <title> 写成 =cmd|' /C calc'!A0，分析师导出 CSV 用 Excel 打开就会命中
// DDE 公式。以 = + - @ 或制表符/回车开头的单元格一律加单引号前缀，让它变成纯文本。
func csvEscape(s string) string {
	if s != "" {
		switch s[0] {
		case '=', '+', '-', '@', '\t', '\r':
			s = "'" + s
		}
	}
	if strings.ContainsAny(s, ",\"\r\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}
