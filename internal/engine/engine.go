// Package engine 是 Lscan 的调度核心：把「目标解析 → 存活 → 端口 → 插件分发」
// 串成流水线，并负责并发控制、结果汇聚与统计。
//
// 引擎与插件解耦：引擎只认识 plugin.Plugin 接口和 Metadata 里的端口声明，
// 因此新增插件无需修改引擎（老版本需要同步改 FuncList + PortForFunc 两张表）。
package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/fingerprint"
	"Lscan/internal/logging"
	"Lscan/internal/netx"
	"Lscan/internal/oob"
	"Lscan/internal/output"
	"Lscan/internal/plugin"
	"Lscan/internal/plugin/external"
	"Lscan/internal/pocplugin"
	"Lscan/internal/report"

	"Lscan/internal/target"
	"Lscan/internal/version"
	"golang.org/x/crypto/ssh"
)

// ErrAborted 表示扫描被 ctx 中止（-gt 到点 / Ctrl-C / 控制台停止），不是出错。
//
// 为什么单独一个哨兵：中止时"结果不完整"和"扫描出错"必须分开说。早先中止走的是
// 正常收尾，日志照样打「扫描完成」、CLI 照样 rc=0——自动化与写报告的人都把半成品
// 当成了扫干净的结果（实测 -gt 2s 扫 65536 个探测只跑了 127 个，日志却写完成）。
// CLI 收到它给独立退出码（3），控制台记 TaskStopped。
var ErrAborted = errors.New("扫描被中断，结果不完整")

// Engine 扫描引擎
type Engine struct {
	cfg    *config.Config
	log    *logging.Logger
	sink   *output.Sink
	dialer *netx.Dialer
	http   *netx.HTTPClient
	brute  *brute.Engine

	// 已启用的插件与端口分发表
	enabled    []plugin.Plugin
	enabledSet map[string]bool
	portMap    map[int][]plugin.Plugin
	// udpList 声明了 UDPPorts 的插件。UDP 不走"扫端口再分发"，
	// 由 dispatchUDP 按主机直接发探测包（见 udp.go 的说明）。
	udpList []plugin.Plugin
	webOn   bool

	// PoC 扫描（模板在启动时加载一次，所有目标共享）
	pocPlugin *pocplugin.Plugin
	pocOn     bool

	// 反连（OOB）：listener 若由本进程启动，Close 时统一收尾
	oobSrv    *oob.Server
	oobClient *oob.Client
	oobCancel context.CancelFunc
	oobDone   chan struct{}
	// oobURL 扫描侧实际使用的反连地址（显式 -oob-server 原样，自动模式由本机出口
	// IP + 实际监听端口拼出来）。空表示反连未启用，PoC 加载时要据此跳过盲打模板。
	oobURL string

	// 服务 banner 指纹（非标准端口 → 服务 → 插件）
	prober *fingerprint.Prober
	// 单主机指纹探测预算：非标准端口多时避免探测开销无限增长
	fpMu    sync.Mutex
	fpCount map[string]int

	// 并发阀门：不同类别插件对资源的消耗差别很大，分开限流
	authSem chan struct{}
	discSem chan struct{}
	vulnSem chan struct{}

	// 端口开放回调（控制台把资产发现写进台账）。回调在端口扫描的多个 goroutine 中并发触发。
	assetHook func(host string, port int)
	// openPorts 本次端口扫描确认开放的端口（host → ports），-assets 输出用
	openPorts map[string][]int

	// repErrs 记录 -html/-sarif/-assets/-json-summary 的写入失败。
	// 这些是"用户显式要求生成的产物"，失败必须反映到退出码上：只打一行
	// ERROR 然后 exit 0，CI 会认为报告已经产出。
	repMu   sync.Mutex
	repErrs []error

	stat Stats
}

// ReportErrors 返回报告产物写入失败的错误（按生成顺序）。
// 调用方（CLI）据此决定退出码；控制台任务不消费它。
func (e *Engine) ReportErrors() []error {
	e.repMu.Lock()
	defer e.repMu.Unlock()
	out := make([]error, len(e.repErrs))
	copy(out, e.repErrs)
	return out
}

func (e *Engine) reportFailed(kind string, err error) {
	// kind 里带不带前置空格由调用方决定：中文词（资产清单）不需要，
	// 以拉丁字母开头（HTML/SARIF/JSON）需要一个空格，读起来才是"生成 HTML 报告失败"。
	e.repMu.Lock()
	e.repErrs = append(e.repErrs, fmt.Errorf("生成%s失败: %w", kind, err))
	e.repMu.Unlock()
	e.log.Error("生成%s失败: %v", kind, err)
}

// Stats 运行统计。
//
// 所有字段都在 mu 下读写：控制台的进度轮询会在 Run 运行期间并发调用
// Progress()，早先 HostsTotal/HostsAlive/PortsOpen/start 是裸写、只有
// PluginsRan 加锁，形成"半锁半裸"的数据竞争（-race 只在有并发轮询时才报）。
type Stats struct {
	mu         sync.Mutex
	hostsTotal int
	hostsAlive int
	portsOpen  int
	pluginsRan int
	// budgetHits 执行预算被打穿的次数（-vuln-budget / 默认 2 分钟）。
	// 单独计数是因为这类失败不报错、不 panic，只表现为"少扫了"。
	budgetHits int
	start      time.Time
}

// statSnapshot 是 Stats 的一致性快照（锁外读取，避免持锁做 I/O）
type statSnapshot struct {
	start      time.Time
	hostsTotal int
	hostsAlive int
	portsOpen  int
	pluginsRan int
	budgetHits int
}

func (s *Stats) begin() {
	s.mu.Lock()
	s.start = time.Now()
	s.mu.Unlock()
}

func (s *Stats) setHostsTotal(n int) {
	s.mu.Lock()
	s.hostsTotal = n
	s.mu.Unlock()
}

func (s *Stats) setHostsAlive(n int) {
	s.mu.Lock()
	s.hostsAlive = n
	s.mu.Unlock()
}

func (s *Stats) setPortsOpen(n int) {
	s.mu.Lock()
	s.portsOpen = n
	s.mu.Unlock()
}

func (s *Stats) incPlugin() {
	s.mu.Lock()
	s.pluginsRan++
	s.mu.Unlock()
}

func (s *Stats) incBudgetHit() {
	s.mu.Lock()
	s.budgetHits++
	s.mu.Unlock()
}

func (s *Stats) snapshot() statSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return statSnapshot{
		start:      s.start,
		hostsTotal: s.hostsTotal,
		hostsAlive: s.hostsAlive,
		portsOpen:  s.portsOpen,
		pluginsRan: s.pluginsRan,
		budgetHits: s.budgetHits,
	}
}

// New 构造引擎
func New(cfg *config.Config, log *logging.Logger) (*Engine, error) {
	sink, err := output.NewWithOptions(log, output.Options{
		TextFile:   cfg.OutputFile,
		JSONFile:   cfg.JSONFile,
		Quiet:      cfg.Quiet,
		FlushEvery: cfg.FlushEvery,
		NDJSON:     cfg.NDJSON,
	})
	if err != nil {
		return nil, err
	}
	dialer, err := netx.NewDialerWithOptions(netx.DialerOptions{
		Timeout: cfg.Timeout,
		Socks5:  cfg.Socks5,
		Rate:    cfg.Rate,
		Iface:   cfg.Iface,
	})
	if err != nil {
		return nil, err
	}
	httpc, err := netx.NewHTTPClientWithOptions(cfg.WebTimeout, dialer, netx.HTTPOptions{
		Proxy:       cfg.HTTPProxy,
		Threads:     cfg.WebThreads,
		UserAgent:   cfg.UserAgent,
		Cookie:      cfg.Cookie,
		MaxRedirect: cfg.MaxRedirect,
	})
	if err != nil {
		return nil, err
	}
	e := &Engine{
		cfg:     cfg,
		log:     log,
		sink:    sink,
		dialer:  dialer,
		http:    httpc,
		brute:   brute.New(dialer.Limiter()),
		portMap: make(map[int][]plugin.Plugin),
	}
	// 载入用户字典文件
	if err := e.loadDicts(); err != nil {
		return nil, err
	}
	e.buildSems()
	// 反连平台必须早于 loadPocs：模板加载时要按 -oob-server 决定是否放行 OOB 模板
	if err := e.initOOB(); err != nil {
		return nil, err
	}
	// PoC 模板与执行引擎：只在本次真的会跑到 PoC 阶段时才加载。
	// 默认信息收集、`-m ssh` 这类扫描读 1697 个模板纯属浪费（约 100 ms）。
	if e.cfg.WantsPoc() {
		if err := e.loadPocs(); err != nil {
			e.shutdownOOB()
			return nil, err
		}
	}
	// 服务指纹探测器：超时取 web 超时的 1/5，避免拖慢端口阶段
	probeTimeout := cfg.WebTimeout / 5
	if probeTimeout < 300*time.Millisecond {
		probeTimeout = 300 * time.Millisecond
	}
	if probeTimeout > 2*time.Second {
		probeTimeout = 2 * time.Second
	}
	e.prober = fingerprint.New(dialer, fingerprint.Options{Timeout: probeTimeout})
	e.fpCount = make(map[string]int)
	// 显式 -plugdir 指向不存在/不是目录的路径：默认值 ./plugins 缺失可以静默，
	// 用户点名的目录缺失必须说出来。
	if cfg.PluginDirExplicit && strings.TrimSpace(cfg.PluginDir) != "" {
		if st, err := os.Stat(cfg.PluginDir); err != nil || !st.IsDir() {
			log.Warning("外部插件目录 %s 不存在或不是目录，本次不加载外部工具插件", cfg.PluginDir)
		}
	}
	// 加载外部工具插件（YAML 描述的命令行工具），失败直接报错，避免静默丢插件
	if loaded, err := external.Load(cfg.PluginDir); err != nil {
		e.shutdownOOB()
		return nil, err
	} else if len(loaded) > 0 {
		log.Info("已加载 %d 个外部工具插件（来自 %s）", len(loaded), cfg.PluginDir)
	}
	if err := e.resolvePlugins(); err != nil {
		e.shutdownOOB()
		return nil, err
	}
	// -sc 只服务于 ms17010exp（手动档插件，不在默认集合里）。
	// 给了 shellcode 却没启用该插件时静默忽略，等于白配。
	if strings.TrimSpace(cfg.Shellcode) != "" && !e.enabledSet["ms17010exp"] {
		log.Warning("-sc 已设置，但 ms17010exp 不在本次启用的插件里（需要 -m ms17010exp 显式启用），该参数不会生效")
	}
	return e, nil
}

// initOOB 启动本地 mock 收集器（-oob-listen）并连接反连平台（-oob-server）。
//
// 两种拓扑共用这一段：
//   - 同机自起：listen 与 server 都由 config 自动配对（server 缺省为 listen）；
//   - 内网专用收集器：只填 server，本进程不监听。
//
// 监听失败是“用户显式要求的服务起不来”，必须返回错误中止启动；探活失败只告警：
// 端口/指纹/普通模板仍然有价值，没理由因为收集器没起来就整体罢工。
func (e *Engine) initOOB() error {
	listen := strings.TrimSpace(e.cfg.OOBListen)
	serverURL := strings.TrimSpace(e.cfg.OOBServer)
	auto := e.cfg.OOBListenAuto && listen != ""

	if auto {
		host, _, err := net.SplitHostPort(listen)
		if err != nil {
			host = "0.0.0.0"
		}
		srv, ln, usedPort, err := listenOOBWithFallback(host)
		if err != nil {
			// 自动模式起不来不该让整次扫描失败：告警、退回"无反连"继续跑
			e.log.Warning("自动反连未能启动（%v）；依赖反连的模板将被跳过，可用 -oob-listen/-oob-server 手动指定", err)
			return nil
		}
		advHost := e.detectOOBAdvertiseHost(ln.Addr().String())
		serverURL = "http://" + net.JoinHostPort(advHost, strconv.Itoa(usedPort))
		note := ""
		if usedPort != oobAutoPortFallbacks[0] {
			note = fmt.Sprintf("；默认端口被占用，已改用 %d", usedPort)
		}
		e.log.Info("自动反连已启用：%s（本机监听 %s%s；本次扫描结束后关闭，-oob-auto=false 可关掉）",
			serverURL, ln.Addr().String(), note)
		e.oobSrv = srv
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		e.oobCancel = cancel
		e.oobDone = done
		go func() {
			defer close(done)
			if err := srv.ServeListener(ctx, ln, e.log.Info); err != nil {
				e.log.Error("%v", err)
			}
		}()
	} else if listen != "" {
		srv := oob.NewServer(oob.ServerOptions{Listen: listen})
		// 先同步 Listen 拿到端口占用这类错误，再异步 Serve；否则失败只会在
		// goroutine 里变成一行日志，用户以为反连已启用。
		ln, err := srv.Listen()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		e.oobSrv = srv
		e.oobCancel = cancel
		e.oobDone = done
		go func() {
			defer close(done)
			if err := srv.ServeListener(ctx, ln, e.log.Info); err != nil {
				e.log.Error("%v", err)
			}
		}()
		// 显式监听通配地址 + 没显式给 -oob-server 时，config 会把 serverURL 填成回环地址
		// （只对同机目标有效）。给了 -oob-advertise 就按它改写成目标可达的地址。
		if adv := stripScheme(e.cfg.OOBAdvertise); adv != "" {
			if _, port, perr := net.SplitHostPort(ln.Addr().String()); perr == nil {
				serverURL = "http://" + net.JoinHostPort(adv, port)
			}
		}
	}

	if serverURL != "" {
		c, err := oob.New(serverURL)
		if err != nil {
			e.log.Warning("反连平台地址无效：%v；依赖反连的模板将无法验证", err)
		} else if herr := e.probeOOB(c); herr != nil {
			e.log.Warning("反连平台不可用（%s）：%v；依赖反连的模板将无法验证", serverURL, herr)
			c.Close()
		} else {
			e.oobClient = c
			e.oobURL = serverURL
		}
		if !auto { // 自动模式上面已经打过带关闭提示的那行，别重复
			listenLabel := listen
			if listenLabel == "" {
				listenLabel = "未启用"
			}
			e.log.Info("反连已启用：%s（mock 监听 %s）", serverURL, listenLabel)
		}
	}
	return nil
}

// probeOOB 探活并容忍“刚 Listen 还没开始 Serve”的极短窗口。
func (e *Engine) probeOOB(c *oob.Client) error {
	var last error
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		last = c.Health(ctx)
		cancel()
		if last == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return last
}

// shutdownOOB 收尾反连客户端与本地 mock 服务。
// 独立成方法：New 中途失败时也要关掉已经起来的 listener，避免端口被占着。
func (e *Engine) shutdownOOB() {
	if e.oobClient != nil {
		e.oobClient.Close()
		e.oobClient = nil
	}
	if e.oobCancel != nil {
		e.oobCancel()
		e.oobCancel = nil
	}
	if e.oobDone != nil {
		select {
		case <-e.oobDone:
		case <-time.After(4 * time.Second):
			e.log.Warning("mock 反连服务未在 4s 内退出")
		}
		e.oobDone = nil
	}
}

// stopAutoOOB 关掉「自动起来、但这次扫描用不上」的收集器。
//
// 只处理自动模式：用户显式 -oob-listen 的监听是他要的，不替他关。
func (e *Engine) stopAutoOOB(reason string) {
	if !e.cfg.OOBListenAuto || e.oobSrv == nil {
		return
	}
	e.shutdownOOB()
	e.oobSrv = nil
	e.oobURL = ""
	e.log.Debug("自动反连已关闭：%s", reason)
}

// Close 释放资源
func (e *Engine) Close() {
	e.shutdownOOB()
	if e.sink != nil {
		_ = e.sink.Close()
	}
	if e.http != nil {
		e.http.Close()
	}
	if e.dialer != nil && e.dialer.Limiter() != nil {
		e.dialer.Limiter().Close()
	}
}

// SetResultHook 注册结果回调。控制台/台账用它在扫描过程中实时落库，
// 而不必等 Run 结束再从内存里捞（长扫描时这点很关键）。
// 必须在 Run 之前调用；回调在多个插件 goroutine 中并发触发。
func (e *Engine) SetResultHook(fn func(plugin.Result)) {
	if e.sink != nil {
		e.sink.OnEmit = fn
	}
}

// SetAssetHook 注册"端口开放"回调。
//
// 端口扫描的结果过去只进日志和统计数字（tasks.ports），控制台因此看不到
// "哪台机器开了哪些端口"的清单。这个回调就是资产发现表的数据来源：
// 每确认一个开放端口回调一次，在 Run 之前调用。
func (e *Engine) SetAssetHook(fn func(host string, port int)) {
	e.assetHook = fn
}

// Progress 运行时进度快照（控制台轮询用，不阻塞扫描）
type Progress struct {
	StartedAt time.Time `json:"started_at"`
	Hosts     int       `json:"hosts"`
	Alive     int       `json:"alive"`
	Ports     int       `json:"ports"`
	Plugins   int       `json:"plugins"`
	Findings  int       `json:"findings"`
}

// Progress 返回当前进度
func (e *Engine) Progress() Progress {
	st := e.stat.snapshot()
	p := Progress{
		StartedAt: st.start,
		Hosts:     st.hostsTotal,
		Alive:     st.hostsAlive,
		Ports:     st.portsOpen,
		Plugins:   st.pluginsRan,
	}
	if e.sink != nil {
		p.Findings = e.sink.Total()
	}
	return p
}

func (e *Engine) loadDicts() error {
	extraUsers, err := readListFiles(e.cfg.UserFiles)
	if err != nil {
		return err
	}
	e.cfg.Users = mergeUnique(e.cfg.Users, extraUsers)
	extraPass, err := readListFiles(e.cfg.PassFiles)
	if err != nil {
		return err
	}
	if len(extraPass) > 0 {
		e.cfg.Passwords = mergeUnique(e.cfg.Passwords, extraPass)
	}

	// user:pass 对（-upf）：优先级最高，命中即止，不参与笛卡尔积
	if e.cfg.UserPassFile != "" {
		pairs, err := readUserPassFile(e.cfg.UserPassFile)
		if err != nil {
			return err
		}
		e.cfg.UserPassPairs = pairs
		e.log.Info("已加载 %d 组 user:pass 对（-upf），本次只做已知凭据验证，不跑字典笛卡尔积", len(pairs))
	}

	// NTLM hash（-hashf / -hash）
	if h := strings.TrimSpace(e.cfg.HashValue); h != "" {
		norm, err := config.NormalizeNTLMHash(h)
		if err != nil {
			return err
		}
		e.cfg.Hashes = append(e.cfg.Hashes, norm)
	}
	if e.cfg.HashFile != "" {
		lines, err := readListFiles([]string{e.cfg.HashFile})
		if err != nil {
			return err
		}
		for _, line := range lines {
			norm, err := config.NormalizeNTLMHash(line)
			if err != nil {
				e.log.Warning("跳过非法 hash %q：%v", truncateStr(line, 40), err)
				continue
			}
			if norm != "" {
				e.cfg.Hashes = append(e.cfg.Hashes, norm)
			}
		}
		e.cfg.Hashes = mergeUnique(e.cfg.Hashes, nil)
		if len(e.cfg.Hashes) == 0 {
			// 整个文件里没有一个合法 hash：继续跑只会让 pass-the-hash 插件
			// 空转（还会白等一轮超时），不如在启动阶段直接报错。
			return fmt.Errorf("-hashf %s 里没有合法的 NTLM hash（每行应为 32 位 hex）", e.cfg.HashFile)
		}
	}
	if len(e.cfg.Hashes) > 0 {
		e.log.Info("已加载 %d 个 NTLM hash（pass-the-hash 路径已启用）", len(e.cfg.Hashes))
	}

	// SSH 私钥：启动阶段就解析一次。
	// 只校验"文件能读"会让一份不是私钥的内容也打印"已加载"，
	// 随后一次密钥认证都不会发生，用户完全看不出来。
	if p := strings.TrimSpace(e.cfg.SSHKeyPath); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("读取 SSH 私钥失败: %w", err)
		}
		if _, err := ssh.ParsePrivateKey(raw); err != nil {
			var missing *ssh.PassphraseMissingError
			if errors.As(err, &missing) {
				return fmt.Errorf("SSH 私钥 %s 已加密：当前不支持带口令的私钥，请先 ssh-keygen -p 解密", p)
			}
			return fmt.Errorf("解析 SSH 私钥失败 %s: %w", p, err)
		}
		e.log.Info("已加载 SSH 私钥 %s（密钥登录路径已启用）", p)
	}

	// Redis 利用链的本地输入文件：路径写错时要在启动阶段就报错，而不是等到
	// 真打到未授权 Redis 才在结果里报一次「读取公钥文件失败」——那时已经白扫一轮。
	// 与 -sshkey 的处理口径保持一致。
	for _, in := range []struct{ flag, path string }{
		{"-redis-file", e.cfg.RedisFile},
		{"-redis-write-file", e.cfg.RedisWriteFile},
	} {
		p := strings.TrimSpace(in.path)
		if p == "" {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("%s 不可用: %w", in.flag, err)
		}
		if st.IsDir() {
			return fmt.Errorf("%s 指向目录: %s", in.flag, p)
		}
	}

	// {user} 占位符展开：把 admin 派生出 admin123 / admin@2019 这类高命中变体。
	// 普通密码与模板分开存：模板在爆破引擎里按每个插件自己的账号列表渲染。
	e.cfg.Passwords, e.cfg.PassTemplates = expandUserPlaceholders(e.cfg.Passwords)
	if len(e.cfg.PassTemplates) > 0 {
		e.log.Info("密码字典含 %d 条 {user} 模板（将按每个账号派生变体：%s）",
			len(e.cfg.PassTemplates), truncateStr(strings.Join(e.cfg.PassTemplates, ","), 120))
	}
	return nil
}

// readUserPassFile 读 user:pass 对文件，每行一个，支持 # 注释。
//
// 格式容错：`user:pass` / `user:pass:多余段` 都按第一个冒号切（密码里常见冒号）。
// 空行与注释忽略；用户名为空的行丢弃——那基本是文件被编辑坏了。
func readUserPassFile(path string) ([][2]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开 -upf 文件失败: %w", err)
	}
	defer f.Close()

	var out [][2]string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			return nil, fmt.Errorf("-upf 第 %d 行格式非法（应为 user:pass）: %q", n, truncateStr(line, 60))
		}
		user := strings.TrimSpace(line[:i])
		pass := line[i+1:]
		if user == "" {
			continue
		}
		out = append(out, [2]string{user, pass})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("读取 -upf 文件失败: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("-upf 文件里没有任何 user:pass 行: %s", path)
	}
	return out, nil
}

// expandUserPlaceholders 把密码字典里的 {user} 模板单独摘出来。
//
// 为什么值得单独做：内网弱口令的实际分布里，`{user}123` / `{user}@2019` 这类
// "账号 + 弱后缀"的命中率远高于纯通用字典。逐个账号派生 9 个变体，相当于把字典
// 的有效覆盖率抬了一档，而字典总长只涨个位数倍。
//
// 返回 (不含占位符的普通密码, 占位符模板)。渲染在爆破引擎里按 user 实时做，
// 这里不能预展开：账号字典是每个插件各自不同的（ftp 用 ftp/admin/www…），
// 在这一层展开要么用错账号、要么退化成"用全局账号列表 × 模板"。
func expandUserPlaceholders(passes []string) (plain, tmpl []string) {
	const placeholder = "{user}"
	for _, p := range passes {
		if strings.Contains(p, placeholder) {
			tmpl = append(tmpl, p)
		} else {
			plain = append(plain, p)
		}
	}
	return plain, tmpl
}

func (e *Engine) buildSems() {
	authN := e.cfg.BruteThreads
	if authN < 2 {
		authN = 2
	}
	if authN > 32 {
		authN = 32
	}
	e.authSem = make(chan struct{}, authN)
	vulnN := e.cfg.WebThreads / 4
	if vulnN < 8 {
		vulnN = 8
	}
	if vulnN > 64 {
		vulnN = 64
	}
	e.vulnSem = make(chan struct{}, vulnN)
	discN := e.cfg.WebThreads
	if discN < 8 {
		discN = 8
	}
	e.discSem = make(chan struct{}, discN)
}

// resolvePlugins 根据模式与 -m/-nm 计算启用的插件集合
// onlyStageModules 判断 -m 是否只包含引擎阶段（survival / portscan）。
// 这类写法本来就不需要插件，不能按“插件为空”报错。
func onlyStageModules(module string) bool {
	sawStage := false
	for _, n := range strings.Split(module, ",") {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "":
		case "survival", "portscan", "fingerprint", "service":
			sawStage = true
		default:
			return false
		}
	}
	return sawStage
}

// resolvePlugins 解析 -m / -nm，生成启用插件集合与端口映射。
func (e *Engine) resolvePlugins() error {
	var selected []plugin.Plugin
	switch e.cfg.Mode {
	case config.ModeSingle:
		// survival/portscan 是引擎阶段而不是插件，这里先剔除
		var names []string
		for _, n := range strings.Split(e.cfg.Module, ",") {
			switch strings.ToLower(strings.TrimSpace(n)) {
			case "", "survival", "portscan", "fingerprint", "service":
				continue
			}
			names = append(names, n)
		}
		ps, err := plugin.Resolve(names)
		if err != nil {
			return err
		}
		selected = ps
	default:
		mode := "info"
		if e.cfg.Mode == config.ModeAttack {
			mode = "attack"
		}
		selected = plugin.Defaults(mode)
	}
	// 服务指纹阶段上报的结果里 plugin=fingerprint，但它不是注册插件（-modules 里没有）。
	// 用户照着结果名去写 -nm fingerprint 时必须真的生效，否则"排除了却还在输出"。
	for _, n := range e.cfg.NoModules {
		switch strings.ToLower(strings.TrimSpace(n)) {
		case "fingerprint", "service":
			if !e.cfg.NoServiceProbe {
				e.cfg.NoServiceProbe = true
				e.log.Info("-nm %s：已关闭服务指纹阶段（等价 -nosp）", n)
			}
		}
	}
	selected = plugin.Exclude(selected, e.cfg.NoModules)
	// -nobr：整类口令插件一次性摘掉。
	//
	// 为什么需要它：只做"测绘不打"的场景（资产盘点、客户要求只看端口不碰认证）
	// 现在只能靠 -nm 把 ssh,ftp,smb,rdp,mysql,mssql,postgres,oracle,redis,
	// elastic,mongodb,memcached,snmp 一长串都列出来，而且每加一个新插件就会漏。
	// 按 Kind 过滤不会漏，也不会随插件增长而失效。
	if e.cfg.NoBrute {
		kept := selected[:0]
		dropped := 0
		for _, p := range selected {
			if p.Meta().Kind == plugin.KindAuth {
				dropped++
				continue
			}
			kept = append(kept, p)
		}
		selected = kept
		if dropped > 0 {
			e.log.Info("-nobr：已跳过 %d 个口令类插件（只做信息收集与未授权/漏洞检测）", dropped)
		}
	}
	// -m 与 -nm 组合后可能一个插件都不剩（例如 -m webtitle -nm webtitle）。
	// 这时如果继续跑，端口阶段会被整段跳过并输出“开放端口 0”，看起来像目标端口是关的。
	// 显式报错，别把“没扫”伪装成“扫过且没有”。
	if e.cfg.Mode == config.ModeSingle && len(selected) == 0 && !onlyStageModules(e.cfg.Module) {
		return fmt.Errorf("没有可执行的插件：-m %q 与 -nm %q 组合后为空（可用 -modules 查看）",
			e.cfg.Module, strings.Join(e.cfg.NoModules, ","))
	}
	e.enabled = selected
	e.enabledSet = make(map[string]bool, len(selected))
	e.portMap = plugin.PortMap(selected)
	// UDP 插件单独收集：它们没有 Ports，进不了 portMap
	e.udpList = e.udpList[:0]
	for _, p := range selected {
		if len(p.Meta().UDPPorts) > 0 {
			e.udpList = append(e.udpList, p)
		}
	}
	for _, p := range selected {
		m := p.Meta()
		for _, n := range m.AliasesOf() {
			e.enabledSet[strings.ToLower(n)] = true
		}
		if m.Name == "webtitle" {
			e.webOn = true
		}
		if m.Name == "poc" {
			e.pocOn = true
		}
	}
	return nil
}

// Run 执行扫描
func (e *Engine) Run(ctx context.Context) error {
	e.stat.begin()

	if e.cfg.ShowModule {
		e.printModules()
		return nil
	}

	set, err := target.Build(e.cfg)
	if err != nil {
		return err
	}
	// URL 只接受 http/https：ftp://、file:// 这类地址过去会被静默接受，
	// 扫描跑完 0 命中，用户只能猜"是不是目标不通"。
	if good, bad := filterURLs(set.URLs); len(bad) > 0 {
		e.log.Warning("-u/-uf 跳过 %d 个不可用 URL（仅支持 http/https）：%s", len(bad), truncateStr(strings.Join(bad, ","), 160))
		set.URLs = good
	}
	// 排除项把目标/端口清空时不能"成功退出"：CI 里这类空跑极难发现。
	if len(set.Hosts) == 0 && len(set.URLs) == 0 {
		if set.ExcludedHosts > 0 {
			return fmt.Errorf("排除后没有剩余目标：-eh/-ehf 命中了全部 %d 个目标", set.ExcludedHosts)
		}
		return fmt.Errorf("没有可用目标：请检查 -h/-hf/-u 的取值")
	}
	if len(set.Hosts) > 0 && len(set.Ports) == 0 && !e.cfg.AliveOnly {
		if len(set.ExcludedPorts) > 0 {
			return fmt.Errorf("排除后没有剩余端口：-ep 排除了全部端口")
		}
		return fmt.Errorf("没有可用端口：请检查 -p/-pf/-apon 的取值")
	}
	e.stat.setHostsTotal(len(set.Hosts))

	e.log.Info("Lscan 启动: 模式=%s 目标=%d 主机/%d URL 端口=%d 插件=%d",
		e.cfg.Mode, len(set.Hosts), len(set.URLs), len(set.Ports), len(e.enabled))
	if e.dialer.UsingSocks() {
		e.log.Info("已启用 socks5 代理：全部插件流量走代理")
	}
	if iface := e.dialer.Iface(); iface != "" {
		e.log.Info("已绑定本地出口 IP %s：所有探测从该地址发出", iface)
	}
	for _, w := range set.Warnings {
		e.log.Warning("%s", w)
	}
	if len(set.ExcludedPorts) > 0 {
		e.log.Info("已排除端口 %d 个（-ep）", len(set.ExcludedPorts))
	}
	if set.ExcludedHosts > 0 {
		e.log.Info("已排除主机 %d 次命中（-eh/-ehf），实际目标 %d 个", set.ExcludedHosts, len(set.Hosts))
	}

	// 纯 URL 模式
	if len(set.URLs) > 0 {
		e.runURLs(ctx, set.URLs)
		if len(set.Hosts) == 0 {
			if e.pocOn && ctx.Err() == nil {
				e.stagePOC(ctx, set.URLs, nil)
			}
			return e.finishRun(ctx)
		}
	}

	if len(set.Hosts) == 0 {
		return e.finishRun(ctx)
	}

	// 单插件模式的特殊处理（不跑完整流水线）
	if e.cfg.Mode == config.ModeSingle {
		err := e.runSingle(ctx, set)
		if err == nil {
			// 单插件跑完但中途被中止：照样返回 ErrAborted，别让 rc=0 糊过去。
			return e.finishRun(ctx)
		}
		e.finish(err)
		return err
	}

	// 1) 存活探测
	alive := set.Hosts
	if !e.cfg.NoProbe {
		// 子网预筛：在逐主机探活之前先按 /24 抽样，整段无响应的直接跳过。
		// 探一个 /16 时这一步能砍掉大部分探测量；判定保守（宁可多扫不漏扫）。
		if skipped, dropped := e.prefilterSubnets(ctx, set.Hosts); len(skipped) > 0 {
			set.Hosts = filterBySubnet(set.Hosts, skipped)
			e.stat.setHostsTotal(len(set.Hosts))
			e.log.Info("子网预筛跳过 %d 台主机，剩余 %d 台进入存活探测", dropped, len(set.Hosts))
		}
		alive = e.stageSurvival(ctx, set.Hosts)
		if len(alive) == 0 {
			// 被中止时存活表本来就是空的：再说「未发现存活主机」等于把
			// "没扫完"报成"目标全灭"，是最容易误导人的一种假阴性。
			if ctx.Err() != nil {
				return e.finishRun(ctx)
			}
			e.log.Warning("未发现存活主机（可使用 -np 跳过存活探测）")
			e.finish(nil)
			return nil
		}
	} else {
		e.log.Info("已跳过存活探测（-np），按全部目标继续")
	}
	e.stat.setHostsAlive(len(alive))

	// 1.5) -ao 仅存活：摸底场景只关心"哪些机器活着"，端口和插件一律不跑。
	// 放在这里而不是在参数解析层短路，是因为存活结果本身要写进台账与报告。
	if e.cfg.AliveOnly {
		e.log.Info("已启用 -ao：仅做存活探测，跳过端口扫描与插件分发（存活 %d 台）", len(alive))
		return e.finishRun(ctx)
	}

	// 2) 端口扫描（-hf 里的 host:port 只收窄对应主机，不外溢到全网段）
	openMap, perr := e.stagePortScan(ctx, alive, set.Ports, e.hostPortOverrides(set))
	if perr != nil {
		// 端口阶段起不来（断点文件损坏/签名不匹配）：这是配置错误，必须以失败退出，
		// 别让调用方拿到一个"成功但零结果"的扫描。
		e.finish(perr)
		return perr
	}
	e.openPorts = openMap
	e.stat.setPortsOpen(countPorts(openMap))

	// 端口阶段被 ctx 打断（-gt 到点 / Ctrl-C）：端口表只覆盖了一部分主机，
	// 接着跑分发只会对残缺的集合做工，不如就地收尾并如实报「结果不完整」。
	if ctx.Err() != nil {
		return e.finishRun(ctx)
	}

	// 3) 插件分发
	e.dispatch(ctx, openMap)

	// 3.5) UDP 插件：无法从 TCP 端口表推导，按主机直接发探测。
	// 用户显式给了 -p 时只打其中出现的 UDP 端口（见 udp.go 的 scoped 说明）。
	e.dispatchUDP(ctx, alive, explicitPortSet(e.cfg, set.Ports))

	// 4) Web 漏洞 PoC（只对确认是 web 的目标）
	if e.pocOn && ctx.Err() == nil {
		e.stagePOC(ctx, set.URLs, openMap)
	}

	return e.finishRun(ctx)
}

// finishVerb 是收尾那行的动词。抽成纯函数是为了能用测试钉住：
// 只要 ctx 被取消过，就绝不允许出现「扫描完成」。
func finishVerb(err error) string {
	switch {
	case errors.Is(err, ErrAborted):
		return "扫描中止（结果不完整）"
	case err != nil:
		return "扫描中止"
	}
	return "扫描完成"
}

// finishRun 是所有正常出口的统一收尾：先看 ctx，再说结果完不完整。
//
// 中途被 -gt / Ctrl-C / 控制台停止打断时，走过的阶段只覆盖了一部分目标，
// 这时打「扫描完成」+ rc=0 会让下游把半成品当完整结果（自动化最怕这个）。
// 返回 ErrAborted 让 main 给 rc=3、控制台记 TaskStopped。
func (e *Engine) finishRun(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		e.log.Warning("扫描被中止（%s）：以下为已完成部分，结果不完整", abortReason(err))
		e.finish(ErrAborted)
		return ErrAborted
	}
	e.finish(nil)
	return nil
}

// abortReason 把 ctx 错误翻译成人话（日志里直接给原因，别让人猜是谁停的）。
func abortReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "全局超时 -gt 到点"
	}
	return "收到中断信号"
}

// finish 输出汇总
func (e *Engine) finish(err error) {
	st := e.stat.snapshot()
	elapsed := time.Since(st.start)
	sum := e.sink.Summary()
	verb := finishVerb(err)
	e.log.Info("%s：主机 %d（存活 %d），开放端口 %d，插件执行 %d 次，命中 %d 条，耗时 %s",
		verb, st.hostsTotal, st.hostsAlive, st.portsOpen, st.pluginsRan, e.sink.Total(), elapsed.Round(time.Millisecond))
	if len(sum) > 0 {
		parts := make([]string, 0, len(sum))
		for _, sev := range []plugin.Severity{
			plugin.SeverityCritical, plugin.SeverityHigh, plugin.SeverityMedium,
			plugin.SeverityLow, plugin.SeverityInfo,
		} {
			if n, ok := sum[sev]; ok && n > 0 {
				parts = append(parts, fmt.Sprintf("%s=%d", sev, n))
			}
		}
		e.log.Info("结果分布: %s", strings.Join(parts, " "))
	}
	if st.budgetHits > 0 {
		e.log.Warning("有 %d 次插件执行超出预算被中止，相关目标可能漏扫（调整 -vuln-budget / -wto 后重扫）", st.budgetHits)
	}
	// 全部 web 请求都失败 = 网络层/代理层的问题，不是"目标没有站点"。
	// 不打这条的话，-proxy 写错、socks5 挂了、出口被墙，表现都只是"命中 0 条"。
	if ok, fail := e.http.Stats(); fail > 0 && ok == 0 {
		e.log.Warning("全部 %d 次 web 请求都失败了（成功 0 次）：请检查 -proxy / -socks5 / -iface / -wto 与目标可达性", fail)
	}
	// 错误不在这里打印：CLI 由 main 打一行「扫描异常」，控制台由 execute 记进任务行，
	// 两处都打就是同一句话重复两遍（日志缓冲区里尤其明显）。
	_ = err
	e.writeReports()
}

// writeReports 生成 HTML / 汇总 JSON 报告（未配置路径时不产生额外文件）
func (e *Engine) writeReports() {
	if e.cfg.HTMLFile == "" && e.cfg.JSONSummary == "" && e.cfg.SARIFFile == "" && e.cfg.AssetsFile == "" {
		return
	}
	recs := e.sink.Records()
	st := e.stat.snapshot()
	meta := report.Meta{
		Version:   version.Version,
		Command:   strings.Join(os.Args, " "),
		Mode:      e.cfg.Mode.String(),
		StartedAt: st.start,
		EndedAt:   time.Now(),
		Hosts:     st.hostsTotal,
		Ports:     st.portsOpen,
		Extra: map[string]string{
			"plugins": fmt.Sprint(len(e.enabled)),
			"alive":   fmt.Sprint(st.hostsAlive),
			"results": fmt.Sprint(len(recs)),
		},
	}
	if e.pocPlugin != nil {
		meta.Extra["poc_loaded"] = fmt.Sprint(e.pocPlugin.Count())
	}
	if e.cfg.HTMLFile != "" {
		if err := report.WriteHTML(e.cfg.HTMLFile, recs, meta); err != nil {
			e.reportFailed(" HTML 报告", err)
		} else {
			e.log.Info("HTML 报告已生成: %s", e.cfg.HTMLFile)
		}
	}
	if e.cfg.AssetsFile != "" {
		rows := e.collectAssetRows()
		if err := report.WriteAssetsCSV(e.cfg.AssetsFile, rows); err != nil {
			e.reportFailed("资产清单", err)
		} else {
			e.log.Info("资产清单已生成: %s（%d 个开放端口）", e.cfg.AssetsFile, len(rows))
		}
	}
	if e.cfg.SARIFFile != "" {
		if err := report.WriteSARIF(e.cfg.SARIFFile, recs, meta); err != nil {
			e.reportFailed(" SARIF 报告", err)
		} else {
			e.log.Info("SARIF 报告已生成: %s", e.cfg.SARIFFile)
		}
	}
	if e.cfg.JSONSummary != "" {
		if err := report.WriteJSON(e.cfg.JSONSummary, recs, meta); err != nil {
			e.reportFailed(" JSON 汇总", err)
		} else {
			e.log.Info("JSON 汇总已生成: %s", e.cfg.JSONSummary)
		}
	}
}

// printModules 打印插件清单
func (e *Engine) printModules() {
	all := plugin.All()
	// poc 插件是「按需加载」的（-modules 不加载模板），这里补一条静态元信息，
	// 保证清单与 `-m poc` 可用性一致。
	if _, ok := plugin.Lookup("poc"); !ok {
		all = append(all, pocStaticPlugin{})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Meta().Name < all[j].Meta().Name })
	e.log.Always("%-12s %-10s %-26s %-22s %s", "NAME", "KIND", "PORT", "DEFAULT", "DESCRIPTION")
	for _, p := range all {
		m := p.Meta()
		var def []string
		if m.DefaultInfo {
			def = append(def, "info")
		}
		if m.DefaultAttack {
			def = append(def, "attack")
		}
		if m.Dangerous {
			def = append(def, "manual")
		}
		ports := "any"
		if len(m.Ports) > 0 {
			ps := make([]string, 0, len(m.Ports))
			for _, pp := range m.Ports {
				ps = append(ps, fmt.Sprint(pp))
			}
			ports = strings.Join(ps, ",")
		} else if len(m.UDPPorts) > 0 {
			ps := make([]string, 0, len(m.UDPPorts))
			for _, pp := range m.UDPPorts {
				ps = append(ps, fmt.Sprintf("%d/udp", pp))
			}
			ports = strings.Join(ps, ",")
		}
		e.log.Always("%-12s %-10s %-26s %-22s %s", m.Name, m.Kind, ports, strings.Join(def, ","), m.Description)
	}
}

// ---- 辅助 ----

func countPorts(m map[string][]int) int {
	n := 0
	for _, ps := range m {
		n += len(ps)
	}
	return n
}

func readListFiles(files []string) ([]string, error) {
	var out []string
	for _, f := range files {
		if f == "" {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("读取字典文件 %s 失败: %w", f, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out = append(out, line)
		}
	}
	return out, nil
}

func mergeUnique(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, v := range append(append([]string{}, a...), b...) {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// pocStaticPlugin 只在 `-modules` 清单里占位：模板按需加载，
// 这里不构造真实插件（构造它需要读整个语料）。
type pocStaticPlugin struct{}

func (pocStaticPlugin) Meta() plugin.Metadata { return pocplugin.Meta() }

func (pocStaticPlugin) Run(*plugin.Context) error { return nil }

// truncateStr 截断字符串用于日志展示（按字节，够用即可）
func truncateStr(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
