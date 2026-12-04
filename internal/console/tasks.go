package console

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"Lscan/internal/assetmeta"
	"Lscan/internal/config"
	"Lscan/internal/engine"
	"Lscan/internal/ledger"
	"Lscan/internal/logging"
	"Lscan/internal/plugin"
	"Lscan/internal/report"
	"Lscan/internal/version"
	"Lscan/pkg/portdb"
)

// maxNameRunes 是任务名 / 计划名 / 项目名的长度上限（与控制台项目表单一致）。
const maxNameRunes = 60

// ScanRequest 控制台提交的扫描参数。
//
// 字段是 CLI flag 的结构化子集：控制台不发明新语义，只把它们拼成 argv 交给
// config.Parse，因此控制台跑出来的行为和命令行完全一致。
type ScanRequest struct {
	ProjectID  int64  `json:"project_id"` // 归属项目（0 = 未分组）
	Name       string `json:"name"`       // 任务名（可空，默认取目标摘要）
	Targets    string `json:"targets"`    // 目标：IP/CIDR/范围/host:port，逗号/换行/空格分隔
	Ports      string `json:"ports"`      // 端口：22,80,443 或 1-65535
	URLs       string `json:"urls"`       // URL 列表（纯 web 扫描）
	Mode       string `json:"mode"`       // info | attack | single（single 需给 module）
	Module     string `json:"module"`     // -m，只跑指定插件（逗号分隔）
	Exclude    string `json:"exclude"`    // -nm，排除插件
	PocPath    string `json:"poc"`        // -poc，PoC 文件或目录
	PocSev     string `json:"pocsev"`     // -pocsev
	PocTag     string `json:"poctag"`     // -poctag
	PocKeyword string `json:"pockw"`      // -pockw
	Threads    int    `json:"threads"`    // -t
	Rate       int    `json:"rate"`       // -rate
	NoProbe    bool   `json:"np"`         // -np 跳过存活探测
	AllPorts   bool   `json:"apon"`       // -apon 全端口
}

// splitTargets 把多行/逗号/空格分隔的目标整理成 CLI 能吃的逗号串
func splitTargets(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case '\n', '\r', '\t', ' ', ',':
			return true
		}
		return false
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// safeValue 拦住把 flag 当值的输入（如目标写 "-np"）。
func safeValue(flag, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if strings.HasPrefix(v, "-") {
		return "", fmt.Errorf("参数 %s 的取值不能以 - 开头: %q", flag, v)
	}
	if strings.ContainsAny(v, "\x00\n\r") {
		return "", fmt.Errorf("参数 %s 含非法字符", flag)
	}
	return v, nil
}

// Argv 把请求拼成 config.Parse 能用的参数表（不含程序名）。
func (r ScanRequest) Argv() ([]string, error) {
	var args []string
	add := func(flag, val string) error {
		if val == "" {
			return nil
		}
		v, err := safeValue(flag, val)
		if err != nil {
			return err
		}
		args = append(args, flag, v)
		return nil
	}

	targets := splitTargets(r.Targets)
	if len(targets) > 0 {
		for _, t := range targets {
			if strings.HasPrefix(t, "-") {
				return nil, fmt.Errorf("目标不能以 - 开头: %q", t)
			}
		}
		args = append(args, "-h", strings.Join(targets, ","))
	}
	if err := add("-p", r.Ports); err != nil {
		return nil, err
	}
	if err := add("-u", strings.ReplaceAll(strings.TrimSpace(r.URLs), "\n", ",")); err != nil {
		return nil, err
	}

	module := strings.TrimSpace(r.Module)
	mode := strings.ToLower(strings.TrimSpace(r.Mode))
	switch {
	case module != "":
		// 给了 -m 就是单插件模式（与 CLI 语义一致）
		if err := add("-m", module); err != nil {
			return nil, err
		}
	case mode == "attack" || mode == "satt":
		args = append(args, "-satt")
	case mode == "" || mode == "info" || mode == "ifms":
		// 默认信息收集，无需 flag
	case mode == "single":
		// single 是合法模式，但必须给 module；早先把这种情况落进"未知模式"，
		// 错误信息还会把 single 列进"可用值"，自相矛盾。
		return nil, errors.New("单插件模式必须填写 module（如 webtitle / poc / ssh）")
	default:
		return nil, fmt.Errorf("未知扫描模式: %q（可用 info / attack / single）", r.Mode)
	}

	if err := add("-nm", r.Exclude); err != nil {
		return nil, err
	}
	if err := add("-poc", r.PocPath); err != nil {
		return nil, err
	}
	if err := add("-pocsev", r.PocSev); err != nil {
		return nil, err
	}
	if err := add("-poctag", r.PocTag); err != nil {
		return nil, err
	}
	if err := add("-pockw", r.PocKeyword); err != nil {
		return nil, err
	}
	if r.Threads < 0 {
		return nil, fmt.Errorf("并发 -t 不能为负（当前 %d）", r.Threads)
	}
	if r.Rate < 0 {
		return nil, fmt.Errorf("速率 -rate 不能为负（当前 %d；0 表示不限速）", r.Rate)
	}
	if r.Threads > 0 {
		args = append(args, "-t", fmt.Sprint(r.Threads))
	}
	if r.Rate > 0 {
		args = append(args, "-rate", fmt.Sprint(r.Rate))
	}
	if r.NoProbe {
		args = append(args, "-np")
	}
	if r.AllPorts {
		args = append(args, "-apon")
	}

	// 控制台自己接管输出：不写文本报告、不写 JSONL（结果进台账与页面），
	// 关颜色（日志要进缓冲区被前端渲染）。
	args = append(args, "-no-color", "-o=", "-json=")

	if len(targets) == 0 && strings.TrimSpace(r.URLs) == "" {
		return nil, errors.New("至少要填一个目标或 URL")
	}
	return args, nil
}

// Command 生成可复现的命令行文本（写进台账，方便线下重跑）
func (r ScanRequest) Command() string {
	args, err := r.Argv()
	if err != nil {
		return "lscan " + strings.TrimSpace(r.Targets)
	}
	var b strings.Builder
	b.WriteString("lscan")
	for _, a := range args {
		// 这两个是控制台内部用来关掉文件输出的空赋值，展示时略去：
		// 复制出来的命令更接近用户会手敲的样子（结果仍进台账与页面）。
		if a == "-o=" || a == "-json=" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			b.WriteString(" ")
			b.WriteString(a)
			continue
		}
		b.WriteString(" ")
		b.WriteString(shellQuote(a))
	}
	return b.String()
}

// shellQuote 把一个参数转成可安全粘贴到 POSIX shell 的形式。
//
// 早先只判"含空格/逗号就套单引号"，参数里本来有 ' 时闭合早了一步：
// 目标串 `10.0.0.1';echo${IFS}PWNED;'` 落库后粘到终端会真的执行 echo——
// 台账里的命令是给自己复制粘贴用的，拼接必须按 shell 规则转义。
// 逗号也照旧加引号：那是 r.Targets 的分隔符，加引号可读性更好。
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\"'`$&|;<>()*?[]#~!{}\\,=") {
		return s
	}
	// 单引号里除了 ' 没有别的元字符：把 ' 换成 '\'' 收尾-转义-续引即可。
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ---------------------------------------------------------------- 日志缓冲

// logBuffer 环形日志缓冲：任务执行期间把日志喂给前端 tail。
type logBuffer struct {
	mu    sync.Mutex
	lines []string
	max   int
	part  []byte
}

func newLogBuffer(max int) *logBuffer {
	if max <= 0 {
		max = 800
	}
	return &logBuffer{max: max, lines: make([]string, 0, max)}
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.part = append(b.part, p...)
	for {
		i := indexByte(b.part, '\n')
		if i < 0 {
			break
		}
		line := string(b.part[:i])
		b.part = b.part[i+1:]
		// 按 rune 截断：日志里有中文，按字节切会把最后一个汉字劈成半个 U+FFFD
		if r := []rune(line); len(r) > 4096 {
			line = string(r[:4096]) + "…"
		}
		b.lines = append(b.lines, line)
		if len(b.lines) > b.max {
			b.lines = b.lines[len(b.lines)-b.max:]
		}
	}
	if len(b.part) > 8192 { // 防御：无换行的超长输出不无限累积
		b.part = b.part[len(b.part)-4096:]
	}
	return len(p), nil
}

func (b *logBuffer) Tail(n int) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n <= 0 || n > len(b.lines) {
		n = len(b.lines)
	}
	out := make([]string, n)
	copy(out, b.lines[len(b.lines)-n:])
	return out
}

func indexByte(p []byte, c byte) int {
	for i := range p {
		if p[i] == c {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------- 运行器

type runner struct {
	mu      sync.Mutex
	prog    engine.Progress
	logs    *logBuffer
	cancel  context.CancelFunc
	stopErr string
	done    chan struct{} // execute 结束即关闭：删除任务前等它收尾
}

func (r *runner) setCancel(fn context.CancelFunc) {
	r.mu.Lock()
	r.cancel = fn
	r.mu.Unlock()
}

func (r *runner) setProgress(p engine.Progress) {
	r.mu.Lock()
	r.prog = p
	r.mu.Unlock()
}

func (r *runner) snapshot() (engine.Progress, []string) {
	r.mu.Lock()
	p := r.prog
	r.mu.Unlock()
	return p, r.logs.Tail(200)
}

// Manager 任务调度：管理取消、把结果写进台账。
//
// 不设并发上限：控制台是本机单用户工具，同时跑几个由使用者自己决定，
// 不让一个写死的数字拦住"同时扫三个网段"这类正常操作。
type Manager struct {
	led  *ledger.DB
	log  *logging.Logger
	mu   sync.Mutex
	runs map[int64]*runner
}

// NewManager 构造任务管理器
func NewManager(led *ledger.DB, log *logging.Logger) *Manager {
	return &Manager{
		led:  led,
		log:  log,
		runs: make(map[int64]*runner),
	}
}

// RunningCount 正在执行的任务数
func (m *Manager) RunningCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.runs)
}

// Start 创建并异步执行一个扫描任务
func (m *Manager) Start(req ScanRequest) (*ledger.Task, error) {
	argv, err := req.Argv()
	if err != nil {
		return nil, err
	}
	// 先试解析一次，参数错误立刻回给页面，而不是建一条注定失败的任务
	cfg, err := config.Parse(argv)
	if err != nil && !errors.Is(err, config.ErrNoTarget) {
		return nil, err
	}

	name := strings.TrimSpace(req.Name)
	// 显式命名的长度上限与项目名对齐：任务名会铺进列表、抽屉标题和计划自动命名，
	// 300 个字符能把整张表撑变形。超长直接报错，不静默截断。
	if n := len([]rune(name)); n > maxNameRunes {
		return nil, fmt.Errorf("任务名不能超过 %d 个字符（当前 %d）", maxNameRunes, n)
	}
	if name == "" {
		ts := splitTargets(req.Targets)
		if len(ts) == 0 && strings.TrimSpace(req.URLs) != "" {
			ts = splitTargets(req.URLs)
		}
		name = strings.Join(ts, ",")
		if r := []rune(name); len(r) > maxNameRunes {
			name = string(r[:maxNameRunes]) + "…"
		}
		if name == "" {
			name = "未命名任务"
		}
	}
	mode := "info"
	if cfg != nil {
		mode = cfg.Mode.String()
	}

	targetsText := strings.TrimSpace(strings.Join(nonEmpty(req.Targets, req.URLs), ","))
	task, err := m.led.CreateTaskIn(req.ProjectID, name, req.Command(), targetsText, mode)
	if err != nil {
		return nil, err
	}

	r := &runner{logs: newLogBuffer(800), done: make(chan struct{})}
	r.setProgress(engine.Progress{StartedAt: task.StartedAt})
	// 取消函数必须在登记 runner 的同时就位：execute 里要等 config.Parse、
	// engine.New（加载上千条模板 / 起反连收集器）之后才会开始 Run。这期间
	// 用户点"停止"，cancel 还是 nil，Stop 会返回成功但任务照跑到底。
	ctx, cancel := context.WithCancel(context.Background())
	r.setCancel(cancel)
	m.mu.Lock()
	m.runs[task.ID] = r
	m.mu.Unlock()

	go func() {
		defer close(r.done)
		defer cancel()
		m.execute(ctx, task.ID, argv, r)
		m.mu.Lock()
		delete(m.runs, task.ID)
		m.mu.Unlock()
	}()

	return task, nil
}

// nonEmpty 合并非空的目标来源（host 列表 + URL 列表）
func nonEmpty(parts ...string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ---------------------------------------------------------------- 资产发现

// execute 真正跑一次扫描：构造引擎 → 注册结果钩子 → 落进度 → 收尾写台账
func (m *Manager) execute(ctx context.Context, id int64, argv []string, r *runner) {
	cfg, err := config.Parse(argv)
	if err != nil {
		m.fail(id, r, err)
		return
	}
	// 控制台模式下日志进缓冲区：无颜色、非静默（要看到阶段日志）
	log := logging.New(cfg.LogLevel, true, false)
	log.SetOutput(r.logs)
	defer log.Close()

	eng, err := engine.New(cfg, log)
	if err != nil {
		m.fail(id, r, err)
		return
	}
	defer eng.Close()

	if err := m.led.StartTask(id); err != nil {
		log.Error("更新任务状态失败: %v", err)
	}

	// 每条命中实时落台账：长扫描期间页面就能看到结果滚动出现
	eng.SetResultHook(func(res plugin.Result) {
		if _, _, err := m.led.Record(id, res); err != nil {
			log.Debug("写入台账失败: %v", err)
		}
		// 有结果就说明端口是开的：顺带把资产记下来，并补上 web 标题/指纹，
		// 这样资产清单里不只有 IP:PORT，还有"它是什么"。
		if host, port, ok := assetmeta.HostPort(res.Target, res.Port); ok {
			service := assetmeta.Service(res)
			if service == "" {
				service = portdb.PortDefaultProtocol(port)
			}
			if err := m.led.RecordAsset(id, host, port, service, assetmeta.Title(res)); err != nil {
				log.Debug("写入资产失败: %v", err)
			}
		}
	})
	// 端口扫描是资产发现的权威来源：即使该端口没有插件上报结果（比如只在 -m 单插件模式下过一遍端口），
	// 也要留下"开着"的记录。引擎在确认端口开放时回调。
	eng.SetAssetHook(func(host string, port int) {
		if err := m.led.RecordAsset(id, host, port, portdb.PortDefaultProtocol(port), ""); err != nil {
			log.Debug("写入资产失败: %v", err)
		}
	})

	done := make(chan struct{})
	var tickerWG sync.WaitGroup
	tickerWG.Add(1)
	go func() {
		defer tickerWG.Done()
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				p := eng.Progress()
				r.setProgress(p)
				_ = m.led.UpdateProgress(id, p.Hosts, p.Alive, p.Ports, p.Findings)
			}
		}
	}()

	runErr := eng.Run(ctx)
	close(done)
	// 等 ticker 退出再写收尾值：close(done) 只保证「下一个循环会返回」，
	// 已经进入 UpdateProgress 的那一次仍可能晚于 FinishTask 落库。
	tickerWG.Wait()

	p := eng.Progress()
	r.setProgress(p)

	status, errMsg := ledger.TaskDone, ""
	switch {
	case errors.Is(runErr, engine.ErrAborted) || ctx.Err() != nil:
		// 引擎把"扫描被中止"包成 ErrAborted 返回；控制台这边 ctx 一般先被取消，
		// 但收尾时机可能晚一拍，所以两个条件都要认，别记成 TaskFailed。
		status, errMsg = ledger.TaskStopped, "任务被手动停止"
	case runErr != nil:
		status, errMsg = ledger.TaskFailed, runErr.Error()
		log.Error("扫描异常: %v", runErr)
	}
	if err := m.led.FinishTask(id, status, errMsg, p.Hosts, p.Alive, p.Ports, p.Findings); err != nil {
		log.Error("收尾写台账失败: %v", err)
	}
	// 日志只在内存里，收尾时落一份到台账，任务结束后还能回看过程
	if err := m.led.SaveTaskLog(id, strings.Join(r.logs.Tail(400), "\n")); err != nil {
		log.Debug("保存任务日志失败: %v", err)
	}
	m.log.Info("任务 #%d 结束：%s（命中 %d 条）", id, status, p.Findings)
}

func (m *Manager) fail(id int64, r *runner, err error) {
	r.mu.Lock()
	r.stopErr = err.Error()
	r.mu.Unlock()
	_ = m.led.FinishTask(id, ledger.TaskFailed, err.Error(), 0, 0, 0, 0)
	_ = m.led.SaveTaskLog(id, strings.Join(r.logs.Tail(400), "\n"))
	m.log.Error("任务 #%d 启动失败: %v", id, err)
}

// Stop 停止任务
func (m *Manager) Stop(id int64) error {
	m.mu.Lock()
	r, ok := m.runs[id]
	m.mu.Unlock()
	if !ok {
		if task, err := m.led.Task(id); err == nil && (task.Status == ledger.TaskRunning || task.Status == ledger.TaskPending) {
			// 进程重启后遗留的"运行中"，直接收尾成 stopped
			return m.led.FinishTask(id, ledger.TaskStopped, "进程重启，任务已终止", task.Hosts, task.Alive, task.Ports, task.Findings)
		}
		return errors.New("任务不在运行中")
	}
	r.mu.Lock()
	cancel := r.cancel
	r.stopErr = "已发送停止信号"
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return nil
}

// StopAndWait 停任务并等执行协程收尾（删除任务前调用，避免后台还在往台账写）。
// 返回是否在超时前收尾完成。
func (m *Manager) StopAndWait(id int64, timeout time.Duration) bool {
	m.mu.Lock()
	r, ok := m.runs[id]
	m.mu.Unlock()
	if !ok {
		return true
	}
	r.mu.Lock()
	cancel, done := r.cancel, r.done
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done == nil {
		return true
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// StopAll 进程退出时终止全部任务
func (m *Manager) StopAll() {
	m.mu.Lock()
	runs := make([]*runner, 0, len(m.runs))
	for _, r := range m.runs {
		runs = append(runs, r)
	}
	m.mu.Unlock()
	for _, r := range runs {
		r.mu.Lock()
		cancel := r.cancel
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}
}

// IsRunning 任务是否还在内存里执行
func (m *Manager) IsRunning(id int64) bool {
	m.mu.Lock()
	_, ok := m.runs[id]
	m.mu.Unlock()
	return ok
}

// Progress 内存中的实时进度（没有则返回 false）
func (m *Manager) Progress(id int64) (engine.Progress, bool) {
	m.mu.Lock()
	r, ok := m.runs[id]
	m.mu.Unlock()
	if !ok {
		return engine.Progress{}, false
	}
	p, _ := r.snapshot()
	return p, true
}

// Snapshot 任务详情页用：进度 + 日志尾巴 + 是否还在跑
func (m *Manager) Snapshot(id int64) (engine.Progress, []string, bool, string) {
	m.mu.Lock()
	r, ok := m.runs[id]
	m.mu.Unlock()
	if !ok {
		return engine.Progress{}, nil, false, ""
	}
	p, logs := r.snapshot()
	r.mu.Lock()
	stopErr := r.stopErr
	r.mu.Unlock()
	return p, logs, true, stopErr
}

// CloseStale 把上次进程遗留的 pending/running 任务收尾，避免台账永远显示"运行中"
func (m *Manager) CloseStale() {
	n, err := m.led.CloseStale("控制台重启，任务已终止")
	if err != nil {
		m.log.Warning("清理遗留任务失败: %v", err)
		return
	}
	if n > 0 {
		m.log.Info("已把 %d 个遗留任务标记为 stopped", n)
	}
}

// ---------------------------------------------------------------- 导出

// taskResults 从台账还原某次扫描的 Result 列表（顺序与扫描时一致）
func (s *Server) taskResults(taskID int64) ([]plugin.Result, error) {
	occ, err := s.led.Occurrences(taskID)
	if err != nil {
		return nil, err
	}
	out := make([]plugin.Result, 0, len(occ))
	for _, o := range occ {
		if o.Result.Target == "" && o.Result.Title == "" {
			continue // 老记录/异常行：没有完整 Result 就跳过
		}
		out = append(out, o.Result)
	}
	return out, nil
}

// renderHTML 用 internal/report 渲染单文件报告（与 CLI -html 完全同款）
func renderHTML(recs []plugin.Result, task *ledger.Task) ([]byte, error) {
	meta := report.Meta{
		Version:   version.Version,
		Command:   task.Command,
		Mode:      task.Mode,
		StartedAt: task.StartedAt,
		EndedAt:   task.FinishedAt,
		Hosts:     task.Hosts,
		Ports:     task.Ports,
		Extra: map[string]string{
			"task":    fmt.Sprint(task.ID),
			"name":    task.Name,
			"alive":   fmt.Sprint(task.Alive),
			"results": fmt.Sprint(len(recs)),
			"source":  "web-console",
		},
	}
	return report.RenderHTML(recs, meta)
}
