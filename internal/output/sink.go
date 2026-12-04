// Package output 负责结果的去重、渲染与持久化。
//
// 老版本把"打印"和"写文件"揉在 logger 里，且每次写入都 OpenFile 一次；
// 新版本拆成 Sink：插件只管 Emit(Result)，落地格式由 Sink 决定（文本 / JSONL）。
package output

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

// Sink 结果汇聚器
//
// 一把锁拆成两把：
//   - mu   只保护内存状态（去重表、计数、records 快照），临界区极短；
//   - ioMu 保护"渲染 + 打印 + 落盘"这段慢操作。
//
// 早期版本把两者合成一把锁，于是每来一条结果，所有插件的 Emit 都要排在
// 终端 I/O 后面——结果量大的时候整条结果通道的吞吐就锁死在 stdout 上。
type Sink struct {
	mu       sync.Mutex
	ioMu     sync.Mutex
	closed   bool
	log      *logging.Logger
	seen     map[string]int // 去重键 → records 下标（用于"同一条发现补充信息"时合并）
	text     *os.File
	textBuf  *bufio.Writer
	jsonFile *os.File
	jsonEnc  *json.Encoder
	count    map[plugin.Severity]int
	total    int
	quiet    bool
	// records 保留全部结果，供收尾生成 HTML/JSON 汇总报告。
	// 内网扫描单次结果量通常有限，这里再做一层上限保护，避免超大扫描把内存吃满。
	records []plugin.Result

	// 合并语义（不用单独的 mergeIdx，直接复用 seen）：
	//
	// 去重键完全相同的两条记录，不一定是"重复上报"——很可能是**同一条发现、
	// 后到的那条信息更全**：第一次只报了 title，第二次带上了 Data 里的 tech/version。
	// 早先的实现直接丢弃后者，等于把补充信息吃掉了；现在改为把新字段并进已有记录
	// （fscan 的 CalculateCompleteness 思路），并只打一行"补充"而不是重复整条。
	//
	// 反过来，title 不同的两条**不合并**：同一台机器 80 端口上的两个不同漏洞，
	// 是两个发现，不是一条发现的两个版本。

	// flushEvery 每多少条 flush 一次文本缓冲。1 = 每条。
	//
	// bufio 的默认行为是攒满 32KB 才写，进程被 kill -9 / OOM 时缓冲区里的结果
	// 全部蒸发——扫了 8 小时，txt 里一条都没有。这是最伤的失败模式，
	// 而每条 flush 只是一次 write(2)，相对扫描本身的 RPS 完全可以忽略。
	flushEvery int
	// emitted 已落盘条数（用于按 flushEvery 节流）
	emitted int

	// ndjson 为真时把命中按扁平 NDJSON 打到 stdout（供 agent / jq 消费）
	ndjson bool

	// OnEmit 结果回调（台账落库、控制台推送）。在锁外调用，允许回调里做 IO；
	// 回调必须并发安全（Emit 会被多个插件 goroutine 同时调用）。
	// 去重之后才会触发，即同一命中不会重复回调。
	OnEmit func(plugin.Result)
}

// Options Sink 构造参数
type Options struct {
	TextFile   string
	JSONFile   string
	Quiet      bool
	FlushEvery int  // 0 = 只在 Close 时落盘；1 = 每条
	NDJSON     bool // 扁平 NDJSON 到 stdout
}

// maxRecords 内存中保留的结果上限（超出后仍会打印/落盘，只是不进汇总报告）
const maxRecords = 200000

// New 创建 Sink。textFile/jsonFile 为空表示不落盘。
func New(log *logging.Logger, textFile, jsonFile string, quiet bool) (*Sink, error) {
	return NewWithOptions(log, Options{
		TextFile:   textFile,
		JSONFile:   jsonFile,
		Quiet:      quiet,
		FlushEvery: 1,
	})
}

// NewWithOptions 创建 Sink（带 flush 策略与 NDJSON 开关）
func NewWithOptions(log *logging.Logger, opt Options) (*Sink, error) {
	s := &Sink{
		log:        log,
		seen:       make(map[string]int, 1024),
		count:      make(map[plugin.Severity]int),
		quiet:      opt.Quiet,
		flushEvery: opt.FlushEvery,
		ndjson:     opt.NDJSON,
	}
	if opt.TextFile != "" {
		if err := os.MkdirAll(filepath.Dir(opt.TextFile), 0o755); err != nil && filepath.Dir(opt.TextFile) != "." {
			return nil, err
		}
		f, err := os.OpenFile(opt.TextFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return nil, fmt.Errorf("打开报告文件失败: %w", err)
		}
		s.text = f
		s.textBuf = bufio.NewWriterSize(f, 32*1024)
	}
	if opt.JSONFile != "" {
		if err := os.MkdirAll(filepath.Dir(opt.JSONFile), 0o755); err != nil && filepath.Dir(opt.JSONFile) != "." {
			return nil, err
		}
		f, err := os.OpenFile(opt.JSONFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return nil, fmt.Errorf("打开 JSON 结果文件失败: %w", err)
		}
		s.jsonFile = f
		s.jsonEnc = json.NewEncoder(f)
	}
	return s, nil
}

// mergeKey 同一处发现的粗粒度标识
//
//lint:ignore U1000 预留：按粗粒度键归并 Result
func mergeKey(r plugin.Result) string {
	return fmt.Sprintf("%s|%d|%s", r.Target, r.Port, r.Plugin)
}

// Emit 上报结果（并发安全、按内容去重）
func (s *Sink) Emit(r plugin.Result) {
	key := r.Key()

	// 1) 去重与合并判定：只碰内存，临界区里没有任何 I/O。
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if idx, dup := s.seen[key]; dup {
		// 键完全相同：可能是重复上报，也可能是同一条发现的新版本（信息更全）
		var cur plugin.Result
		if idx >= 0 && idx < len(s.records) {
			cur = s.records[idx]
		}
		merged, gained := mergeResult(cur, r)
		if !gained {
			s.mu.Unlock()
			return // 没有任何新信息，连行都不必打
		}
		if idx >= 0 && idx < len(s.records) {
			s.records[idx] = merged
		}
		hook := s.OnEmit
		s.mu.Unlock()
		// 只把"新增的那部分"打出去，避免整条记录重复刷屏
		s.writeSupplement(r)
		if s.ndjson {
			s.writeNDJSON(merged)
		}
		if hook != nil {
			hook(merged)
		}
		return
	}

	hook := s.OnEmit
	idx := -1
	if len(s.records) < maxRecords {
		s.records = append(s.records, r)
		idx = len(s.records) - 1
	}
	s.seen[key] = idx
	s.mu.Unlock()

	// 2) 渲染与落盘：慢操作单独一把锁，不阻塞其它 goroutine 的去重。
	//
	// 统计放在写盘成功之后：早先版本先 total++/records 再落盘，Close 恰好
	// 插在中间时会"已计入但没写"，汇总说有 N 条、txt/jsonl 少几行。
	written := s.writeResult(r)
	if s.ndjson {
		s.writeNDJSON(r)
	}

	// 3) 计数：**只有真落了盘才计数**。
	// 早先的写法是"先计数再写"，Close 恰好插在中间时会出现
	// "汇总说有 N 条、txt/jsonl 只有 M 行"——报告自相矛盾比少几条更糟。
	if !written {
		s.mu.Lock()
		delete(s.seen, key)
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.total++
	s.count[r.Severity]++
	s.mu.Unlock()

	// 4) 回调（台账落库）：同样在锁外
	if hook != nil {
		hook(r)
	}
}

// writeResult 把一条完整结果打到终端 + txt + JSONL，并按策略 flush。
// 返回 false 表示 Sink 已关闭、本条没落盘（调用方不能把它计入统计）。
func (s *Sink) writeResult(r plugin.Result) bool {
	line := render(r)
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	if s.closed {
		return false
	}
	s.log.Always("%s", colorize(s.log, r.Severity, line))
	if s.textBuf != nil {
		_, _ = s.textBuf.WriteString(line + "\n")
	}
	if s.jsonEnc != nil {
		_ = s.jsonEnc.Encode(r)
	}
	s.emitted++
	s.maybeFlushLocked()
	return true
}

// writeSupplement 写一条"补充信息"行（不重复整条记录，也不进 JSONL——
// JSONL 里同一处发现只有一条合并后的记录）。
func (s *Sink) writeSupplement(r plugin.Result) {
	line := renderSupplement(r)
	if line == "" {
		return
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	if s.closed {
		return
	}
	s.log.Always("%s", colorize(s.log, r.Severity, line))
	if s.textBuf != nil {
		_, _ = s.textBuf.WriteString(line + "\n")
	}
	s.emitted++
	s.maybeFlushLocked()
}

// maybeFlushLocked 按 flushEvery 策略刷缓冲。调用方必须持有 ioMu。
func (s *Sink) maybeFlushLocked() {
	if s.textBuf == nil || s.flushEvery <= 0 {
		return
	}
	if s.emitted%s.flushEvery != 0 {
		return
	}
	_ = s.textBuf.Flush()
}

// writeNDJSON 输出一行扁平 NDJSON。
func (s *Sink) writeNDJSON(r plugin.Result) {
	rec := flatten(r)
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	if s.closed {
		return
	}
	fmt.Fprintln(os.Stdout, string(data))
}

// Records 返回结果快照（供报告生成）
func (s *Sink) Records() []plugin.Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]plugin.Result, len(s.records))
	copy(out, s.records)
	return out
}

// Total 已上报结果数
func (s *Sink) Total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

// Summary 返回按等级统计的结果数
func (s *Sink) Summary() map[plugin.Severity]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[plugin.Severity]int, len(s.count))
	for k, v := range s.count {
		out[k] = v
	}
	return out
}

// Close 落盘并关闭。
//
// 与 Emit 互斥：先把 closed 置上（后续 Emit 直接返回），再 flush/close，
// 避免"关文件的同时还有 goroutine 在写"这种只在退出瞬间出现的偶发错误。
func (s *Sink) Close() error {
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	var err error
	if s.textBuf != nil {
		err = s.textBuf.Flush()
	}
	if s.text != nil {
		_ = s.text.Close()
	}
	if s.jsonFile != nil {
		_ = s.jsonFile.Close()
	}
	return err
}

// render 生成一行便于 grep 的文本
func render(r plugin.Result) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("[%s] %-22s ", time.Now().Format("2006.1.2 15:04:05"), r.Target))
	b.WriteString(fmt.Sprintf("plugin=%-10s ", r.Plugin))
	b.WriteString(fmt.Sprintf("sev=%-8s ", string(r.Severity)))
	b.WriteString(r.Title)
	if r.Detail != "" {
		b.WriteString("    ")
		b.WriteString(r.Detail)
	}
	if len(r.Data) > 0 {
		keys := make([]string, 0, len(r.Data))
		for k := range r.Data {
			keys = append(keys, k)
		}
		// 保持稳定输出
		sortStrings(keys)
		for _, k := range keys {
			// 控制台只保留单行、短值：PoC 证据（request/response）动辄几十行，
			// 打进终端会把结果淹没；完整内容在 JSONL / 报告里。
			b.WriteString(fmt.Sprintf(" %s=%s", k, shortValue(k, r.Data[k])))
		}
	}
	return b.String()
}

// shortValue 把任意值压成单行短文本（控制台展示用）
func shortValue(key string, v any) string {
	var text string
	switch x := v.(type) {
	case string:
		text = x
	case []byte:
		text = string(x)
	default:
		text = fmt.Sprintf("%v", v)
	}
	text = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(text)
	text = strings.Join(strings.Fields(text), " ")
	limit := 120
	if key == "request" || key == "response" {
		limit = 60
	}
	if len(text) > limit {
		text = text[:limit] + "…"
	}
	return text
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func colorize(log *logging.Logger, sev plugin.Severity, line string) string {
	switch sev {
	case plugin.SeverityCritical, plugin.SeverityHigh:
		return logging.LightRed(line)
	case plugin.SeverityMedium:
		return logging.LightYellow(line)
	case plugin.SeverityLow:
		return logging.LightCyan(line)
	default:
		return logging.LightGreen(line)
	}
}
