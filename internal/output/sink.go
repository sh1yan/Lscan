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
	seen     map[string]struct{}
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

	// OnEmit 结果回调（台账落库、控制台推送）。在锁外调用，允许回调里做 IO；
	// 回调必须并发安全（Emit 会被多个插件 goroutine 同时调用）。
	// 去重之后才会触发，即同一命中不会重复回调。
	OnEmit func(plugin.Result)
}

// maxRecords 内存中保留的结果上限（超出后仍会打印/落盘，只是不进汇总报告）
const maxRecords = 200000

// New 创建 Sink。textFile/jsonFile 为空表示不落盘。
func New(log *logging.Logger, textFile, jsonFile string, quiet bool) (*Sink, error) {
	s := &Sink{
		log:   log,
		seen:  make(map[string]struct{}, 1024),
		count: make(map[plugin.Severity]int),
		quiet: quiet,
	}
	if textFile != "" {
		if err := os.MkdirAll(filepath.Dir(textFile), 0o755); err != nil && filepath.Dir(textFile) != "." {
			return nil, err
		}
		f, err := os.OpenFile(textFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, fmt.Errorf("打开报告文件失败: %w", err)
		}
		s.text = f
		s.textBuf = bufio.NewWriterSize(f, 32*1024)
	}
	if jsonFile != "" {
		if err := os.MkdirAll(filepath.Dir(jsonFile), 0o755); err != nil && filepath.Dir(jsonFile) != "." {
			return nil, err
		}
		f, err := os.OpenFile(jsonFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, fmt.Errorf("打开 JSON 结果文件失败: %w", err)
		}
		s.jsonFile = f
		s.jsonEnc = json.NewEncoder(f)
	}
	return s, nil
}

// Emit 上报结果（并发安全、按内容去重）
func (s *Sink) Emit(r plugin.Result) {
	key := r.Key()

	// 1) 去重：只碰内存，临界区里没有任何 I/O。占位成功后才算"本条归我处理"。
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if _, dup := s.seen[key]; dup {
		s.mu.Unlock()
		return
	}
	s.seen[key] = struct{}{}
	hook := s.OnEmit
	s.mu.Unlock()

	// 2) 渲染与落盘：慢操作单独一把锁，不阻塞其它 goroutine 的去重。
	//
	// 统计放在写盘成功之后：早先版本先 total++/records 再落盘，Close 恰好
	// 插在中间时会"已计入但没写"，汇总说有 N 条、txt/jsonl 少几行。
	line := render(r)
	s.ioMu.Lock()
	if s.closed {
		// 已经关闭：本次不落盘、不计数、不回调，把去重占位退回去。
		s.ioMu.Unlock()
		s.mu.Lock()
		delete(s.seen, key)
		s.mu.Unlock()
		return
	}
	s.log.Always("%s", colorize(s.log, r.Severity, line))
	if s.textBuf != nil {
		_, _ = s.textBuf.WriteString(line + "\n")
	}
	if s.jsonEnc != nil {
		_ = s.jsonEnc.Encode(r)
	}
	s.ioMu.Unlock()

	// 3) 计数与快照：写盘已成功，这里只更新内存
	s.mu.Lock()
	s.total++
	s.count[r.Severity]++
	if len(s.records) < maxRecords {
		s.records = append(s.records, r)
	}
	s.mu.Unlock()

	// 4) 回调（台账落库）：同样在锁外
	if hook != nil {
		hook(r)
	}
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
