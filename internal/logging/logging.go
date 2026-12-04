// Package logging 提供并发安全的结构化日志。
//
// 与老版本的区别：
//  1. 老版本每写一行日志都 os.OpenFile 一次，高并发扫描时是明显的 syscall 热点；
//     这里用 bufio.Writer + 定时 flush，只开一次文件；
//  2. 老版本用包级变量保存等级/是否写文件，插件并发执行时会出现串扰；
//  3. 老版本每 10s 调用一次 debug.FreeOSMemory()，直接把 GC 打成 STW 抖动，这里删除。
package logging

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gookit/color"
)

// Level 日志等级
type Level int

const (
	LevelFatal Level = iota
	LevelError
	LevelInfo
	LevelWarning
	LevelDebug
	LevelVerbose
)

// 颜色渲染器
var (
	Red         = color.Red.Render
	Cyan        = color.Cyan.Render
	Yellow      = color.Yellow.Render
	White       = color.White.Render
	Blue        = color.Blue.Render
	LightRed    = color.Style{color.Red, color.OpBold}.Render
	LightGreen  = color.Style{color.Green, color.OpBold}.Render
	LightWhite  = color.Style{color.White, color.OpBold}.Render
	LightCyan   = color.Style{color.Cyan, color.OpBold}.Render
	LightYellow = color.Style{color.Yellow, color.OpBold}.Render
	LightBlue   = color.Style{color.Blue, color.OpBold}.Render
	Purple      = color.Style{color.Magenta, color.OpBold}.Render
)

var ansiRe = regexp.MustCompile("[\u001B\u009B][[\\]()#;?]*(?:(?:(?:[a-zA-Z\\d]*(?:;[a-zA-Z\\d]*)*)?\u0007)|(?:(?:\\d{1,4}(?:;\\d{0,4})*)?[\\dA-PRZcf-ntqry=><~]))")

// Clean 去除 ANSI 颜色控制符
func Clean(s string) string { return ansiRe.ReplaceAllString(s, "") }

// Logger 并发安全日志器
type Logger struct {
	mu      sync.Mutex
	out     io.Writer
	level   Level
	noColor bool
	quiet   bool

	file    *os.File
	buf     *bufio.Writer
	closed  bool
	ticker  *time.Ticker
	done    chan struct{}
	flushWG sync.WaitGroup
}

// New 创建日志器。level 0-5，quiet 为真时仅输出命中结果（Info/Success）。
func New(level int, noColor, quiet bool) *Logger {
	l := &Logger{
		out:     os.Stdout,
		level:   Level(level),
		noColor: noColor || !color.Enable,
		quiet:   quiet,
	}
	return l
}

// SetOutput 替换标准输出（测试用）
func (l *Logger) SetOutput(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out = w
}

// OpenFile 打开报告文件；后续 Info/Success 级别日志会同时落盘
func (l *Logger) OpenFile(name string) error {
	if name == "" {
		return nil
	}
	if dir := filepath.Dir(name); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	// 重复调用 OpenFile 时先把旧的后台 flusher 停掉：否则两个 flusher 会抢
	// 同一把 buf/file，旧 ticker 也不会被回收。
	l.detachIO()
	l.mu.Lock()
	l.file = f
	l.buf = bufio.NewWriterSize(f, 64*1024)
	l.closed = false
	l.ticker = time.NewTicker(2 * time.Second)
	l.done = make(chan struct{})
	ticker, done := l.ticker, l.done
	l.flushWG.Add(1)
	l.mu.Unlock()
	go l.flusher(ticker, done)
	return nil
}

func (l *Logger) flusher(ticker *time.Ticker, done <-chan struct{}) {
	defer l.flushWG.Done()
	for {
		select {
		case <-ticker.C:
			l.mu.Lock()
			if l.buf != nil {
				_ = l.buf.Flush()
			}
			l.mu.Unlock()
		case <-done:
			return
		}
	}
}

// detachIO 摘掉当前输出文件并等待 flusher 退出。
//
// 调用方不得持有 l.mu：flusher 在退出前还会抢一次 l.mu 做最后一次 flush，
// 持锁等待就是死锁。返回后旧 buf/file 已经被 flush + close。
func (l *Logger) detachIO() {
	l.mu.Lock()
	buf, f := l.buf, l.file
	ticker, done := l.ticker, l.done
	l.buf, l.file, l.ticker, l.done = nil, nil, nil, nil
	l.mu.Unlock()
	if ticker != nil {
		ticker.Stop()
		close(done)
		l.flushWG.Wait()
	}
	if buf != nil {
		_ = buf.Flush()
	}
	if f != nil {
		_ = f.Close()
	}
}

// Close 落盘并关闭文件（可重复调用）
func (l *Logger) Close() {
	l.mu.Lock()
	if l.closed && l.file == nil && l.ticker == nil {
		l.mu.Unlock()
		return
	}
	l.closed = true
	l.mu.Unlock()
	l.detachIO()
}

// Level 返回当前等级
func (l *Logger) Level() Level {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.level
}

func now() string { return time.Now().Format("2006.1.2 15:04:05") }

// log 内部统一出口。isResult 为真的日志（命中结果）在 quiet 模式下也输出。
//
// ERROR 是"这次为什么失败"的唯一出口：-q 与 -logl 0 都不能把它压掉。
// 压掉的后果是进程以非 0 退出却一行输出都没有，脚本/agent 侧只能拿到一个
// 退出码，既没法记日志也没法区分「扫到 0 条」和「参数/环境错了」。
// 因此这里对 ERROR（含 Fatal）单独放行，其余等级仍按 -logl / -q 过滤。
func (l *Logger) log(lvl Level, tag string, isResult bool, format string, args ...any) {
	l.mu.Lock()
	always := lvl <= LevelError
	if !always && lvl > l.level {
		l.mu.Unlock()
		return
	}
	detail := fmt.Sprintf(format, args...)
	if !always && l.quiet && !isResult {
		l.mu.Unlock()
		return
	}
	line := fmt.Sprintf("[%s] [%s] %s", Cyan(now()), tag, detail)
	if l.noColor {
		line = Clean(line)
	}
	fmt.Fprintln(l.out, line)
	if l.buf != nil && !l.closed && lvl <= LevelInfo {
		_, _ = l.buf.WriteString(Clean(line) + "\n")
	}
	l.mu.Unlock()
}

// Always 无条件输出（结果命中、插件清单等），不受 quiet 影响
func (l *Logger) Always(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	line := fmt.Sprintf(format, args...)
	if l.noColor {
		line = Clean(line)
	}
	fmt.Fprintln(l.out, line)
	if l.buf != nil && !l.closed {
		_, _ = l.buf.WriteString(Clean(line) + "\n")
	}
}

// Raw 输出不带等级前缀的原始行（banner、表格等），quiet 模式下静默
func (l *Logger) Raw(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.quiet {
		return
	}
	line := fmt.Sprintf(format, args...)
	if l.noColor {
		line = Clean(line)
	}
	fmt.Fprintln(l.out, line)
	if l.buf != nil && !l.closed {
		_, _ = l.buf.WriteString(Clean(line) + "\n")
	}
}

// Debug 调试
func (l *Logger) Debug(format string, args ...any) {
	l.log(LevelDebug, LightWhite("DEBUG"), false, format, args...)
}

// Info 普通信息
func (l *Logger) Info(format string, args ...any) {
	l.log(LevelInfo, LightBlue("INFO"), false, format, args...)
}

// Success 命中/成功
func (l *Logger) Success(format string, args ...any) {
	l.log(LevelInfo, LightGreen("+"), true, format, args...)
}

// Warning 告警
func (l *Logger) Warning(format string, args ...any) {
	l.log(LevelWarning, LightYellow("WARN"), false, format, args...)
}

// Error 错误
func (l *Logger) Error(format string, args ...any) {
	l.log(LevelError, LightRed("ERROR"), false, format, args...)
}

// Failed 失败（低噪声，默认可见）
func (l *Logger) Failed(format string, args ...any) {
	l.log(LevelInfo, LightRed("-"), false, format, args...)
}

// Verbose 最详细
func (l *Logger) Verbose(format string, args ...any) {
	l.log(LevelVerbose, LightCyan("VERBOSE"), false, format, args...)
}

// Colorize 供外部统一着色
func (l *Logger) Colorize(s string) string {
	if l.noColor {
		return Clean(s)
	}
	return s
}

// Space 生成缩进空格，替代老版本的 CreatShowSpaceOne/Two
func Space(level int) string { return strings.Repeat(" ", 18+level*4) }
