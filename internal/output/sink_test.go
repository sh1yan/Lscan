package output

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

func newSink(t *testing.T, textFile, jsonFile string) *Sink {
	t.Helper()
	log := logging.New(0, true, true) // 静默：测试里不要把结果打到终端
	s, err := New(log, textFile, jsonFile, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func result(target, title string) plugin.Result {
	return plugin.Result{
		Target:   target,
		Port:     80,
		Plugin:   "webtitle",
		Kind:     plugin.KindDiscovery,
		Severity: plugin.SeverityInfo,
		Title:    title,
	}
}

// 同一命中重复上报只算一次，Total/Summary/Records 三处必须一致。
func TestEmitDedupes(t *testing.T) {
	s := newSink(t, "", "")
	r := result("10.0.0.1:80", "nginx")
	s.Emit(r)
	s.Emit(r)
	s.Emit(r)

	if got := s.Total(); got != 1 {
		t.Fatalf("Total = %d, want 1", got)
	}
	if got := s.Summary()[plugin.SeverityInfo]; got != 1 {
		t.Fatalf("Summary[info] = %d, want 1", got)
	}
	if got := len(s.Records()); got != 1 {
		t.Fatalf("Records = %d, want 1", got)
	}
}

// 只有去重后的第一次上报才触发 OnEmit（台账靠它落库，重复回调会重复计数）。
func TestOnEmitOnlyForNewResults(t *testing.T) {
	s := newSink(t, "", "")
	var n int32
	s.OnEmit = func(plugin.Result) { atomic.AddInt32(&n, 1) }

	s.Emit(result("10.0.0.2:80", "a"))
	s.Emit(result("10.0.0.2:80", "a"))
	s.Emit(result("10.0.0.2:80", "b"))

	if got := atomic.LoadInt32(&n); got != 2 {
		t.Fatalf("OnEmit 调用 %d 次, want 2", got)
	}
}

// 并发 Emit（插件 goroutine 的真实用法）：去重必须精确，且不能有数据竞争。
// 用 -race 跑这条用例才有效。
func TestEmitConcurrent(t *testing.T) {
	s := newSink(t, "", "")
	const workers, perWorker = 32, 50
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				s.Emit(result("10.0.0.3:80", "same"))
				s.Emit(result("10.0.0.4:80", string(rune('a'+i%26))))
			}
		}(w)
	}
	wg.Wait()

	// 26 条不同的 title + 1 条重复的 same
	if got, want := s.Total(), 27; got != want {
		t.Fatalf("Total = %d, want %d", got, want)
	}
	if got := len(s.Records()); got != 27 {
		t.Fatalf("Records = %d, want 27", got)
	}
}

// 文本报告与 JSONL 必须都落盘，且 JSONL 每行可独立解析。
func TestEmitWritesFiles(t *testing.T) {
	dir := t.TempDir()
	textPath := filepath.Join(dir, "sub", "out.txt") // 顺带验证自动建目录
	jsonPath := filepath.Join(dir, "sub", "out.jsonl")
	s := newSink(t, textPath, jsonPath)

	s.Emit(result("10.0.0.5:22", "ssh"))
	s.Emit(result("10.0.0.6:3306", "mysql"))
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	text, err := os.ReadFile(textPath)
	if err != nil {
		t.Fatalf("读文本报告: %v", err)
	}
	if len(text) == 0 {
		t.Fatal("文本报告为空")
	}

	f, err := os.Open(jsonPath)
	if err != nil {
		t.Fatalf("读 JSONL: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	var lines int
	for sc.Scan() {
		lines++
		var r plugin.Result
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("第 %d 行不是合法 JSON: %v", lines, err)
		}
		if r.Plugin == "" || r.Target == "" {
			t.Fatalf("第 %d 行缺字段: %+v", lines, r)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("扫描 JSONL: %v", err)
	}
	if lines != 2 {
		t.Fatalf("JSONL 行数 = %d, want 2", lines)
	}
}

// 写文件失败要在 New 时立刻报错，而不是扫描跑了十分钟才发现报告写不出去。
func TestNewFailsOnUnwritablePath(t *testing.T) {
	log := logging.New(0, true, true)
	s, err := New(log, "/dev/null/nope/out.txt", "", true)
	if err == nil {
		_ = s.Close()
		t.Fatal("期望打开报告文件失败，实际成功")
	}
}

func TestRecordsIsSnapshot(t *testing.T) {
	s := newSink(t, "", "")
	s.Emit(result("10.0.0.7:80", "x"))
	snap := s.Records()
	snap[0].Title = "被调用方改掉"
	if s.Records()[0].Title != "x" {
		t.Fatal("Records 返回了内部切片，调用方能篡改 Sink 状态")
	}
}

func TestShortValueTruncates(t *testing.T) {
	long := ""
	for i := 0; i < 400; i++ {
		long += "x"
	}
	got := shortValue("other", long)
	if len([]rune(got)) > 121 { // 120 + 省略号
		t.Fatalf("shortValue 未截断: %d", len([]rune(got)))
	}
	if v := shortValue("request", "a\nb\r\nc\td"); v != "a b c d" {
		t.Fatalf("shortValue 未压成单行: %q", v)
	}
}

// Close 与并发 Emit 同时发生不能写已关闭的文件，也不能 panic。
func TestCloseDuringEmit(t *testing.T) {
	dir := t.TempDir()
	s := newSink(t, filepath.Join(dir, "o.txt"), filepath.Join(dir, "o.jsonl"))

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				s.Emit(result("10.0.0.9:80", string(rune('a'+w))+string(rune('0'+i%10))))
			}
		}(w)
	}
	// 扫到一半就关
	go func() { _ = s.Close() }()
	wg.Wait()
	_ = s.Close() // 重复 Close 必须安全
}

// Emit 的吞吐不应该被终端/文件 I/O 串行化到一把锁上。
func BenchmarkEmitParallel(b *testing.B) {
	log := logging.New(0, true, true)
	s, err := New(log, "", "", true)
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	defer s.Close()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			i++
			s.Emit(plugin.Result{
				Target:   "10.0.0.1:80",
				Port:     80,
				Plugin:   "webtitle",
				Severity: plugin.SeverityInfo,
				Title:    string(rune('a' + i%26)),
			})
		}
	})
}

// TestEmitAndCloseNoLoss 关停瞬间不能"计了数却没落盘"。
//
// 早期版本在 mu 内先 total++/records 再拿 ioMu 落盘；Close 恰好插在两者之间时，
// 结果被计入汇总（Total/Summary）却没有写进 txt/jsonl —— 报告说 N 条，文件少几行。
// 这条用例在旧实现上第 1~2 轮就会出 total != lines。
func TestEmitAndCloseNoLoss(t *testing.T) {
	log := logging.New(0, true, true)
	defer log.Close()
	for iter := 0; iter < 200; iter++ {
		path := filepath.Join(t.TempDir(), "r.jsonl")
		s, err := New(log, "", path, true)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				for i := 0; i < 30; i++ {
					s.Emit(result("10.0.0."+strconv.Itoa(g), "t-"+strconv.Itoa(iter)+"-"+strconv.Itoa(g)+"-"+strconv.Itoa(i)))
				}
			}(g)
		}
		go func() {
			time.Sleep(time.Duration(iter%5) * 20 * time.Microsecond)
			_ = s.Close()
		}()
		wg.Wait()

		total := s.Total()
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("打开 JSONL 失败: %v", err)
		}
		lines := 0
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			lines++
		}
		_ = f.Close()
		if total != lines {
			t.Fatalf("iter=%d: Total=%d 但 JSONL 只有 %d 行（差值 %d）", iter, total, lines, total-lines)
		}
	}
}
