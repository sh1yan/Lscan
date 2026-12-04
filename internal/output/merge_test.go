package output

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"
	"time"

	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

// 逐条 flush：进程被 kill -9 时，已经写出的结果必须还在文件里。
//
// 这条用例不真的 kill 进程，而是直接读文件——bufio 没 flush 时文件是空的。
func TestFlushEveryKeepsResultsOnDisk(t *testing.T) {
	log := logging.New(0, true, true)
	defer log.Close()

	path := filepath.Join(t.TempDir(), "out.txt")
	s, err := NewWithOptions(log, Options{TextFile: path, FlushEvery: 1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// 不调 Close：模拟"进程被杀，没走到收尾"
	s.Emit(result("10.0.0.1:80", "flush-check"))

	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("打开报告: %v", err)
	}
	defer f.Close()
	var lines int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines++
	}
	if lines != 1 {
		t.Fatalf("未 Close 时磁盘上应有 1 行（逐条 flush），实际 %d 行", lines)
	}
	_ = s.Close()
}

// FlushEvery=0 时保持旧行为：只在 Close 落盘。
// 这不是"更好的行为"，而是给超大结果量留的逃生口（每次 write(2) 也是成本）。
func TestFlushEveryZeroBuffers(t *testing.T) {
	log := logging.New(0, true, true)
	defer log.Close()

	path := filepath.Join(t.TempDir(), "out.txt")
	s, err := NewWithOptions(log, Options{TextFile: path, FlushEvery: 0})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	s.Emit(result("10.0.0.1:80", "buffered"))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("-flush 0 时不应立即落盘，实际 %d 字节", info.Size())
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	info, _ = os.Stat(path)
	if info.Size() == 0 {
		t.Fatal("Close 后应落盘")
	}
}

// 同一条发现（Key 相同）后来带上了更多 Data：不新增记录，而是把新字段并进去，
// 并且只打一行"补充"。早先的实现直接丢弃后到的那条，等于把补充信息吃掉。
func TestMergeEnrichesSameFinding(t *testing.T) {
	log := logging.New(0, true, true)
	defer log.Close()

	s, err := NewWithOptions(log, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	base := plugin.Result{
		Target: "10.0.0.9:80", Port: 80, Plugin: "webtitle",
		Kind: plugin.KindDiscovery, Severity: plugin.SeverityInfo,
		Title: "HTTP 服务",
	}
	s.Emit(base)

	enriched := base
	enriched.Data = map[string]any{"tech": "nginx", "title": "后台登录"}
	s.Emit(enriched)

	if got := s.Total(); got != 1 {
		t.Fatalf("Total = %d，同一发现应只计 1 条", got)
	}
	recs := s.Records()
	if len(recs) != 1 {
		t.Fatalf("Records = %d，应为 1", len(recs))
	}
	if recs[0].Data["tech"] != "nginx" {
		t.Fatalf("补充字段未并入: %+v", recs[0].Data)
	}
}

// 反过来：title 不同的两条是**两个发现**，不能合并。
// 同一台机器 80 端口上的两个不同漏洞，混成一条会直接丢一个。
func TestMergeDoesNotCollapseDistinctFindings(t *testing.T) {
	log := logging.New(0, true, true)
	defer log.Close()

	s, err := NewWithOptions(log, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	a := result("10.0.0.9:80", "漏洞 A")
	b := result("10.0.0.9:80", "漏洞 B")
	s.Emit(a)
	s.Emit(b)

	if got := s.Total(); got != 2 {
		t.Fatalf("Total = %d，两个不同 title 应是两条发现", got)
	}
}

// 合并时严重级别取更高者：后来被判定为更严重，报告里必须升级。
func TestMergeUpgradesSeverity(t *testing.T) {
	log := logging.New(0, true, true)
	defer log.Close()

	s, err := NewWithOptions(log, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	low := result("10.0.0.9:80", "同一个洞")
	low.Severity = plugin.SeverityLow
	high := low
	high.Severity = plugin.SeverityCritical
	s.Emit(low)
	s.Emit(high)

	recs := s.Records()
	if len(recs) != 1 {
		t.Fatalf("Records = %d", len(recs))
	}
	if recs[0].Severity != plugin.SeverityCritical {
		t.Fatalf("Severity = %s，应升级为 critical", recs[0].Severity)
	}
}

// NDJSON 是扁平结构：type/target/port/severity/username 这些常用过滤字段
// 必须在第一层，agent 侧才不用写嵌套解析。
func TestFlattenIsFlat(t *testing.T) {
	r := plugin.Result{
		Target: "10.0.0.5:3306", Port: 3306, Plugin: "mysql",
		Kind: plugin.KindAuth, Severity: plugin.SeverityHigh,
		Title: "MySQL 弱口令", Detail: "root/123456",
		Time: time.Now(),
		Data: map[string]any{
			"user": "root", "password": "123456", "service": "mysql",
			"banner": "5.7.30", "port_open_ms": 12,
		},
	}
	rec := flatten(r)
	if rec.User != "root" || rec.Pass != "123456" {
		t.Fatalf("user/pass 未提到第一层: %+v", rec)
	}
	if rec.Service != "mysql" || rec.Banner != "5.7.30" {
		t.Fatalf("service/banner 未提到第一层: %+v", rec)
	}
	if rec.Extra == "" {
		t.Fatal("其余字段应压进 extra")
	}
	// extra 里不应该重复已经提出来的字段
	if contains(rec.Extra, "username") || contains(rec.Extra, "banner") {
		t.Fatalf("extra 里重复了已提取的字段: %s", rec.Extra)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
