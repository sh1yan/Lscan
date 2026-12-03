package netx

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestResumeRoundTrip 写→读 round-trip：主机完成标记、开放端口、cursor 都要能读回来。
func TestResumeRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.resume")
	sig := PortScanSignature([]string{"10.0.0.5"}, []int{22, 445}, nil)

	pr, err := OpenPortResume(path, sig, PortOrderSignature([]string{"10.0.0.5"}), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.markOpen("10.0.0.5", 445)
	pr.markHost("10.0.0.5")
	pr.setCursor(2)
	pr.Close()

	pr2, err := OpenPortResume(path, sig, PortOrderSignature([]string{"10.0.0.5"}), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pr2.Close()
	st := pr2.Stats()
	if !st.Resumed {
		t.Fatal("应识别为续扫")
	}
	if st.Hosts != 1 || st.Opens != 1 {
		t.Fatalf("统计错误: %+v", st)
	}
	if ports := st.OpensByHost["10.0.0.5"]; len(ports) != 1 || ports[0] != 445 {
		t.Fatalf("恢复的开放端口错误: %v", ports)
	}
	if got := pr2.Cursor(); got != 2 {
		t.Fatalf("cursor=%d, want 2", got)
	}
	if !pr2.HostDone("10.0.0.5") {
		t.Fatal("主机完成标记丢失")
	}
	if pr2.HostDone("10.0.0.6") {
		t.Fatal("未扫过的主机不应被标记完成")
	}
}

// TestResumeSignatureMismatch 签名不匹配必须报错并给出可操作提示，
// 绝不能静默忽略把上一批目标的结果混进来。
func TestResumeSignatureMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.resume")
	sig := PortScanSignature([]string{"10.0.0.5"}, []int{22}, nil)
	pr, err := OpenPortResume(path, sig, PortOrderSignature([]string{"10.0.0.5"}), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.markHost("10.0.0.5")
	pr.Close()

	other := PortScanSignature([]string{"10.0.0.5", "10.0.0.6"}, []int{22}, nil)
	_, err = OpenPortResume(path, other, PortOrderSignature([]string{"10.0.0.5"}), 2, nil)
	if err == nil {
		t.Fatal("签名不匹配应报错")
	}
	if !strings.Contains(err.Error(), "删除该文件或换一个路径") {
		t.Fatalf("错误信息缺少操作指引: %v", err)
	}
	// 探测总数不同但签名相同（理论上不会发生）也应报错，这里用同签名不同 total 验证兜底
	if _, err := OpenPortResume(path, sig, PortOrderSignature([]string{"10.0.0.5"}), 99, nil); err == nil {
		t.Fatal("total 不一致应报错")
	}
}

// TestResumeSkipsHostsAndCursor 扫描层必须按 host 记录 + cursor 跳过任务，
// 并且把 open 端口回填进结果（不重扫已完成主机）。
func TestResumeSkipsHostsAndCursor(t *testing.T) {
	hosts := []string{"10.0.0.1", "10.0.0.2"}
	ports := []int{1, 2, 3, 4}
	total := int64(len(hosts) * len(ports))
	path := filepath.Join(t.TempDir(), "scan.resume")
	sig := PortScanSignature(hosts, ports, nil)

	// 预置进度：第 1 台主机扫完，cursor=5（即 host1 的 4 个 + host2 的第 1 个任务）
	pr, err := OpenPortResume(path, sig, PortOrderSignature(hosts), total, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.markHost(hosts[0])
	pr.markOpen(hosts[0], 3)
	pr.setCursor(5)
	pr.Close()

	d := dialTestDialer()
	defer d.Limiter().Close()

	var calls int64
	var logs []string
	res, err := d.ScanPortsStates(context.Background(), hosts, ports, PortScanOptions{
		Threads:    2,
		Timeout:    50 * time.Millisecond,
		ResumeFile: path,
		DialFn: func(context.Context, string, time.Duration) (net.Conn, error) {
			atomic.AddInt64(&calls, 1)
			return nil, refusedErr{}
		},
		Logf: func(format string, args ...any) {
			logs = append(logs, fmt.Sprintf(format, args...))
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 总共 8 个任务，跳过 5 个（cursor），只剩 host2 的 3 个
	if got := atomic.LoadInt64(&calls); got != 3 {
		t.Fatalf("实际探测 %d 次, want 3（cursor=5 应跳过前 5 个任务）", got)
	}
	if res.Total != total || res.Probes != 3 {
		t.Fatalf("Total=%d Probes=%d, want %d/3", res.Total, res.Probes, total)
	}
	// 已记录的开放端口应被回填
	if got := res.Open[hosts[0]]; len(got) != 1 || got[0] != 3 {
		t.Fatalf("恢复的开放端口未回填: %v", res.Open[hosts[0]])
	}
	if res.Restored != 1 {
		t.Fatalf("Restored=%d, want 1", res.Restored)
	}
	var sawSkip bool
	for _, line := range logs {
		if strings.Contains(line, "跳过 1 台主机 / 5 个探测") {
			sawSkip = true
		}
	}
	if !sawSkip {
		t.Fatalf("缺少续扫日志，实际日志: %v", logs)
	}

	// 扫描结束后再打开：两台主机都完成，cursor 推到底
	pr2, err := OpenPortResume(path, sig, PortOrderSignature(hosts), total, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pr2.Close()
	if !pr2.HostDone(hosts[1]) || pr2.Cursor() != total {
		t.Fatalf("扫描结束未落盘: hosts=%v cursor=%d", pr2.Stats().Hosts, pr2.Cursor())
	}
}

// TestResumeRestoresOpenPorts 已完成主机的开放端口必须直接回填，且不再发起探测。
func TestResumeRestoresOpenPorts(t *testing.T) {
	hosts := []string{"10.0.0.5"}
	ports := []int{445, 8080}
	path := filepath.Join(t.TempDir(), "scan.resume")
	sig := PortScanSignature(hosts, ports, nil)

	pr, err := OpenPortResume(path, sig, PortOrderSignature(hosts), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.markOpen("10.0.0.5", 445)
	pr.markHost("10.0.0.5")
	pr.setCursor(2)
	pr.Close()

	d := dialTestDialer()
	defer d.Limiter().Close()

	var calls int64
	var opened []int
	res, err := d.ScanPortsStates(context.Background(), hosts, ports, PortScanOptions{
		Threads:    1,
		Timeout:    50 * time.Millisecond,
		ResumeFile: path,
		DialFn: func(context.Context, string, time.Duration) (net.Conn, error) {
			atomic.AddInt64(&calls, 1)
			return nil, refusedErr{}
		},
	}, func(host string, port int) {
		opened = append(opened, port)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&calls); got != 0 {
		t.Fatalf("已完成主机被重扫: calls=%d", got)
	}
	if got := res.Open["10.0.0.5"]; len(got) != 1 || got[0] != 445 {
		t.Fatalf("开放端口未恢复: %v", got)
	}
	if len(opened) != 1 || opened[0] != 445 {
		t.Fatalf("onOpen 未对恢复的开放端口触发: %v", opened)
	}
	if res.Counts[StateOpen] != 1 {
		t.Fatalf("Counts[open]=%d, want 1", res.Counts[StateOpen])
	}
}

// TestResumeTruncatedTail 崩溃留下的半行必须被丢弃并截断，后续追加仍可解析。
func TestResumeTruncatedTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.resume")
	sig := PortScanSignature([]string{"h1", "h2"}, []int{80}, nil)
	pr, err := OpenPortResume(path, sig, PortOrderSignature([]string{"h1", "h2"}), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.markHost("h1")
	pr.Close()

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"kind":"host","host":"h2`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	pr2, err := OpenPortResume(path, sig, PortOrderSignature([]string{"h1", "h2"}), 2, nil)
	if err != nil {
		t.Fatalf("半行不应导致整个断点文件不可用: %v", err)
	}
	if !pr2.HostDone("h1") {
		t.Fatal("坏行之前的记录应保留")
	}
	if pr2.HostDone("h2") {
		t.Fatal("半行不应被当成有效记录")
	}
	pr2.markHost("h2")
	pr2.Close()

	pr3, err := OpenPortResume(path, sig, PortOrderSignature([]string{"h1", "h2"}), 2, nil)
	if err != nil {
		t.Fatalf("截断后追加的记录解析失败: %v", err)
	}
	defer pr3.Close()
	if !pr3.HostDone("h2") {
		t.Fatal("截断后追加的 host 记录丢失")
	}
}

// TestResumeRejectsHostReorder 回归：断点签名对主机排序后取哈希，但 cursor 是
// 「位置」索引。同一批目标换个顺序续扫时，cursor 前缀会落在别的主机上，
// 造成静默漏扫（A 没扫却标记完成）。这里要求直接拒绝，而不是继续。
//
// 复现过的错误行为：上一轮顺序 [B,A] 只完成 B（cursor=2），本轮顺序 [A,B]
// 续扫 → A 的端口被跳过、B 被重扫，且没有任何提示。
func TestResumeRejectsHostReorder(t *testing.T) {
	A, B := "127.0.0.2", "127.0.0.1"
	ports := []int{8080, 8081}
	path := filepath.Join(t.TempDir(), "scan.resume")
	sig := PortScanSignature([]string{B, A}, ports, nil)
	pr, err := OpenPortResume(path, sig, PortOrderSignature([]string{B, A}), 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.setCursor(2)
	pr.Close()

	d := dialTestDialer()
	defer d.Limiter().Close()
	_, err = d.ScanPortsStates(context.Background(), []string{A, B}, ports, PortScanOptions{
		Threads:    1,
		Timeout:    50 * time.Millisecond,
		ResumeFile: path,
		DialFn: func(context.Context, string, time.Duration) (net.Conn, error) {
			return nil, refusedErr{}
		},
	}, nil)
	if err == nil {
		t.Fatal("主机顺序变化时必须拒绝续扫，否则会跳过错误的主机")
	}
	if !strings.Contains(err.Error(), "目标顺序") {
		t.Fatalf("错误信息应指出顺序不一致，实际: %v", err)
	}
}

// TestResumeRestoresOpenWithoutDuplicate 回归：断点里已记录的开放端口回填后，
// 本轮扫描不能再探一次并 append，否则同一端口被记两次（Counts/open 与 onOpen）。
func TestResumeRestoresOpenWithoutDuplicate(t *testing.T) {
	hosts := []string{"10.0.0.9"}
	ports := []int{8080}
	path := filepath.Join(t.TempDir(), "scan.resume")
	sig := PortScanSignature(hosts, ports, nil)
	pr, err := OpenPortResume(path, sig, PortOrderSignature(hosts), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.markOpen(hosts[0], 8080) // 上一轮打了 open，但主机没扫完（无 host 记录、cursor=0）
	pr.Close()

	d := dialTestDialer()
	defer d.Limiter().Close()
	var opened []int
	var calls int64
	res, err := d.ScanPortsStates(context.Background(), hosts, ports, PortScanOptions{
		Threads:    1,
		Timeout:    50 * time.Millisecond,
		ResumeFile: path,
		DialFn: func(context.Context, string, time.Duration) (net.Conn, error) {
			atomic.AddInt64(&calls, 1)
			return nil, refusedErr{}
		},
	}, func(_ string, port int) { opened = append(opened, port) })
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Open[hosts[0]]; len(got) != 1 || got[0] != 8080 {
		t.Fatalf("开放端口被重复记录: %v", got)
	}
	if res.Counts[StateOpen] != 1 || res.Restored != 1 {
		t.Fatalf("Counts[open]=%d Restored=%d, want 1/1", res.Counts[StateOpen], res.Restored)
	}
	if len(opened) != 1 {
		t.Fatalf("onOpen 触发了 %d 次，want 1", len(opened))
	}
	if got := atomic.LoadInt64(&calls); got != 0 {
		t.Fatalf("已恢复的开放端口不应重探，实际探测 %d 次", got)
	}
}
