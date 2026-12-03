package netx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stubConn 是一个只用于「连接成功」分支的假连接
type stubConn struct{}

func (stubConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (stubConn) Write(b []byte) (int, error)      { return len(b), nil }
func (stubConn) Close() error                     { return nil }
func (stubConn) LocalAddr() net.Addr              { return stubAddr{} }
func (stubConn) RemoteAddr() net.Addr             { return stubAddr{} }
func (stubConn) SetDeadline(time.Time) error      { return nil }
func (stubConn) SetReadDeadline(time.Time) error  { return nil }
func (stubConn) SetWriteDeadline(time.Time) error { return nil }

type stubAddr struct{}

func (stubAddr) Network() string { return "tcp" }
func (stubAddr) String() string  { return "stub" }

// timeoutErr 模拟拨号超时（net.Error 且 Timeout()==true）
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "dial tcp: i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// refusedErr 模拟收到 RST
type refusedErr struct{}

func (refusedErr) Error() string { return "dial tcp: connect: connection refused" }

func dialTestDialer() *Dialer {
	d, _ := NewDialer(200*time.Millisecond, "", 0)
	return d
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("地址解析失败 %s: %v", addr, err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// TestScanPortsStatesClassification 四类拨号结果必须映射到四种状态，
// 并且 open 只进结果、closed/filtered/unknown 各自计数。
func TestScanPortsStatesClassification(t *testing.T) {
	d := dialTestDialer()
	defer d.Limiter().Close()

	var mu sync.Mutex
	states := make(map[int]PortState)

	res, err := d.ScanPortsStates(context.Background(), []string{"10.0.0.9"}, []int{1000, 1001, 1002, 1003}, PortScanOptions{
		Threads: 4,
		Timeout: 200 * time.Millisecond,
		DialFn: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			switch portOf(t, addr) {
			case 1000:
				return stubConn{}, nil
			case 1001:
				return nil, refusedErr{}
			case 1002:
				return nil, timeoutErr{}
			default:
				return nil, errors.New("connect: network is unreachable")
			}
		},
		OnState: func(host string, port int, st PortState) {
			mu.Lock()
			states[port] = st
			mu.Unlock()
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	want := map[PortState]int64{StateOpen: 1, StateClosed: 1, StateFiltered: 1, StateUnknown: 1}
	for st, n := range want {
		if got := res.Counts[st]; got != n {
			t.Fatalf("Counts[%s]=%d, want %d（全部计数 %v）", st, got, n, res.Counts)
		}
	}
	open := res.Open["10.0.0.9"]
	if len(open) != 1 || open[0] != 1000 {
		t.Fatalf("open 端口错误: %v, want [1000]", open)
	}
	hs, ok := res.PerHost["10.0.0.9"]
	if !ok {
		t.Fatal("缺少每主机画像")
	}
	if hs.Probes != 4 || hs.Open != 1 || hs.Closed != 1 || hs.Filtered != 1 || hs.Unknown != 1 {
		t.Fatalf("每主机画像错误: %+v", hs)
	}
	if hs.SRTT <= 0 {
		t.Fatalf("只有非超时结果参与 srtt，这里应已有样本，实际 %s", hs.SRTT)
	}
	wantStates := map[int]PortState{1000: StateOpen, 1001: StateClosed, 1002: StateFiltered, 1003: StateUnknown}
	mu.Lock()
	defer mu.Unlock()
	for port, st := range wantStates {
		if states[port] != st {
			t.Fatalf("OnState(port=%d)=%s, want %s", port, states[port], st)
		}
	}
	if res.Profile.Class != "lan" {
		t.Fatalf("私网目标应判定为 lan 档位，实际 %q", res.Profile.Class)
	}
}

// TestRefusedNotRetried refused 说明主机在线端口关闭，重试不可能改变结论，
// 必须一次结束（调用计数断言）。
func TestRefusedNotRetried(t *testing.T) {
	d := dialTestDialer()
	defer d.Limiter().Close()

	var calls int64
	_, err := d.ScanPortsStates(context.Background(), []string{"10.0.0.1"}, []int{7001}, PortScanOptions{
		Threads: 2,
		Timeout: 100 * time.Millisecond,
		Retries: 3,
		DialFn: func(context.Context, string, time.Duration) (net.Conn, error) {
			atomic.AddInt64(&calls, 1)
			return nil, refusedErr{}
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("refused 被重试了: calls=%d, want 1", got)
	}
}

// TestTimeoutRetryEscalation 只有超时才重试，且预算逐级放大 base + i*base/2。
func TestTimeoutRetryEscalation(t *testing.T) {
	d := dialTestDialer()
	defer d.Limiter().Close()

	var mu sync.Mutex
	var got []time.Duration
	_, err := d.ScanPortsStates(context.Background(), []string{"10.0.0.1"}, []int{7002}, PortScanOptions{
		Threads:    1,
		Timeout:    100 * time.Millisecond,
		Retries:    2,
		NoAdaptive: true, // 首探固定用满 base，便于精确断言
		DialFn: func(_ context.Context, _ string, timeout time.Duration) (net.Conn, error) {
			mu.Lock()
			got = append(got, timeout)
			mu.Unlock()
			return nil, timeoutErr{}
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{100 * time.Millisecond, 150 * time.Millisecond, 200 * time.Millisecond}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("尝试次数 %d, want %d（%v）", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 次尝试预算 %s, want %s", i, got[i], want[i])
		}
	}
}

// TestAdaptiveTimeout 首次尝试按 4×srtt 折算，但地板是 1s（且不超过 base）；
// -no-adaptive 时退化为固定 base。
func TestAdaptiveTimeout(t *testing.T) {
	d := dialTestDialer()
	defer d.Limiter().Close()

	probe := func(hs *hostStat, base time.Duration, noAdaptive bool) time.Duration {
		var first time.Duration
		var once sync.Once
		_, _ = d.probePort(context.Background(), "10.0.0.1:9", hs, &PortScanOptions{
			Timeout:    base,
			NoAdaptive: noAdaptive,
			DialFn: func(_ context.Context, _ string, timeout time.Duration) (net.Conn, error) {
				once.Do(func() { first = timeout })
				return nil, refusedErr{}
			},
		})
		return first
	}

	fast := &hostStat{}
	fast.observeRTT(2 * time.Millisecond)
	if got := probe(fast, 2*time.Second, false); got != time.Second {
		t.Fatalf("自适应首探 %s, want 1s（4×2ms 小于地板，取地板）", got)
	}
	if got := probe(fast, 2*time.Second, true); got != 2*time.Second {
		t.Fatalf("-no-adaptive 首探 %s, want 2s", got)
	}
	// 用户把 -time 压到 1s 以下时，地板不能高于 base
	if got := probe(fast, 200*time.Millisecond, false); got != 200*time.Millisecond {
		t.Fatalf("-time 200ms 时首探 %s, want 200ms（地板不得高于预算）", got)
	}
	// srtt 未知时用 base
	if got := probe(&hostStat{}, 2*time.Second, false); got != 2*time.Second {
		t.Fatalf("srtt 未知时首探 %s, want 2s", got)
	}
	// 4×srtt 高于 base 时封顶为 base
	slow := &hostStat{}
	slow.observeRTT(800 * time.Millisecond)
	if got := probe(slow, 2*time.Second, false); got != 2*time.Second {
		t.Fatalf("4×srtt 超预算时首探 %s, want 2s", got)
	}
}

// TestSRTTIgnoresTimeouts 超时结果不能进入 srtt 估计：丢包把预算自己抬高是
// 正反馈，会让被过滤的目标越扫越慢。
func TestSRTTIgnoresTimeouts(t *testing.T) {
	d := dialTestDialer()
	defer d.Limiter().Close()

	hs := &hostStat{}
	opt := &PortScanOptions{
		Timeout: 200 * time.Millisecond,
		DialFn: func(context.Context, string, time.Duration) (net.Conn, error) {
			time.Sleep(20 * time.Millisecond) // 模拟“探测等满预算”
			return nil, timeoutErr{}
		},
	}
	if st, _ := d.probePort(context.Background(), "10.0.0.1:1", hs, opt); st != StateFiltered {
		t.Fatalf("状态 %s, want filtered", st)
	}
	if srtt := hs.srttNs.Load(); srtt != 0 {
		t.Fatalf("超时被计入 srtt: %d ns", srtt)
	}

	opt.DialFn = func(context.Context, string, time.Duration) (net.Conn, error) {
		time.Sleep(2 * time.Millisecond)
		return nil, refusedErr{}
	}
	if st, _ := d.probePort(context.Background(), "10.0.0.1:1", hs, opt); st != StateClosed {
		t.Fatalf("状态 %s, want closed", st)
	}
	after := hs.srttNs.Load()
	if after <= 0 {
		t.Fatalf("非超时结果应写入 srtt, 实际 %d", after)
	}

	opt.DialFn = func(context.Context, string, time.Duration) (net.Conn, error) {
		time.Sleep(20 * time.Millisecond)
		return nil, timeoutErr{}
	}
	_, _ = d.probePort(context.Background(), "10.0.0.1:1", hs, opt)
	if got := hs.srttNs.Load(); got != after {
		t.Fatalf("超时结果改变了 srtt: %d → %d", after, got)
	}
}

// TestRetryDisabledAfterConsecutiveTimeouts 连续 5 个超时后关闭该主机重试：
// 每个端口从 1+3 次尝试回落到 1 次，且只告警一次。
func TestRetryDisabledAfterConsecutiveTimeouts(t *testing.T) {
	d := dialTestDialer()
	defer d.Limiter().Close()

	var calls, warns int64
	ports := []int{1, 2, 3, 4, 5, 6, 7, 8}
	res, err := d.ScanPortsStates(context.Background(), []string{"10.0.0.1"}, ports, PortScanOptions{
		Threads: 1,
		Timeout: 50 * time.Millisecond,
		Retries: 3,
		DialFn: func(context.Context, string, time.Duration) (net.Conn, error) {
			atomic.AddInt64(&calls, 1)
			return nil, timeoutErr{}
		},
		Warnf: func(format string, args ...any) {
			atomic.AddInt64(&warns, 1)
			_ = fmt.Sprintf(format, args...)
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 前 5 个端口各 4 次尝试，之后 3 个端口各 1 次
	if got, want := atomic.LoadInt64(&calls), int64(5*4+3); got != want {
		t.Fatalf("尝试次数 %d, want %d（连续超时后应关闭重试）", got, want)
	}
	if got := atomic.LoadInt64(&warns); got != 1 {
		t.Fatalf("告警次数 %d, want 1（每主机只告警一次）", got)
	}
	if hs := res.PerHost["10.0.0.1"]; !hs.RetriesOff || hs.Filtered != 8 {
		t.Fatalf("每主机画像错误: %+v", hs)
	}
}
