package netx

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// listenLocal 起一个只接连接立即关闭的本地监听，返回端口与关闭函数
func listenLocal(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("本地监听失败: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return port, func() { _ = ln.Close() }
}

// TestScanPlanPerHost 覆盖计划层的任务展开与总数
func TestScanPlanPerHost(t *testing.T) {
	plan := newScanPlan(
		[]string{"a", "b", "c"},
		[]int{1, 2},
		map[string][]int{"a": {9}, "c": {7, 8}},
	)
	if plan.total != 5 {
		t.Fatalf("total=%d, want 5（a:1 + b:2 + c:2）", plan.total)
	}
	got := map[string][]int{}
	for i := int64(0); i < plan.total; i++ {
		h, p := plan.at(i)
		got[h] = append(got[h], p)
	}
	want := map[string][]int{"a": {9}, "b": {1, 2}, "c": {7, 8}}
	for host, ports := range want {
		gotPorts := got[host]
		if len(gotPorts) != len(ports) {
			t.Fatalf("%s: got %v, want %v", host, gotPorts, ports)
		}
		for i := range ports {
			if gotPorts[i] != ports[i] {
				t.Fatalf("%s: got %v, want %v", host, gotPorts, ports)
			}
		}
	}
}

// TestScanPlanUniform 均一形态必须与老实现完全等价
func TestScanPlanUniform(t *testing.T) {
	plan := newScanPlan([]string{"a", "b"}, []int{10, 20, 30}, nil)
	if plan.total != 6 {
		t.Fatalf("total=%d, want 6", plan.total)
	}
	want := []string{"a", "a", "a", "b", "b", "b"}
	wantPort := []int{10, 20, 30, 10, 20, 30}
	for i := int64(0); i < plan.total; i++ {
		h, p := plan.at(i)
		if h != want[i] || p != wantPort[i] {
			t.Fatalf("idx=%d got (%s,%d), want (%s,%d)", i, h, p, want[i], wantPort[i])
		}
	}
}

// TestScanPortsPerHostRestrict 逐主机覆盖表必须真的收窄扫描范围：
// 两个端口都开着，但 PerHost 只放行其中一个，结果里就只能有一个。
func TestScanPortsPerHostRestrict(t *testing.T) {
	p1, close1 := listenLocal(t)
	defer close1()
	p2, close2 := listenLocal(t)
	defer close2()

	d, err := NewDialer(500*time.Millisecond, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Limiter().Close()

	var mu sync.Mutex
	var scanned []int
	got, err := d.ScanPorts(context.Background(), []string{"127.0.0.1"}, []int{p1, p2}, PortScanOptions{
		Threads: 4,
		Timeout: 500 * time.Millisecond,
		PerHost: map[string][]int{"127.0.0.1": {p2}},
	}, func(host string, port int) {
		mu.Lock()
		scanned = append(scanned, port)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	open := got["127.0.0.1"]
	if len(open) != 1 || open[0] != p2 {
		t.Fatalf("PerHost 未生效: 期望只扫到 %d，实际 %v（两端口都开）", p2, open)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(scanned) != 1 || scanned[0] != p2 {
		t.Fatalf("回调端口错误: %v", scanned)
	}
}

// TestScanPortsPerHostTotal 逐主机覆盖后进度总数应为各主机端口数之和
func TestScanPortsPerHostTotal(t *testing.T) {
	d, err := NewDialer(200*time.Millisecond, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Limiter().Close()

	var final int64
	_, err = d.ScanPorts(context.Background(), []string{"127.0.0.1", "127.0.0.2"}, []int{1, 2, 3}, PortScanOptions{
		Threads: 8,
		Timeout: 200 * time.Millisecond,
		PerHost: map[string][]int{"127.0.0.2": {9}},
		Progress: func(done, total int64) {
			final = total
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if final != 4 {
		t.Fatalf("total=%d, want 4（3 + 1）", final)
	}
}
