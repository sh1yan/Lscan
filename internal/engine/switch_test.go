package engine

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"Lscan/internal/plugin"
)

// silentSSHServer 起一个只发 SSH banner 的假服务端，用于验证"插件有没有真的跑"。
func silentSSHServer(t *testing.T) (host, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu\r\n"))
				_ = c.Close()
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", strconv.Itoa(addr.Port)
}

// -nobr 必须真的把口令类插件摘掉，而不是只在日志里说一句。
//
// 判据用 PluginsRan：ssh 是 KindAuth，被摘掉后这个端口上不应有 auth 类插件执行。
func TestNoBruteDropsAuthPlugins(t *testing.T) {
	host, port := silentSSHServer(t)

	eng := newTestEngine(t,
		"-h", host, "-p", port, "-np", "-satt", "-nobr",
		"-pocdir", t.TempDir(), "-oob-auto=false")

	for _, p := range eng.enabled {
		if p.Meta().Kind == plugin.KindAuth {
			t.Fatalf("-nobr 下仍启用了口令插件: %s", p.Meta().Name)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := eng.Run(ctx); err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	// ssh 插件不该产出任何记录
	if r, ok := findRecord(eng.sink.Records(), "ssh"); ok {
		t.Fatalf("-nobr 下 ssh 插件仍产出了结果: %+v", r)
	}
}

// -ao 仅存活：必须在存活探测之后立刻收尾，不扫端口、不跑插件。
func TestAliveOnlySkipsPortScan(t *testing.T) {
	host, port := silentSSHServer(t)

	eng := newTestEngine(t,
		"-h", host, "-p", port, "-ao",
		"-pocdir", t.TempDir(), "-oob-auto=false")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := eng.Run(ctx); err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	p := eng.Progress()
	if p.Alive == 0 {
		t.Fatal("-ao 应完成存活探测并记录存活数")
	}
	if p.Ports != 0 {
		t.Fatalf("-ao 不应扫端口，PortsOpen=%d", p.Ports)
	}
	if p.Plugins != 0 {
		t.Fatalf("-ao 不应执行插件，PluginsRan=%d", p.Plugins)
	}
}

// -gt 全局超时：到点必须能正常收尾（不能卡住），并且把已完成的部分留下。
func TestGlobalTimeoutStopsCleanly(t *testing.T) {
	// 用一个必然超时的目标：不可路由地址 + 长超时
	eng := newTestEngine(t,
		"-h", "192.0.2.1", "-p", "1-200", "-np", "-gt", "1",
		"-time", "2s", "-tps", "8",
		"-pocdir", t.TempDir(), "-oob-auto=false")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	select {
	case <-done:
		// 正常返回（不 panic、不卡死）即为通过
	case <-time.After(20 * time.Second):
		t.Fatal("-gt 到点后 Run 未返回，进程会卡死")
	}
}

// explicitPortSet：没写 -p 时返回 nil（全量发 UDP），写了就只放行列出的端口。
func TestExplicitPortSet(t *testing.T) {
	if got := explicitPortSet(nil, []int{80}); got != nil {
		t.Fatalf("nil cfg 应返回 nil，实际 %v", got)
	}

	eng := newTestEngine(t, "-h", "127.0.0.1", "-p", "22,161", "-np",
		"-pocdir", t.TempDir(), "-oob-auto=false")
	set := explicitPortSet(eng.cfg, []int{22, 161})
	if set == nil {
		t.Fatal("显式 -p 时应返回非 nil 集合")
	}
	if !set[161] || !set[22] {
		t.Fatalf("端口集合缺项: %v", set)
	}
	if set[623] {
		t.Fatalf("未指定的端口不应出现: %v", set)
	}
}

// 子网预筛的抽样点必须落在本 /24 内，且 .1/.254 一定被覆盖
func TestSubnetSampleAddrs(t *testing.T) {
	hosts := []string{"10.0.7.10", "10.0.7.11", "10.0.7.12", "10.0.7.13",
		"10.0.7.14", "10.0.7.15", "10.0.7.16", "10.0.7.17"}
	grouped, eligible := subnetCandidates(hosts)
	if len(eligible) != 1 || eligible[0] != "10.0.7.0/24" {
		t.Fatalf("eligible = %v", eligible)
	}
	samples := sampleAddrs(eligible[0], grouped[eligible[0]])
	seen := map[string]bool{}
	for _, s := range samples {
		if !hasPrefix(s, "10.0.7.") {
			t.Fatalf("抽样点跑出了 /24: %s", s)
		}
		seen[s] = true
	}
	if !seen["10.0.7.1"] || !seen["10.0.7.254"] {
		t.Fatalf("应覆盖 .1 与 .254，实际 %v", samples)
	}
}

// 少于 8 个地址的 /24 不预筛：抽样几乎覆盖不住，多付一轮探测没意义
func TestSubnetCandidatesSkipsSmallGroups(t *testing.T) {
	_, eligible := subnetCandidates([]string{"10.0.9.1", "10.0.9.2", "10.0.9.3"})
	if len(eligible) != 0 {
		t.Fatalf("小段不应进入预筛: %v", eligible)
	}
}

func hasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}
