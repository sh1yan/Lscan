package engine

import (
	"context"

	"net"

	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"Lscan/internal/config"
	"Lscan/internal/target"
)

// TestHostPortOverrides 逐主机端口表的构造规则：
//   - 未显式 -p：绑定主机只扫自己的端口；
//   - 显式 -p：绑定主机扫「自己的 ∪ 全局」，避免 -p 被悄悄忽略；
//   - 没有 host:port 时返回 nil（保持原来的均一扫描路径）。
func TestHostPortOverrides(t *testing.T) {
	set := &target.Set{
		Hosts:     []string{"10.0.0.1", "10.0.0.2"},
		Ports:     []int{22, 80},
		HostPorts: map[string][]int{"10.0.0.2": {8080, 8080}},
	}

	eng := &Engine{cfg: &config.Config{}}
	got := eng.hostPortOverrides(set)
	if ports := got["10.0.0.2"]; len(ports) != 1 || ports[0] != 8080 {
		t.Fatalf("绑定主机端口错误: %v, want [8080]（去重后）", ports)
	}
	if _, ok := got["10.0.0.1"]; ok {
		t.Fatalf("未绑定主机不应出现在覆盖表里: %v", got)
	}

	eng.cfg.PortsExplicit = true
	got = eng.hostPortOverrides(set)
	if ports := got["10.0.0.2"]; len(ports) != 3 || ports[0] != 22 || ports[1] != 80 || ports[2] != 8080 {
		t.Fatalf("-p 应与绑定端口取并集: %v, want [22 80 8080]", ports)
	}

	if got := eng.hostPortOverrides(&target.Set{Hosts: []string{"10.0.0.1"}}); got != nil {
		t.Fatalf("没有 host:port 时应返回 nil，实际 %v", got)
	}
}

// TestStagePortScanHonorsPerHost 端口阶段本身必须尊重覆盖表：
// 两个端口都开着，只放行一个，结果里就只能有一个。
func TestStagePortScanHonorsPerHost(t *testing.T) {
	p1, close1 := listenLoopback(t)
	defer close1()
	p2, close2 := listenLoopback(t)
	defer close2()

	eng := newTestEngine(t, "-h", "127.0.0.1")
	openMap, err := eng.stagePortScan(context.Background(), []string{"127.0.0.1"}, []int{p1, p2},
		map[string][]int{"127.0.0.1": {p1}})
	if err != nil {
		t.Fatalf("stagePortScan: %v", err)
	}
	ports := openMap["127.0.0.1"]
	if len(ports) != 1 || ports[0] != p1 {
		t.Fatalf("逐主机端口未生效: 期望 [%d]，实际 %v（%d 也开着）", p1, ports, p2)
	}
}

// TestRunHostFilePortStaysOnHost 端到端回归：
// 目标文件里写 127.0.0.1:<临时端口>，同时在默认端口表里的某个端口上开一个监听。
// 修复前那行 host:port 会并入全局端口表，诱饵端口会被所有目标扫到；修复后不该被扫。
func TestRunHostFilePortStaysOnHost(t *testing.T) {
	boundPort, closeBound := listenLoopback(t)
	defer closeBound()

	// 诱饵端口：取自默认端口表，保证"修复前一定会被扫"
	decoyPort, closeDecoy, ok := listenFromDefaultPorts()
	if !ok {
		t.Skip("默认端口表里的端口都被占用，跳过")
	}
	defer closeDecoy()
	if decoyPort == boundPort {
		t.Skip("诱饵端口与临时端口重合，跳过")
	}

	dir := t.TempDir()
	hostsFile := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1:"+strconv.Itoa(boundPort)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 只跑端口阶段：-m portscan 不走插件注册表，正好只验证"目标解析 → 端口范围"
	eng := newTestEngine(t, "-hf", hostsFile, "-m", "portscan", "-np")
	var mu sync.Mutex
	var assets []int
	eng.SetAssetHook(func(host string, port int) {
		mu.Lock()
		assets = append(assets, port)
		mu.Unlock()
	})
	if err := eng.Run(context.Background()); err != nil {
		t.Fatalf("Run 失败: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(assets) != 1 || assets[0] != boundPort {
		t.Fatalf("扫描范围外溢: 期望只扫到 %d，实际 %v（诱饵 %d 是默认端口表里的开放端口）",
			boundPort, assets, decoyPort)
	}
	if got := eng.Progress().Ports; got != 1 {
		t.Fatalf("开放端口计数=%d, want 1", got)
	}
}

// listenLoopback 起一个本地监听（只接受连接），返回端口
func listenLoopback(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("本地监听失败: %v", err)
	}
	go acceptAndClose(ln)
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return port, func() { _ = ln.Close() }
}

func acceptAndClose(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}

// listenFromDefaultPorts 在默认端口表里找一个能绑上的端口（≥10000，避开常用端口）
func listenFromDefaultPorts() (int, func(), bool) {
	ports, err := target.ParsePorts(config.GeneralPorts)
	if err != nil {
		return 0, nil, false
	}
	tried := 0
	for _, p := range ports {
		if p < 10000 {
			continue
		}
		if tried >= 300 {
			break
		}
		tried++
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if err != nil {
			continue
		}
		go acceptAndClose(ln)
		return p, func() { _ = ln.Close() }, true
	}
	return 0, nil, false
}
