package engine

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"Lscan/internal/config"
	"Lscan/internal/logging"
	"Lscan/internal/oob"
)

// TestFirstTargetHost -h/-u 里取路由提示地址的规则：
// CIDR 取网络内第一个可用地址、段取下界、域名/URL 取 host。
func TestFirstTargetHost(t *testing.T) {
	cases := []struct{ host, url, want string }{
		{host: "10.0.0.0/24", want: "10.0.0.1"},
		{host: "192.168.1.10", want: "192.168.1.10"},
		{host: "10.0.0.5-9", want: "10.0.0.5"},
		{host: "a.example.com", want: "a.example.com"},
		{host: "10.0.0.1,10.0.0.2", want: "10.0.0.1"},
		{url: "http://10.1.2.3:8080/app", want: "10.1.2.3:8080"},
		{url: "https://a.example.com/x", want: "a.example.com"},
	}
	for _, c := range cases {
		cfg := &config.Config{Host: c.host, URL: c.url}
		if got := firstTargetHost(cfg); got != c.want {
			t.Errorf("firstTargetHost(host=%q,url=%q) = %q, want %q", c.host, c.url, got, c.want)
		}
	}
}

// TestDetectOOBAdvertiseHost 写进模板的反连主机必须是"目标能连回来"的地址：
// 显式 -oob-advertise 最高优先，其次是显式监听的具体地址，再次才是探测/枚举。
func TestDetectOOBAdvertiseHost(t *testing.T) {
	// 1) -oob-advertise 优先（可以带 scheme，取 host）
	e := &Engine{cfg: &config.Config{Host: "10.0.0.0/24", OOBAdvertise: "http://collect.example.com"}}
	if got := e.detectOOBAdvertiseHost("0.0.0.0:9999"); got != "collect.example.com" {
		t.Fatalf("advertise 覆盖失败: %q", got)
	}

	// 2) 显式监听了具体地址就用它（同机 / 专用收集器场景）
	e = &Engine{cfg: &config.Config{}}
	if got := e.detectOOBAdvertiseHost("127.0.0.1:9999"); got != "127.0.0.1" {
		t.Fatalf("具体监听地址应原样使用: %q", got)
	}

	// 3) 通配监听 + 没有目标：退到网卡枚举，但绝不能返回 0.0.0.0
	e = &Engine{cfg: &config.Config{}}
	got := e.detectOOBAdvertiseHost("0.0.0.0:9999")
	if got == "" || got == "0.0.0.0" {
		t.Fatalf("通配地址不能写进模板: %q", got)
	}
	if net.ParseIP(got) == nil && got != "127.0.0.1" {
		t.Fatalf("兜底地址看起来既不是 IP 也不是回环: %q", got)
	}
}

// TestInitOOBAuto -oob-auto 的端到端装配：起监听、推导出目标可达的地址、
// 关掉之后不再监听；显式 -oob-server 时不占本地端口。
func TestInitOOBAuto(t *testing.T) {
	log := logging.New(5, false, true)

	cfg := &config.Config{
		Host:          "127.0.0.1",
		OOBListen:     config.DefaultOOBListenAddr,
		OOBListenAuto: true,
		OOBWait:       3,
	}
	e := &Engine{cfg: cfg, log: log}
	if err := e.initOOB(); err != nil {
		t.Fatalf("自动反连启动失败: %v", err)
	}
	if e.oobURL == "" {
		t.Fatal("自动模式应推导出可用地址")
	}
	if !strings.HasPrefix(e.oobURL, "http://") {
		t.Fatalf("反连地址缺少 scheme: %q", e.oobURL)
	}
	host, port, err := net.SplitHostPort(strings.TrimPrefix(e.oobURL, "http://"))
	if err != nil {
		t.Fatalf("反连地址不是 host:port: %q", e.oobURL)
	}
	if host == "0.0.0.0" || host == "" {
		t.Fatalf("写进模板的主机不能是通配地址: %q", host)
	}
	if p, _ := strconv.Atoi(port); p <= 0 {
		t.Fatalf("端口异常: %q", port)
	}
	// 客户端探活成功说明监听真的在收请求
	if e.oobClient == nil {
		t.Fatal("自动模式下应拿到可用客户端")
	}
	e.shutdownOOB()
	if e.oobClient != nil {
		t.Fatal("关闭后不应保留客户端")
	}

	// 显式 -oob-server（不可达）时：不起本地监听、但模板会因此被跳过 → oobURL 为空
	cfg2 := &config.Config{
		Host:      "127.0.0.1",
		OOBServer: "http://127.0.0.1:1",
		OOBWait:   3,
	}
	e2 := &Engine{cfg: cfg2, log: log}
	if err := e2.initOOB(); err != nil {
		t.Fatalf("显式 server 不应让启动失败: %v", err)
	}
	if e2.oobSrv != nil {
		t.Fatal("显式 -oob-server 时不应占用本地端口")
	}
	if e2.oobURL != "" {
		t.Fatalf("探活失败时不应认为反连可用: %q", e2.oobURL)
	}
}

// TestListenOOBWithFallback 默认端口被占用时按顺序退让，而不是直接失败。
func TestListenOOBWithFallback(t *testing.T) {
	first := oob.NewServer(oob.ServerOptions{Listen: net.JoinHostPort("127.0.0.1", strconv.Itoa(oobAutoPortFallbacks[0]))})
	ln, err := first.Listen()
	if err != nil {
		t.Skipf("默认端口不可用，跳过：%v", err)
	}
	defer ln.Close()

	srv, ln2, port, err := listenOOBWithFallback("127.0.0.1")
	if err != nil {
		t.Fatalf("端口被占用时应退让而不是失败: %v", err)
	}
	defer func() {
		_ = ln2.Close()
		_ = srv
	}()
	if port == oobAutoPortFallbacks[0] {
		t.Fatalf("应该换到其它端口，实际仍是 %d", port)
	}
	if port <= 0 {
		t.Fatalf("端口异常: %d", port)
	}
}
