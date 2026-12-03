package fingerprint

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testDialer 直连实现，等价于内网直扫时的 Dialer。
type testDialer struct{ d net.Dialer }

func (t *testDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return t.d.DialContext(ctx, network, addr)
}

func newTestProber() *Prober { return New(&testDialer{}, Options{}) }

// serve 在 127.0.0.1 的随机端口起一个假服务，onConn 处理每条连接。
func serve(t *testing.T, onConn func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				onConn(c)
			}()
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr type %T", ln.Addr())
	}
	return "127.0.0.1", addr.Port
}

// silent 读掉对端所有数据但不回应：模拟「端口开着但不说人话」的服务。
func silent(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

func splitHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u := strings.TrimPrefix(strings.TrimPrefix(rawURL, "http://"), "https://")
	host, portStr, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatalf("split %q: %v", rawURL, err)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	return host, port
}

func TestProbeSSHBanner(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"))
		silent(c)
	})

	start := time.Now()
	res := newTestProber().Probe(context.Background(), host, port)
	elapsed := time.Since(start)

	if res == nil {
		t.Fatal("Probe 返回 nil")
	}
	if res.Service != "ssh" {
		t.Fatalf("Service = %q, want ssh (banner=%q)", res.Service, res.Banner)
	}
	if res.Product != "OpenSSH" || res.Version != "8.9p1" {
		t.Fatalf("Product/Version = %q/%q, want OpenSSH/8.9p1", res.Product, res.Version)
	}
	if res.Confidence != ConfidenceCertain {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceCertain)
	}
	if res.TLS {
		t.Fatal("TLS 应为 false")
	}
	if !contains(res.Probes, probeBanner) {
		t.Fatalf("Probes 缺少 banner: %v", res.Probes)
	}
	if elapsed > 800*time.Millisecond {
		t.Fatalf("SSH 探测耗时 %v，超过 800ms 预算", elapsed)
	}
	t.Logf("ssh 命中耗时 %v，Probes=%v", elapsed, res.Probes)
}

func TestProbeMySQLHandshake(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		_, _ = c.Write(mysqlGreeting())
		silent(c)
	})

	res := newTestProber().Probe(context.Background(), host, port)
	if res.Service != "mysql" {
		t.Fatalf("Service = %q, want mysql (banner=%q)", res.Service, res.Banner)
	}
	if res.Version != "8.0.32" {
		t.Fatalf("Version = %q, want 8.0.32", res.Version)
	}
	if res.Confidence != ConfidenceCertain {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceCertain)
	}
}

func TestProbeHTTPProduct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "PHP/8.1.2")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host, port := splitHostPort(t, srv.URL)

	res := newTestProber().Probe(context.Background(), host, port)
	if res.Service != "http" {
		t.Fatalf("Service = %q, want http (banner=%q)", res.Service, res.Banner)
	}
	if res.Product != "nginx" || res.Version != "1.24.0" {
		t.Fatalf("Product/Version = %q/%q, want nginx/1.24.0", res.Product, res.Version)
	}
	if res.Confidence != ConfidenceCertain {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceCertain)
	}
	if !strings.Contains(res.Banner, "PHP/8.1.2") {
		t.Fatalf("Banner 未记录 X-Powered-By: %q", res.Banner)
	}
	if !contains(res.Probes, probeHTTP) {
		t.Fatalf("Probes 缺少 http: %v", res.Probes)
	}
}

func TestProbeHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.52 (Ubuntu)")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	host, port := splitHostPort(t, srv.URL)

	res := newTestProber().Probe(context.Background(), host, port)
	if !res.TLS {
		t.Fatal("TLS 应为 true")
	}
	if res.Service != "https" {
		t.Fatalf("Service = %q, want https", res.Service)
	}
	if res.Product != "Apache" || res.Version != "2.4.52" {
		t.Fatalf("Product/Version = %q/%q, want Apache/2.4.52", res.Product, res.Version)
	}
	if !contains(res.Probes, probeTLS) || !contains(res.Probes, probeHTTP) {
		t.Fatalf("Probes = %v, want 含 tls+http", res.Probes)
	}
}

func TestProbeRedisPing(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if strings.Contains(string(buf[:n]), "PING") {
			_, _ = c.Write([]byte("+PONG\r\n"))
		}
	})

	res := newTestProber().ProbeService(context.Background(), host, port, "redis")
	if res.Service != "redis" {
		t.Fatalf("Service = %q, want redis (banner=%q, probes=%v)", res.Service, res.Banner, res.Probes)
	}
	if res.Confidence < ConfidenceProbable {
		t.Fatalf("Confidence = %d, want >= %d", res.Confidence, ConfidenceProbable)
	}
	if !contains(res.Probes, "redis-ping") {
		t.Fatalf("Probes 缺少 redis-ping: %v", res.Probes)
	}
}

func TestProbeMemcachedVersion(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if strings.Contains(string(buf[:n]), "version") {
			_, _ = c.Write([]byte("VERSION 1.6.21\r\n"))
		}
	})

	res := newTestProber().ProbeService(context.Background(), host, port, "memcached")
	if res.Service != "memcached" || res.Version != "1.6.21" {
		t.Fatalf("got service=%q version=%q, want memcached/1.6.21", res.Service, res.Version)
	}
}

// 端口开着但完全不说话：必须明确返回空，且不能长时间阻塞。
func TestProbeUnknownSilentPort(t *testing.T) {
	host, port := serve(t, silent)

	start := time.Now()
	res := newTestProber().Probe(context.Background(), host, port)
	elapsed := time.Since(start)

	if res == nil {
		t.Fatal("Probe 返回 nil")
	}
	if res.Service != "" {
		t.Fatalf("未知服务应返回空 Service，实际 %q（product=%q banner=%q）", res.Service, res.Product, res.Banner)
	}
	if res.Confidence != ConfidenceUnknown {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidenceUnknown)
	}
	if res.TLS {
		t.Fatal("TLS 应为 false")
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("未知端口耗时 %v，超过 2.5s 预算", elapsed)
	}
	t.Logf("未知静默端口耗时 %v，Probes=%d 项", elapsed, len(res.Probes))
}

// portdb 兜底：22 端口无 banner → ssh + ConfidencePortOnly。
func TestProbePortOnlyFallback(t *testing.T) {
	host, port := serve(t, silent)

	res := newTestProber().ProbeService(context.Background(), host, port, "ssh")
	if res.Service != "ssh" {
		t.Fatalf("Service = %q, want ssh", res.Service)
	}
	if res.Confidence != ConfidencePortOnly {
		t.Fatalf("Confidence = %d, want %d", res.Confidence, ConfidencePortOnly)
	}
	if res.Product != "" || res.Version != "" {
		t.Fatalf("端口兜底不应带 Product/Version，实际 %q/%q", res.Product, res.Version)
	}
}

// 不可达端口不应猜出服务。
func TestProbeDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	_ = ln.Close() // 关掉，端口随即不可连

	res := newTestProber().ProbeService(context.Background(), "127.0.0.1", addr.Port, "ssh")
	if res.Service != "" || res.Confidence != ConfidenceUnknown {
		t.Fatalf("连不上时不应给结论：service=%q confidence=%d", res.Service, res.Confidence)
	}
}

func TestDisableActive(t *testing.T) {
	host, port := serve(t, silent)
	p := New(&testDialer{}, Options{DisableActive: true})

	res := p.Probe(context.Background(), host, port)
	if res.Service != "" {
		t.Fatalf("只读 banner 时未知服务应返回空，实际 %q", res.Service)
	}
	if len(res.Probes) != 1 || res.Probes[0] != probeBanner {
		t.Fatalf("DisableActive 下只应有 banner 探测，实际 %v", res.Probes)
	}
}

func TestIsWeb(t *testing.T) {
	for _, s := range []string{"http", "HTTPS", " https "} {
		if !IsWeb(s) {
			t.Fatalf("IsWeb(%q) 应为 true", s)
		}
	}
	for _, s := range []string{"", "socks5", "https-alt", "redis", "tls"} {
		if IsWeb(s) {
			t.Fatalf("IsWeb(%q) 应为 false", s)
		}
	}
}

func TestNormalizeHint(t *testing.T) {
	cases := map[string]string{
		"ssh": "ssh", "22": "", "unknown": "",
		"psql": "postgresql", "Memcached": "memcached", "vnc server": "vnc",
		"microsoft-sql-server": "mssql", "imap4": "imap", "http-alt": "http",
		"eforward": "", "WAP connectionless session service": "",
	}
	for in, want := range cases {
		if got := normalizeHint(in); got != want {
			t.Fatalf("normalizeHint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResultBannerTruncated(t *testing.T) {
	long := "SSH-2.0-OpenSSH_9.0 " + strings.Repeat("X", 400) + "\r\n"
	res := finish(&Result{Banner: sanitizeBanner([]byte(long))})
	if len(res.Banner) > resultBannerCap {
		t.Fatalf("Banner 长度 %d 超过 %d", len(res.Banner), resultBannerCap)
	}
	if strings.ContainsAny(res.Banner, "\r\n") {
		t.Fatalf("Banner 未单行化: %q", res.Banner)
	}
}

func TestParseServerHeader(t *testing.T) {
	cases := []struct{ in, product, version string }{
		{"nginx/1.24.0", "nginx", "1.24.0"},
		{"Microsoft-IIS/10.0", "IIS", "10.0"},
		{"Apache-Coyote/1.1", "Tomcat", "1.1"},
		{"gunicorn/20.1.0", "gunicorn", "20.1.0"},
		{"CustomSrv", "CustomSrv", ""},
	}
	for _, c := range cases {
		gotP, gotV := parseServerHeader(c.in)
		if gotP != c.product || gotV != c.version {
			t.Fatalf("parseServerHeader(%q) = (%q,%q), want (%q,%q)", c.in, gotP, gotV, c.product, c.version)
		}
	}
}

// --- helpers ---

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// mysqlGreeting 构造一个 MySQL 协议版本 10 的初始握手包。
func mysqlGreeting() []byte {
	p := []byte{0x4a, 0x00, 0x00, 0x00, 0x0a} // payload 长度占位、seq=0、协议版本 10
	p = append(p, []byte("8.0.32")...)
	p = append(p, 0x00)                          // 服务器版本结束
	p = append(p, 0x01, 0x00, 0x00, 0x00)        // thread id
	p = append(p, []byte("abcdefgh")...)         // auth-plugin-data part 1
	p = append(p, 0x00)                          // filler
	p = append(p, 0xff, 0xf7)                    // capability flags（低 16 位）
	p = append(p, 0x21)                          // charset
	p = append(p, 0x02, 0x00)                    // status flags
	p = append(p, 0x1f, 0x00)                    // capability flags（高 16 位）
	p = append(p, 0x15)                          // auth plugin data 长度
	p = append(p, make([]byte, 10)...)           // reserved
	p = append(p, []byte("ijklmnopqrst\x00")...) // auth-plugin-data part 2
	p = append(p, []byte("mysql_native_password\x00")...)
	return p
}

// docker 的 HTTP API：HEAD 只能看到 http，需要 hint 或 2375 端口才补 /version。
func TestProbeDockerHTTPAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Platform":{"Name":"Docker Engine"},"Version":"20.10.7","ApiVersion":"1.41"}`)
	}))
	defer srv.Close()
	host, port := splitHostPort(t, srv.URL)

	res := newTestProber().ProbeService(context.Background(), host, port, "docker")
	if res.Service != "docker" {
		t.Fatalf("Service = %q, want docker (banner=%q, probes=%v)", res.Service, res.Banner, res.Probes)
	}
	if res.Version != "20.10.7" {
		t.Fatalf("Version = %q, want 20.10.7", res.Version)
	}
	if !contains(res.Probes, "http-body") {
		t.Fatalf("Probes 缺少 http-body: %v", res.Probes)
	}
}

// zookeeper 四字命令 srvr：只在主动探测阶段命中。
func TestProbeZookeeper(t *testing.T) {
	host, port := serve(t, func(c net.Conn) {
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if strings.Contains(string(buf[:n]), "srvr") {
			_, _ = c.Write([]byte("Zookeeper version: 3.7.1-0, built on 08/23/2021 06:57 GMT\n"))
		}
	})

	res := newTestProber().ProbeService(context.Background(), host, port, "zookeeper")
	if res.Service != "zookeeper" {
		t.Fatalf("Service = %q, want zookeeper (banner=%q, probes=%v)", res.Service, res.Banner, res.Probes)
	}
	if !strings.HasPrefix(res.Version, "3.7.1") {
		t.Fatalf("Version = %q, want 3.7.1 前缀", res.Version)
	}
}
