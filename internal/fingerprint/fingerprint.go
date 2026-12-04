// Package fingerprint 把「已开放的 TCP 端口」归一化成协议/服务指纹。
//
// 探测顺序固定为：被动 banner → TLS 握手 → HTTP 响应 → 主动短命令；
// 任一环节命中即返回。全部落空时，只有在 portdb 明确列出该端口的情况下
// 才给出 ConfidencePortOnly 的兜底结论，否则 Service 保持空字符串——
// 未知服务宁可返回空，也不靠端口拼凑。
//
// 时间预算：Options.Timeout 是单个探测的上限（默认 600ms），整个
// ProbeService 另有 2.2s 的硬预算，预算耗尽后不再发起新探测，因此
// 单端口最坏耗时被压在 2.5s 以内；常见协议（SSH/HTTP/Redis 等）通常
// 在 10~50ms 内命中。
package fingerprint

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"Lscan/pkg/portdb"
)

// Dialer 与 internal/netx.Dialer 的拨号方法签名一致，便于注入
// 代理 / 全局限速 / 自定义超时策略。
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Confidence 判定强度
const (
	ConfidenceUnknown  = 0
	ConfidencePortOnly = 1 // 仅端口常见性
	ConfidenceProbable = 2 // banner/响应佐证
	ConfidenceCertain  = 3 // 协议握手/唯一特征
)

// Result 单个端口的指纹结果
type Result struct {
	Service    string   // 归一化服务名
	Product    string   // 可选：nginx/OpenSSH/Apache-CouchDB...
	Version    string   // 可选：版本号
	Banner     string   // 原始取证片段，单行化并截断到 <=200 字节
	TLS        bool     // 是否完成了 TLS 握手
	Confidence int      // 判定强度
	Probes     []string // 实际发过的探测标识，便于 debug
}

// Options 探测参数
type Options struct {
	Timeout   time.Duration // 单次探测超时，默认 600ms
	MaxBanner int           // 单次读取上限，默认 512
	// DisableActive 关闭主动探测（只读被动 banner）
	DisableActive bool
}

// errNoBudget 表示总预算已耗尽，不再发起新探测。
var errNoBudget = errors.New("fingerprint: probe budget exhausted")

// 默认值与各项预算
const (
	defaultTimeout   = 600 * time.Millisecond
	defaultMaxBanner = 512
	// resultBannerCap 是 Result.Banner 的上限（字节）
	resultBannerCap = 200
	// maxTotalBudget / minTotalBudget 是单端口总预算的上下界
	maxTotalBudget = 2200 * time.Millisecond
	minTotalBudget = 900 * time.Millisecond
	// quietBannerWait 静默协议（服务端不主动说话）的等待时间
	quietBannerWait = 200 * time.Millisecond
	// 各阶段上限，实际取 min(上限, Options.Timeout, 剩余预算)
	tlsWait    = 300 * time.Millisecond
	httpWait   = 450 * time.Millisecond
	activeWait = 300 * time.Millisecond
	// readTailWait 收到首批数据后，为收齐剩余数据额外等待的时间
	readTailWait = 40 * time.Millisecond
	// httpUserAgent HTTP 探测用的 UA（部分 WAF/服务器对空 UA 直接 400）
	httpUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

// Prober 指纹探测器，并发安全（不含可变状态）
type Prober struct {
	d   Dialer
	opt Options
}

// New 构造探测器。opt 的零值等价于默认配置。
func New(d Dialer, opt Options) *Prober {
	if opt.Timeout <= 0 {
		opt.Timeout = defaultTimeout
	}
	if opt.MaxBanner <= 0 {
		opt.MaxBanner = defaultMaxBanner
	}
	if opt.MaxBanner < 64 {
		opt.MaxBanner = 64
	}
	return &Prober{d: d, opt: opt}
}

// Probe 用 portdb 的端口默认服务名作为 hint 做探测，永不返回 nil。
func (p *Prober) Probe(ctx context.Context, host string, port int) *Result {
	return p.ProbeService(ctx, host, port, portdb.PortDefaultProtocol(port))
}

// ProbeService 带 hint 的探测，hint 可以传 portdb 的值，也可以直接传
// 归一化服务名（如 "ssh"/"https"/"redis"）。永不返回 nil。
func (p *Prober) ProbeService(ctx context.Context, host string, port int, hint string) *Result {
	res := &Result{}
	if p == nil || p.d == nil || host == "" || port <= 0 || port > 65535 {
		return res
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hintSvc := normalizeHint(hint)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	deadline := time.Now().Add(p.totalBudget())

	// ---- 1. 被动 banner：先听服务端主动说的话 ----
	wait := p.step(deadline, p.bannerWait(hintSvc))
	if wait <= 0 {
		return p.portFallback(res, hintSvc)
	}
	conn, err := p.dial(ctx, addr, wait)
	if err != nil {
		return res // 连不上就不猜，避免误报
	}
	res.Probes = append(res.Probes, probeBanner)
	raw := readLoop(conn, p.opt.MaxBanner, wait)
	conn.Close()
	if len(raw) > 0 {
		res.Banner = sanitizeBanner(raw)
		if det := identifyPassive(raw); det != nil {
			applyDet(res, det)
			return finish(res)
		}
	}
	if p.opt.DisableActive {
		return finish(p.portFallback(res, hintSvc))
	}
	bannerEmpty := len(raw) == 0

	// 服务端在标准端口上完全不出声（如 redis/mysql 之外的自研协议），
	// 直接跳到主动探测，省掉 TLS/HTTP 的空等。
	skipWeb := bannerEmpty && isOwnProtocolHint(hintSvc)

	// ---- 2. TLS：hint 是 https / 标准 TLS 端口 / banner 为空时尝试 ----
	var tlsConn *tls.Conn
	var certInfo string
	if !skipWeb && p.shouldTryTLS(hintSvc, port, bannerEmpty) {
		if w := p.step(deadline, tlsWait); w > 0 {
			res.Probes = append(res.Probes, probeTLS)
			if tc, info, err := p.tlsProbe(ctx, addr, host, w); err == nil {
				tlsConn, certInfo = tc, info
				res.TLS = true
			}
		}
	}

	// ---- 3. HTTP：TLS 成功 / banner 为空 / hint 指向 web 时发 HEAD ----
	if !skipWeb && p.shouldTryHTTP(hintSvc, port, res.TLS, bannerEmpty) {
		if w := p.step(deadline, httpWait); w > 0 {
			res.Probes = append(res.Probes, probeHTTP)
			var info *httpInfo
			if tlsConn != nil {
				info = p.doHTTP(tlsConn, host, w)
				tlsConn.Close()
				tlsConn = nil
			} else if c, derr := p.dial(ctx, addr, w); derr == nil {
				info = p.doHTTP(c, host, w)
				c.Close()
			}
			if info != nil {
				scheme := "http"
				if res.TLS {
					scheme = "https"
				}
				res.Service = scheme
				res.Confidence = ConfidenceCertain
				res.Product, res.Version = info.product, info.version
				if info.banner != "" {
					res.Banner = info.banner
				}
				// elasticsearch / docker 的 JSON 特征需要 body，HEAD 拿不到
				if extra, name := p.httpExtra(ctx, addr, host, res.TLS, hintSvc, port, deadline); extra != nil {
					res.Probes = append(res.Probes, name)
					applyDet(res, extra)
					if res.Banner == "" && extra.banner != "" {
						res.Banner = extra.banner
					}
				}
				return finish(res)
			}
		}
	}
	if tlsConn != nil {
		tlsConn.Close()
		tlsConn = nil
	}

	// TLS 成功但没有 HTTP 响应：按 hint 给一个 Probable 结论
	if res.TLS && res.Service == "" {
		res.Service = tlsServiceName(hintSvc)
		res.Confidence = ConfidenceProbable
		if res.Banner == "" && certInfo != "" {
			res.Banner = certInfo
		}
		return finish(res)
	}

	// ---- 4. 主动短命令：并发齐发，先命中的胜出 ----
	if det := p.runActive(ctx, addr, hintSvc, deadline, res); det != nil {
		applyDet(res, det)
		if res.Banner == "" && det.banner != "" {
			res.Banner = det.banner
		}
		return finish(res)
	}

	// ---- 4.5 二级探针：nmap 风格的兜底 ----
	//
	// 走到这里说明前面四步都没给出结论。对 HTTP/DNS/RMI/SOCKS/MS-SQL 这类
	// "客户端先说话"的协议，不发一个符合协议的请求服务端一个字都不回，
	// 前面几步必然全空。这一层只在**此时**才跑，所以识别出来的端口
	// 完全不额外发一个字节。
	if !p.opt.DisableActive {
		if fb := p.probeVersionFallback(ctx, host, port); fb != nil {
			// 二级结论优先级低：只填服务名/产品/版本，不覆盖已有的 banner 与 TLS 判定
			if res.Service == "" {
				res.Service = fb.Service
			}
			if res.Product == "" {
				res.Product = fb.Product
			}
			if res.Version == "" {
				res.Version = fb.Version
			}
			if res.Banner == "" && fb.Banner != "" {
				res.Banner = fb.Banner
			}
			if !res.TLS && fb.TLS {
				res.TLS = true
			}
			res.Confidence = fb.Confidence
			res.Probes = append(res.Probes, fb.Probes...)
			return finish(res)
		}
	}

	// ---- 5. 端口兜底 ----
	return finish(p.portFallback(res, hintSvc))
}

// IsWeb 仅 http/https 返回 true（socks5 等代理协议不算 web）。
func IsWeb(service string) bool {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "http", "https":
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// 预算与拨号
// ---------------------------------------------------------------------------

func (p *Prober) totalBudget() time.Duration {
	b := 6 * p.opt.Timeout
	if b > maxTotalBudget {
		b = maxTotalBudget
	}
	if b < minTotalBudget {
		b = minTotalBudget
	}
	return b
}

// step 返回本次探测可用的超时：不超过 want、不超过 Options.Timeout、
// 不超过剩余总预算；预算不足 50ms 时返回 0（表示不再发起新探测）。
func (p *Prober) step(deadline time.Time, want time.Duration) time.Duration {
	if want <= 0 {
		want = p.opt.Timeout
	}
	if want > p.opt.Timeout {
		want = p.opt.Timeout
	}
	rem := time.Until(deadline)
	if rem < 50*time.Millisecond {
		return 0
	}
	if want > rem {
		want = rem
	}
	return want
}

func (p *Prober) bannerWait(hintSvc string) time.Duration {
	// SSH/SMTP/FTP/POP3/IMAP/Telnet/MySQL/VNC/RTSP 等会主动打招呼，
	// 值得等满一个 Timeout；其余协议通常 250ms 内没有数据就是没有。
	if isBannerfulHint(hintSvc) {
		return p.opt.Timeout
	}
	if quietBannerWait > p.opt.Timeout {
		return p.opt.Timeout
	}
	return quietBannerWait
}

// dial 走调用方提供的 Dialer，并叠加一层 context 超时。
func (p *Prober) dial(ctx context.Context, addr string, wait time.Duration) (net.Conn, error) {
	if wait <= 0 {
		return nil, errNoBudget
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	return p.d.DialContext(dctx, "tcp", addr)
}

// ---------------------------------------------------------------------------
// 读原语
// ---------------------------------------------------------------------------

// readLoop 在 wait 内尽量把数据读到 max 字节；收到首批数据后只再等
// readTailWait，避免被慢速对端拖满整个超时。
func readLoop(conn net.Conn, max int, wait time.Duration) []byte {
	if conn == nil || max <= 0 || wait <= 0 {
		return nil
	}
	tail := readTailWait
	if tail > wait {
		tail = wait
	}
	buf := make([]byte, 0, max)
	tmp := make([]byte, 1024)
	deadline := time.Now().Add(wait)
	for len(buf) < max {
		if err := conn.SetReadDeadline(deadline); err != nil {
			break
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			if rem := max - len(buf); n > rem {
				n = rem
			}
			buf = append(buf, tmp[:n]...)
			deadline = time.Now().Add(tail)
		}
		if err != nil {
			break
		}
	}
	return buf
}

// writeRead 发一段数据再读响应（同一个连接，同一个超时窗口）。
func writeRead(conn net.Conn, payload []byte, max int, wait time.Duration) []byte {
	if conn == nil || wait <= 0 {
		return nil
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wait))
	if _, err := conn.Write(payload); err != nil {
		return nil
	}
	return readLoop(conn, max, wait)
}

// ---------------------------------------------------------------------------
// TLS / HTTP
// ---------------------------------------------------------------------------

func (p *Prober) tlsProbe(ctx context.Context, addr, host string, wait time.Duration) (*tls.Conn, string, error) {
	conn, err := p.dial(ctx, addr, wait)
	if err != nil {
		return nil, "", err
	}
	cfg := &tls.Config{
		InsecureSkipVerify: true, // 指纹探测不校验证书，只取证
		ServerName:         host, // IP 字面量时 Go 会自动省略 SNI
		MinVersion:         tls.VersionTLS10,
	}
	tc := tls.Client(conn, cfg)
	_ = tc.SetDeadline(time.Now().Add(wait))
	hctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		conn.Close()
		return nil, "", err
	}
	_ = tc.SetDeadline(time.Time{})
	cert := ""
	if st := tc.ConnectionState(); len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		cert = "tls cert subject=" + strings.TrimSpace(c.Subject.String()) +
			" issuer=" + strings.TrimSpace(c.Issuer.String())
	}
	return tc, cert, nil
}

type httpInfo struct {
	product string
	version string
	banner  string
}

func (p *Prober) doHTTP(conn net.Conn, host string, wait time.Duration) *httpInfo {
	req := "HEAD / HTTP/1.0\r\nHost: " + hostHeader(host) + "\r\nUser-Agent: " + httpUserAgent +
		"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	raw := writeRead(conn, []byte(req), 4096, wait)
	if len(raw) == 0 {
		return nil
	}
	text := string(raw)
	if !strings.HasPrefix(text, "HTTP/1.") && !strings.HasPrefix(text, "HTTP/2") {
		return nil
	}
	var server, powered string
	for _, line := range strings.Split(text, "\r\n")[1:] {
		key, val, ok := cutHeader(line)
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "server":
			server = val
		case "x-powered-by":
			powered = val
		}
	}
	info := &httpInfo{}
	if server != "" {
		info.product, info.version = parseServerHeader(server)
	}
	if info.product == "" && powered != "" {
		info.product, info.version = parseServerHeader(powered)
	}
	var parts []string
	if server != "" {
		parts = append(parts, "Server: "+server)
	}
	if powered != "" {
		parts = append(parts, "X-Powered-By: "+powered)
	}
	info.banner = strings.Join(parts, " ")
	return info
}

// httpExtra 针对 elasticsearch / docker 这类「HTTP 之上还有 JSON 特征」
// 的服务补一个 GET，只在 hint 或端口吻合时才发，避免无谓流量。
func (p *Prober) httpExtra(ctx context.Context, addr, host string, useTLS bool, hintSvc string, port int, deadline time.Time) (*detection, string) {
	var path string
	switch {
	case hintSvc == "elasticsearch" || port == 9200 || port == 9300:
		path = "/"
	case hintSvc == "docker" || port == 2375 || port == 2376:
		path = "/version"
	default:
		return nil, ""
	}
	wait := p.step(deadline, httpWait)
	if wait <= 0 {
		return nil, ""
	}
	var conn net.Conn
	if useTLS {
		c, _, err := p.tlsProbe(ctx, addr, host, wait)
		if err != nil {
			return nil, ""
		}
		conn = c
	} else {
		c, err := p.dial(ctx, addr, wait)
		if err != nil {
			return nil, ""
		}
		conn = c
	}
	defer conn.Close()

	req := "GET " + path + " HTTP/1.0\r\nHost: " + hostHeader(host) + "\r\nUser-Agent: " + httpUserAgent +
		"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	raw := writeRead(conn, []byte(req), 8192, wait)
	if len(raw) == 0 {
		return nil, ""
	}
	text := string(raw)
	switch {
	case strings.Contains(text, `"cluster_name"`) && (strings.Contains(text, `"lucene_version"`) || strings.Contains(text, "you know, for search")):
		ver := jsonStringValue(text, "number")
		return &detection{service: "elasticsearch", product: "Elasticsearch", version: ver, confidence: ConfidenceCertain}, "http-body"
	case strings.Contains(text, `"ApiVersion"`):
		ver := jsonStringValue(text, "Version")
		return &detection{service: "docker", product: "Docker", version: ver, confidence: ConfidenceCertain}, "http-body"
	}
	return nil, ""
}

// ---------------------------------------------------------------------------
// 主动探测（并发齐发）
// ---------------------------------------------------------------------------

func (p *Prober) runActive(ctx context.Context, addr, hintSvc string, deadline time.Time, res *Result) *detection {
	wait := p.step(deadline, activeWait)
	if wait <= 0 {
		return nil
	}
	probes := activeProbes(hintSvc)
	for _, ap := range probes {
		res.Probes = append(res.Probes, ap.name)
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()

	type outcome struct{ det *detection }
	ch := make(chan outcome, len(probes))
	for _, ap := range probes {
		ap := ap
		go func() {
			conn, err := p.dial(actx, addr, wait)
			if err != nil {
				ch <- outcome{}
				return
			}
			defer conn.Close()
			raw := writeRead(conn, ap.payload, p.opt.MaxBanner, wait)
			if len(raw) == 0 {
				ch <- outcome{}
				return
			}
			det := ap.check(raw)
			if det != nil {
				det.banner = sanitizeBanner(raw)
			}
			ch <- outcome{det: det}
		}()
	}
	for i := 0; i < len(probes); i++ {
		o := <-ch
		if o.det != nil {
			cancel() // 命中即收工，其余探测的连接随 ctx 取消关闭
			return o.det
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 收尾
// ---------------------------------------------------------------------------

// portFallback 只在 portdb 明确命中且能归一化时给端口结论。
func (p *Prober) portFallback(res *Result, hintSvc string) *Result {
	if res.Service != "" || hintSvc == "" {
		return res
	}
	res.Service = hintSvc
	res.Confidence = ConfidencePortOnly
	return res
}

func finish(res *Result) *Result {
	res.Banner = truncateBanner(res.Banner)
	if res.Service != "" && res.Confidence == ConfidenceUnknown {
		res.Confidence = ConfidenceProbable
	}
	return res
}

// applyDet 把一次命中的识别结果写进 Result。
func applyDet(res *Result, d *detection) {
	if d == nil {
		return
	}
	if d.service != "" {
		res.Service = d.service
	}
	if d.product != "" {
		res.Product = d.product
	}
	if d.version != "" {
		res.Version = d.version
	}
	if d.confidence > res.Confidence {
		res.Confidence = d.confidence
	}
}

// sanitizeBanner 单行化：CR/LF/TAB 变空格，其余不可打印字符变 '.'，
// 连续空白压成一个空格。
func sanitizeBanner(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	buf := make([]byte, 0, len(raw))
	for _, c := range raw {
		switch {
		case c == '\r' || c == '\n' || c == '\t':
			c = ' '
		case c < 0x20 || c > 0x7e:
			c = '.'
		}
		buf = append(buf, c)
	}
	return strings.Join(strings.Fields(string(buf)), " ")
}

// truncateBanner 截断到 <=200 字节（sanitizeBanner 之后已是纯 ASCII）。
func truncateBanner(s string) string {
	if len(s) <= resultBannerCap {
		return s
	}
	return s[:resultBannerCap]
}

func hostHeader(host string) string {
	if host == "" {
		return "localhost"
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func cutHeader(line string) (key, val string, ok bool) {
	i := strings.IndexByte(line, ':')
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
}
