package netx

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/saintfish/chardet"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

// 默认 UA：与老版本保持一致，附带 rememberMe 便于 shiro 类指纹
const defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/107.0.0.0 Safari/537.36"

// 单次响应体上限，防止被超大页面拖爆内存
const maxBodySize = 4 << 20

// HTTPClient 统一 HTTP 客户端：走 Dialer（代理/限速/超时），单例复用连接池。
type HTTPClient struct {
	timeout time.Duration
	ua      string
	// uaOverride 只记用户显式给的 -ua（空 = 没给）。
	// Get（webtitle 等）用 ua（含内置伪浏览器 UA 兜底），Do（PoC）用它决定
	// 要不要覆盖 PoC 专属 UA——没给 -ua 时 PoC 仍然用 DefaultPoCUserAgent，
	// 保持"漏洞验证请求稳定可复现"的原有语义。
	uaOverride string
	cookie     string
	transport  *http.Transport
	client     *http.Client
	noRedirect *http.Client

	// 请求成败计数：用来在"全部 web 请求都失败"时给一条明确告警。
	// 代理写错/挂掉时，早先的表现只是"命中 0 条"，看起来像目标没有站点。
	okCount   int64
	failCount int64
}

// Stats 返回成功/失败的请求数（原子读）
func (h *HTTPClient) Stats() (ok, fail int64) {
	if h == nil {
		return 0, 0
	}
	return atomic.LoadInt64(&h.okCount), atomic.LoadInt64(&h.failCount)
}

// HTTPSOptions HTTP 客户端构造参数
type HTTPOptions struct {
	Proxy   string
	Threads int
	// UserAgent 全局 UA 覆盖（空 = 内置 UA）
	UserAgent string
	// Cookie 全局 Cookie。
	//
	// 没有它，需要登录态的模板（后台弱口令、越权、未授权接口）全部跑不了：
	// pkg/poc 支持在模板里写 headers，但 CLI 层必须有一个"给所有请求带上会话"的开关，
	// 否则每次都要把 Cookie 硬编码进每一条模板。
	Cookie string
	// MaxRedirect 跟随的最大重定向次数（0 = 用一个都不跟随的 client）
	MaxRedirect int
}

// NewHTTPClient 构造 HTTP 客户端。proxy 形如 http://127.0.0.1:8080。
func NewHTTPClient(timeout time.Duration, d *Dialer, proxy string, threads int) (*HTTPClient, error) {
	// 这个便捷构造器沿用历史默认（最多跟 10 跳）；"0 = 不跟随"只在使用
	// HTTPOptions 显式传 0 时生效，等同 CLI 的 -max-redirect。
	return NewHTTPClientWithOptions(timeout, d, HTTPOptions{Proxy: proxy, Threads: threads, MaxRedirect: 10})
}

// NewHTTPClientWithOptions 构造 HTTP 客户端（带 UA / Cookie / 重定向策略）
func NewHTTPClientWithOptions(timeout time.Duration, d *Dialer, opt HTTPOptions) (*HTTPClient, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if opt.Threads <= 0 {
		opt.Threads = 100
	}
	threads := opt.Threads
	tr := &http.Transport{
		DialContext:         d.DialContext,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        threads * 4,
		MaxIdleConnsPerHost: 4,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     15 * time.Second,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   false,
	}
	if opt.Proxy != "" {
		pu, err := url.Parse(opt.Proxy)
		if err != nil {
			return nil, fmt.Errorf("http 代理地址解析失败: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	ua := defaultUA
	if s := strings.TrimSpace(opt.UserAgent); s != "" {
		ua = s
	}
	h := &HTTPClient{
		timeout:    timeout,
		ua:         ua,
		uaOverride: strings.TrimSpace(opt.UserAgent),
		cookie:     strings.TrimSpace(opt.Cookie),
		transport:  tr,
	}
	h.client = &http.Client{Transport: tr, Timeout: timeout * 3}
	h.noRedirect = &http.Client{
		Transport:     tr,
		Timeout:       timeout * 3,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	// -max-redirect：0 = 完全不跟随，N = 最多跟 N 跳。
	//
	// 早先只在 >0 时设置 CheckRedirect，0 落到 http.Client 的默认策略（最多 10 跳），
	// 与帮助文案"0 = 不跟随"相反。默认配置是 10，所以只有显式写 0 的调用方受影响。
	if opt.MaxRedirect <= 0 {
		h.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		// via 是"已经发出的请求"，第一次跳转时 len(via) == 1。
		// 用 len(via) >= n 会在第 N 次跳转前就停手，等价于"最多 N-1 跳"；
		// 判定必须是 len(via) > n，才是帮助里写的"最多跟 N 跳"。
		n := opt.MaxRedirect
		h.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) > n {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}
	return h, nil
}

// Close 关闭空闲连接
func (h *HTTPClient) Close() {
	if h != nil && h.transport != nil {
		h.transport.CloseIdleConnections()
	}
}

// FetchOptions 请求选项
type FetchOptions struct {
	Timeout    time.Duration
	NoRedirect bool
	Headers    map[string]string
	Method     string
	Path       string // 覆盖请求路径（例如 /favicon.ico）
}

// Response 精简响应
type Response struct {
	// URL 是调用方请求的地址（可能被 FetchOptions.Path 覆盖过）
	URL string
	// FinalURL 是跟随重定向之后真正返回响应的地址；未发生跳转时与 URL 相同。
	// 报告/台账里的 url 字段应该用它，否则"code=200 但 url 还停在第一跳"。
	FinalURL string
	Code     int
	Header   http.Header
	Body     []byte
}

// HeaderText 把响应头拼成文本，供指纹匹配使用
func (r *Response) HeaderText() string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for k, vs := range r.Header {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(vs, ", "))
		b.WriteString("\r\n")
	}
	return b.String()
}

// Length 响应体长度
func (r *Response) Length() int {
	if r == nil {
		return 0
	}
	return len(r.Body)
}

// Get 发起 GET 请求
func (h *HTTPClient) Get(ctx context.Context, rawURL string, opt FetchOptions) (*Response, error) {
	method := opt.Method
	if method == "" {
		method = http.MethodGet
	}
	target := rawURL
	if opt.Path != "" {
		u, err := url.Parse(rawURL)
		if err == nil {
			u.Path = opt.Path
			u.RawQuery = ""
			target = u.String()
		} else {
			target = strings.TrimRight(rawURL, "/") + opt.Path
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", h.ua)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	if h.cookie != "" {
		// 用户显式给了 -cookie：整条会话都要带上，覆盖默认的 shiro 探测 cookie
		req.Header.Set("Cookie", h.cookie)
	} else {
		req.Header.Set("Cookie", "rememberMe=1") // 顺带探测 shiro 默认 key 场景的指纹
	}
	// 不写 Connection: close：Transport 配了连接池（MaxIdleConns/IdleConnTimeout），
	// 强制短连接会让每条 PoC 都重做一次 TCP+TLS 握手，还留下一堆 TIME_WAIT。
	for k, v := range opt.Headers {
		req.Header.Set(k, v)
	}
	client := h.client
	if opt.NoRedirect {
		client = h.noRedirect
	}
	if opt.Timeout > 0 {
		ctx2, cancel := context.WithTimeout(ctx, opt.Timeout)
		defer cancel()
		req = req.WithContext(ctx2)
	}
	resp, err := client.Do(req)
	if err != nil {
		atomic.AddInt64(&h.failCount, 1)
		return nil, err
	}
	atomic.AddInt64(&h.okCount, 1)
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil && len(body) == 0 {
		return nil, err
	}
	finalURL := target
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return &Response{URL: target, FinalURL: finalURL, Code: resp.StatusCode, Header: resp.Header, Body: body}, nil
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// PageTitle 提取页面标题，自动处理 gbk/gb2312 编码
func PageTitle(body []byte, header http.Header) string {
	m := titleRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	raw := m[1]
	if needGBK(string(raw), body, header) {
		if decoded, err := decodeGBK(raw); err == nil {
			raw = decoded
		}
	}
	t := strings.TrimSpace(string(raw))
	// 标题里嵌标签是非法 HTML 但确实存在（<title>a<b>c</b></title>），
	// 先剥标签再反转义实体，否则终端里看到的是一串 &amp; / &lt; 噪音。
	t = stripTags(t)
	// 实体反转义必须在最后：&amp;lt; 这类双重转义的页面也会被还原成 "<"
	t = html.UnescapeString(t)
	t = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ", "\u00a0", " ").Replace(t)
	t = strings.Join(strings.Fields(t), " ")
	if len([]rune(t)) > 120 {
		t = string([]rune(t)[:120])
	}
	return t
}

var tagRe = regexp.MustCompile(`<[^>]{0,256}>`)

// stripTags 去掉标题里混进来的标签
func stripTags(s string) string {
	if !strings.Contains(s, "<") {
		return s
	}
	return tagRe.ReplaceAllString(s, "")
}

func needGBK(title string, body []byte, header http.Header) bool {
	if header != nil {
		if cs := header.Get("Content-Type"); strings.Contains(strings.ToLower(cs), "gb") {
			return true
		}
	}
	// meta charset
	if idx := strings.Index(strings.ToLower(string(body[:min(len(body), 1024)])), "charset="); idx >= 0 {
		tail := strings.ToLower(string(body[idx:min(len(body), idx+40)]))
		if strings.Contains(tail, "gbk") || strings.Contains(tail, "gb2312") {
			return true
		}
	}
	d := chardet.NewTextDetector()
	if r, err := d.DetectBest([]byte(title)); err == nil && r != nil {
		cs := strings.ToLower(r.Charset)
		return strings.HasPrefix(cs, "gb")
	}
	return false
}

func decodeGBK(b []byte) ([]byte, error) {
	return io.ReadAll(transform.NewReader(strings.NewReader(string(b)), simplifiedchinese.GBK.NewDecoder()))
}

// GuessScheme 根据端口/TLS 握手判断 http 或 https
func (d *Dialer) GuessScheme(host string, port int, timeout time.Duration) string {
	switch port {
	case 443, 8443, 9443, 6443, 10250:
		return "https"
	}
	if d.TLSProbe(net.JoinHostPort(host, fmt.Sprint(port)), timeout) {
		return "https"
	}
	return "http"
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
