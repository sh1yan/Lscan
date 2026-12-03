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
	timeout    time.Duration
	ua         string
	transport  *http.Transport
	client     *http.Client
	noRedirect *http.Client
}

// NewHTTPClient 构造 HTTP 客户端。proxy 形如 http://127.0.0.1:8080。
func NewHTTPClient(timeout time.Duration, d *Dialer, proxy string, threads int) (*HTTPClient, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if threads <= 0 {
		threads = 100
	}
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
	if proxy != "" {
		pu, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("http 代理地址解析失败: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	h := &HTTPClient{
		timeout:   timeout,
		ua:        defaultUA,
		transport: tr,
	}
	h.client = &http.Client{Transport: tr, Timeout: timeout * 3}
	h.noRedirect = &http.Client{
		Transport:     tr,
		Timeout:       timeout * 3,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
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
	URL    string
	Code   int
	Header http.Header
	Body   []byte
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
	req.Header.Set("Cookie", "rememberMe=1") // 顺带探测 shiro 默认 key 场景的指纹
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
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil && len(body) == 0 {
		return nil, err
	}
	return &Response{URL: target, Code: resp.StatusCode, Header: resp.Header, Body: body}, nil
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
