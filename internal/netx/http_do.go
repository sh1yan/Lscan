package netx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// DefaultPoCUserAgent PoC 扫描默认 UA。和 webtitle 的“伪浏览器”UA 不同：
// 漏洞验证需要的是稳定可复现的请求，而不是伪装成某个浏览器版本。
const DefaultPoCUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 lscan"

// HeaderKV 有序请求头，保留模板里的书写顺序（有些 WAF 对顺序敏感）
type HeaderKV struct {
	Key   string
	Value string
}

// RequestSpec 一次 HTTP 请求的全部要素
type RequestSpec struct {
	Method string
	URL    string
	// Headers 按顺序写入；同名头可重复出现
	Headers []HeaderKV
	Body    []byte
	// HostOverride 覆盖 Host 头（虚拟主机探测 / IP 直连域名）
	HostOverride string
	// FollowRedirects 是否跟随 3xx
	FollowRedirects bool
	// Timeout 单请求超时（0 使用客户端默认）
	Timeout time.Duration
	// MaxBody 响应体上限（0 使用全局默认）
	MaxBody int64
	// SkipDefaultUA 不注入默认 UA（模板自己写了 User-Agent 时也无需设置，
	// 这里只控制“模板没写时要不要补一个”）
	SkipDefaultUA bool
}

// RichResponse 带原始报文与耗时信息的响应，供 PoC 证据链与表达式使用。
type RichResponse struct {
	// URL 请求的原始 URL（未跟随重定向）
	URL string
	// FinalURL 跟随重定向后的最终 URL
	FinalURL string
	Code     int
	Header   http.Header
	Body     []byte
	// RequestRaw / ResponseRaw 报文文本（已截断），用于报告与复核
	RequestRaw  string
	ResponseRaw string
	Latency     time.Duration
	// Truncated 响应体是否因超过上限被截断
	Truncated bool
}

// HeaderText 响应头文本
func (r *RichResponse) HeaderText() string {
	if r == nil {
		return ""
	}
	return dumpHeader(r.Header)
}

// BodyString 响应体字符串
func (r *RichResponse) BodyString() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

// Do 执行一次 HTTP 请求，返回统一响应。
//
// 与 Get 的区别：支持任意方法/请求体/有序头/Host 覆盖，并保留原始报文，
// 这是 PoC 引擎和“证据化报告”需要的能力。
func (h *HTTPClient) Do(ctx context.Context, spec RequestSpec) (*RichResponse, error) {
	method := strings.TrimSpace(spec.Method)
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if len(spec.Body) > 0 {
		bodyReader = bytes.NewReader(spec.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, spec.URL, bodyReader)
	if err != nil {
		return nil, err
	}
	// 默认头：UA / Accept；POST 兜底 Content-Type，与主流扫描器行为一致。
	//
	// UA 以「模板自己写的」优先，其次才是全局 -ua（HTTPClient.ua，构造时已把
	// 用户值或内置默认算好）。早先这里写死 DefaultPoCUserAgent，导致两条链路都失效：
	// 全局 -ua 对 PoC 无效；模板里写的 User-Agent 也会因为 http.Header 里已有值
	// 被排到第二个，而 Go 只发第一个 UA（reqWriteExcludeHeader 特殊处理），等于被静默丢弃。
	tplUA, tplCookie := false, false
	for _, kv := range spec.Headers {
		switch {
		case strings.EqualFold(kv.Key, "User-Agent"):
			tplUA = true
		case strings.EqualFold(kv.Key, "Cookie"):
			tplCookie = true
		}
	}
	if !spec.SkipDefaultUA && !tplUA {
		// 默认用 PoC 专属 UA（稳定可复现）；用户显式 -ua 时才覆盖。
		ua := strings.TrimSpace(h.uaOverride)
		if ua == "" {
			ua = DefaultPoCUserAgent
		}
		req.Header.Set("User-Agent", ua)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "*/*")
	}
	if len(spec.Body) > 0 && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	// 全局 -cookie：需要登录态才能验的模板（后台弱口令 / 越权 / 未授权接口）全靠它。
	// 模板里显式写了 Cookie 就以模板为准，否则整条会话都带上。
	if h.cookie != "" && !tplCookie {
		req.Header.Set("Cookie", h.cookie)
	}
	for _, kv := range spec.Headers {
		if strings.EqualFold(kv.Key, "Host") {
			req.Host = kv.Value
			continue
		}
		// 模板里的头可能重复（例如多个 Cookie），用 Add 保留
		req.Header.Add(kv.Key, kv.Value)
	}
	if spec.HostOverride != "" {
		req.Host = spec.HostOverride
	}

	client := h.client
	if !spec.FollowRedirects {
		client = h.noRedirect
	}
	if spec.Timeout > 0 {
		var cancel context.CancelFunc
		ctx2, c := context.WithTimeout(ctx, spec.Timeout)
		cancel = c
		defer cancel()
		req = req.WithContext(ctx2)
	}

	reqRaw := dumpRequest(req, spec.Body)
	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)
	if err != nil {
		// 请求失败也返回部分信息，便于 debug 日志
		return &RichResponse{URL: spec.URL, FinalURL: spec.URL, RequestRaw: reqRaw, Latency: latency}, err
	}
	defer resp.Body.Close()

	limit := spec.MaxBody
	if limit <= 0 {
		limit = maxBodySize
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	truncated := false
	if int64(len(body)) > limit {
		body = body[:limit]
		truncated = true
	}
	if readErr != nil && len(body) == 0 {
		return nil, readErr
	}

	finalURL := spec.URL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	rr := &RichResponse{
		URL:         spec.URL,
		FinalURL:    finalURL,
		Code:        resp.StatusCode,
		Header:      resp.Header,
		Body:        body,
		RequestRaw:  reqRaw,
		ResponseRaw: dumpResponse(resp, body),
		Latency:     latency,
		Truncated:   truncated,
	}
	return rr, nil
}

// dumpRequest 生成“可读、可重放”的请求报文。
//
// 注意：这是给人看的证据，不是逐字节的线上报文（http.Client 会重排头、
// 自动加 Transfer-Encoding 等）。对 PoC 复核已经足够。
func dumpRequest(req *http.Request, body []byte) string {
	var b strings.Builder
	b.WriteString(req.Method)
	b.WriteString(" ")
	if req.URL != nil {
		uri := req.URL.RequestURI()
		if uri == "" {
			uri = "/"
		}
		b.WriteString(uri)
	}
	b.WriteString(" HTTP/1.1\r\n")
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if host != "" {
		b.WriteString("Host: ")
		b.WriteString(host)
		b.WriteString("\r\n")
	}
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range req.Header[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	if len(body) > 0 || req.ContentLength != 0 {
		b.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(body)))
	}
	b.WriteString("\r\n")
	if len(body) > 0 {
		if len(body) > 4096 {
			b.Write(body[:4096])
			b.WriteString("\r\n...[请求体已截断]")
		} else {
			b.Write(body)
		}
	}
	return truncateText(b.String(), 8192)
}

func dumpResponse(resp *http.Response, body []byte) string {
	var b strings.Builder
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	b.WriteString(fmt.Sprintf("%s %d %s\r\n", proto, resp.StatusCode, http.StatusText(resp.StatusCode)))
	b.WriteString(dumpHeader(resp.Header))
	b.WriteString("\r\n")
	if len(body) > 4096 {
		b.Write(body[:4096])
		b.WriteString("\r\n...[响应体已截断]")
	} else {
		b.Write(body)
	}
	return truncateText(b.String(), 16384)
}

func dumpHeader(h http.Header) string {
	if h == nil {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(h[k], "; "))
		b.WriteString("\r\n")
	}
	return b.String()
}

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !isUTF8Boundary(s, cut) {
		cut--
	}
	return s[:cut] + "...[已截断]"
}

func isUTF8Boundary(s string, i int) bool {
	if i <= 0 || i >= len(s) {
		return true
	}
	return s[i]&0xC0 != 0x80
}

// BuildURL 把 base 与模板 path 拼成完整 URL。
//
// 规则（与 xray v2 对齐）：
//   - path 以 ^ 开头：视为绝对路径，替换 base 的 path
//   - path 为空或 "/"：使用 base 的 path（base 为空则 "/"）
//   - path 不以 / 开头：自动补 "/"
//   - 空格与 # 需要转义（模板里常直接写空格）
func BuildURL(base *url.URL, path string) string {
	path = strings.TrimSpace(path)
	if base == nil {
		return path
	}
	u := *base
	if path == "" || path == "/" {
		if u.Path == "" {
			u.Path = "/"
		}
		return u.String()
	}
	escape := func(s string) string {
		s = strings.ReplaceAll(s, " ", "%20")
		s = strings.ReplaceAll(s, "#", "%23")
		return s
	}
	if strings.HasPrefix(path, "^") {
		raw := escape(strings.TrimPrefix(path, "^"))
		u.Path = ""
		u.RawQuery = ""
		u.Fragment = ""
		base2 := u.Scheme + "://" + u.Host
		if !strings.HasPrefix(raw, "/") {
			raw = "/" + raw
		}
		return base2 + raw
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = escape(path)
	raw := u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/") + path
	return raw
}

// JoinTarget 拼接 host:port，兼容 IPv6
func JoinTarget(host string, port int) string {
	if port <= 0 {
		return host
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return net.JoinHostPort(host, fmt.Sprint(port))
	}
	return fmt.Sprintf("%s:%d", host, port)
}
