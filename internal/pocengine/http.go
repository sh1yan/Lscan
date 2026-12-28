package pocengine

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/netx"
	"Lscan/pkg/poc"
)

// send 执行一次规则请求，并把 request/response 变量写回变量表。
func (r *runner) send(ctx context.Context, req poc.Request) bool {
	rr, spec, err := r.doRequest(ctx, req)
	if err != nil {
		r.addErr("规则 %s 请求失败: %v", ruleKeyOf(req), err)
		// 失败也保留 request 变量，便于模板里判断“请求没通”
		r.lastReq = requestMap(spec, nil)
		r.lastResp = nil
		r.vars["request"] = r.lastReq
		r.vars["response"] = responseMap(nil)
		r.vars["response_text"] = ""
		return false
	}
	r.lastReq = requestMap(spec, rr)
	r.lastResp = responseMap(rr)
	r.vars["request"] = r.lastReq
	r.vars["response"] = r.lastResp
	r.vars["response_text"] = string(rr.Body)
	r.vars["target"] = rr.FinalURL
	r.vars["fulltarget"] = rr.FinalURL
	r.out.URL = rr.FinalURL
	return true
}

func ruleKeyOf(req poc.Request) string {
	if req.Path != "" {
		return req.Path
	}
	if req.Raw != "" {
		return "raw"
	}
	return req.Type
}

func (r *runner) doRequest(ctx context.Context, req poc.Request) (*netx.RichResponse, *netx.RequestSpec, error) {
	switch {
	case strings.TrimSpace(req.Raw) != "":
		rr, spec, err := r.doRaw(ctx, req)
		return rr, spec, err
	case req.Type == "tcp" || req.Type == "udp" || req.Type == "ssl":
		rr, spec, err := r.doNet(ctx, req)
		return rr, spec, err
	default:
		rr, spec, err := r.doHTTP(ctx, req)
		return rr, spec, err
	}
}

// doHTTP 执行普通 HTTP 规则。
func (r *runner) doHTTP(ctx context.Context, req poc.Request) (*netx.RichResponse, *netx.RequestSpec, error) {
	base, err := url.Parse(r.target.String())
	if err != nil {
		return nil, nil, err
	}
	// type: https / http 强制切换 scheme（与 xray 语义一致）
	switch req.Type {
	case "https":
		base.Scheme = "https"
	case "http":
		base.Scheme = "http"
	}
	targetURL := netx.BuildURL(base, req.Path)
	if req.Path != "" && strings.HasPrefix(strings.TrimSpace(req.Path), "http") {
		targetURL = strings.TrimSpace(req.Path)
	}

	spec := &netx.RequestSpec{
		Method:          req.Method,
		URL:             targetURL,
		Body:            []byte(req.Body),
		HostOverride:    req.Host,
		FollowRedirects: req.FollowRedirects,
		Timeout:         r.eng.opt.timeout(),
		MaxBody:         r.eng.opt.MaxBody,
	}
	for _, h := range req.Headers {
		spec.Headers = append(spec.Headers, netx.HeaderKV{Key: h.Key, Value: h.Value})
	}
	// -poc-cache：同一目标内的相同 GET 直接复用上一次响应
	key := cacheKey(spec)
	if key != "" {
		if hit, ok := r.eng.cache.get(key); ok {
			r.debug("HTTP %s %s -> %d (缓存命中)", spec.Method, targetURL, hit.Code)
			return cloneResp(hit), spec, nil
		}
	}
	rr, err := r.eng.httpc.Do(ctx, *spec)
	if err != nil {
		return rr, spec, err
	}
	if key != "" {
		r.eng.cache.put(key, cloneResp(rr))
	}
	r.debug("HTTP %s %s -> %d (%d bytes, %s)", spec.Method, targetURL, rr.Code, len(rr.Body), rr.Latency.Round(time.Millisecond))
	return rr, spec, nil
}

// cacheKey 生成响应缓存 key；不可缓存的请求返回空串。
//
// 只缓存 GET（含未写 method 时的默认语义）、无 body 的请求；key 里带上请求头，
// 避免把不同 Cookie / Referer 的响应混用。
func cacheKey(spec *netx.RequestSpec) string {
	if spec == nil {
		return ""
	}
	m := strings.ToUpper(strings.TrimSpace(spec.Method))
	if m == "" {
		m = "GET"
	}
	if m != "GET" || len(spec.Body) > 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(m)
	b.WriteString(" ")
	b.WriteString(spec.URL)
	// follow_redirects 决定拿到 302 还是跟随后的 200：同一个 URL 在两种策略下
	// 响应形态完全不同，不进 key 会让两条模板互相串用对方的响应。
	if spec.FollowRedirects {
		b.WriteString(" follow=1")
	} else {
		b.WriteString(" follow=0")
	}
	if spec.HostOverride != "" {
		b.WriteString(" host=")
		b.WriteString(spec.HostOverride)
	}
	// 头部顺序不固定时也要命中同一 key，这里排序后拼接
	hs := make([]string, 0, len(spec.Headers))
	for _, h := range spec.Headers {
		hs = append(hs, strings.ToLower(h.Key)+":"+h.Value)
	}
	sort.Strings(hs)
	for _, h := range hs {
		b.WriteString("\n")
		b.WriteString(h)
	}
	return b.String()
}

// doRaw 执行原始 HTTP 报文规则：解析报文头后走统一 HTTP 客户端。
//
// 说明：这里不做“逐字节复刻原始报文”，因为 net/http 会重排头、补 Content-Length。
// 对漏洞验证来说，路径、方法、Host、头、Body 的语义一致才是关键；
// 证据里的 RequestRaw 仍然保留渲染后的原始文本，方便人工复核。
func (r *runner) doRaw(ctx context.Context, req poc.Request) (*netx.RichResponse, *netx.RequestSpec, error) {
	method, path, headers, body, hostHeader, err := parseRawRequest(req.Raw)
	if err != nil {
		return nil, nil, err
	}
	base, err := url.Parse(r.target.String())
	if err != nil {
		return nil, nil, err
	}
	switch req.Type {
	case "https":
		base.Scheme = "https"
	case "http":
		base.Scheme = "http"
	}
	targetURL := netx.BuildURL(base, path)
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		targetURL = path
	}
	spec := &netx.RequestSpec{
		Method:          method,
		URL:             targetURL,
		Body:            body,
		HostOverride:    hostHeader,
		FollowRedirects: req.FollowRedirects,
		Timeout:         r.eng.opt.timeout(),
		MaxBody:         r.eng.opt.MaxBody,
	}
	for _, h := range headers {
		if strings.EqualFold(h.Key, "Host") {
			continue
		}
		if strings.EqualFold(h.Key, "Content-Length") {
			continue
		}
		spec.Headers = append(spec.Headers, h)
	}
	rr, err := r.eng.httpc.Do(ctx, *spec)
	if err != nil {
		return rr, spec, err
	}
	// 证据用原始报文，保真度更高
	rr.RequestRaw = truncate(req.Raw, 8192)
	r.debug("RAW %s %s -> %d", method, targetURL, rr.Code)
	return rr, spec, nil
}

// parseRawRequest 解析原始 HTTP 报文
func parseRawRequest(raw string) (method, path string, headers []netx.HeaderKV, body []byte, host string, err error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	head := raw
	rest := ""
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		head = raw[:i]
		rest = raw[i+2:]
	}
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return "", "", nil, nil, "", fmt.Errorf("原始报文为空")
	}
	parts := strings.Fields(strings.TrimSpace(lines[0]))
	if len(parts) < 2 {
		return "", "", nil, nil, "", fmt.Errorf("无法解析请求行: %q", lines[0])
	}
	method = parts[0]
	path = parts[1]
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if strings.EqualFold(key, "Host") {
			host = val
		}
		headers = append(headers, netx.HeaderKV{Key: key, Value: val})
	}
	body = []byte(rest)
	return method, path, headers, body, host, nil
}

// doNet 执行 tcp / udp / ssl 规则。
func (r *runner) doNet(ctx context.Context, req poc.Request) (*netx.RichResponse, *netx.RequestSpec, error) {
	addr := r.netAddr(req)
	timeout := r.eng.opt.timeout()
	if req.ReadTimeout > 0 {
		timeout = time.Duration(req.ReadTimeout) * time.Second
	}
	spec := &netx.RequestSpec{URL: addr, Method: strings.ToUpper(req.Type)}
	var conn net.Conn
	var err error
	if req.Type == "udp" {
		conn, err = r.eng.dialer.DialUDPCtx(ctx, addr, timeout)
	} else {
		dctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, err = r.eng.dialer.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return nil, spec, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if req.Type == "ssl" {
		host := r.target.Host
		if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			host = h
		}
		tlsConn := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true})
		if err := tlsConn.Handshake(); err != nil {
			return nil, spec, err
		}
		conn = tlsConn
	}

	start := time.Now()
	var chunks []byte
	var lastWrite []byte
	if len(req.Steps) > 0 {
		for _, step := range req.Steps {
			if step.Write != nil {
				data := decodeData(step.Write.Data, step.Write.DataType)
				if _, err := conn.Write(data); err != nil {
					return nil, spec, err
				}
				lastWrite = data
			}
			if step.Read != nil {
				size := step.Read.ReadSize
				if size <= 0 {
					size = req.ReadSize
				}
				readTimeout := timeout
				if step.Read.ReadTimeout > 0 {
					readTimeout = time.Duration(step.Read.ReadTimeout) * time.Second
				}
				data, err := readConn(conn, size, readTimeout, step.Read.ReadUntil)
				if err != nil && len(data) == 0 {
					return nil, spec, err
				}
				chunks = append(chunks, data...)
				if step.Read.SaveAs != "" {
					switch strings.ToLower(step.Read.ReadType) {
					case "string":
						r.vars[step.Read.SaveAs] = string(data)
					case "bytes":
						r.vars[step.Read.SaveAs] = data
					default:
						r.vars[step.Read.SaveAs] = data
					}
				}
			}
		}
	} else {
		data := decodeData(req.Data, req.DataType)
		if len(data) > 0 {
			if _, err := conn.Write(data); err != nil {
				return nil, spec, err
			}
			lastWrite = data
		}
		readSize := req.ReadSize
		if readSize <= 0 {
			readSize = 4096
		}
		data, err := readConn(conn, readSize, timeout, "")
		if err != nil && len(data) == 0 {
			return nil, spec, err
		}
		chunks = data
	}

	raw := chunks
	rr := &netx.RichResponse{
		URL:         addr,
		FinalURL:    addr,
		Code:        0,
		Body:        raw,
		RequestRaw:  addr + "\r\n" + string(lastWrite),
		ResponseRaw: string(raw),
		Latency:     time.Since(start),
	}
	if len(raw) == 0 {
		return rr, spec, nil
	}
	return rr, spec, nil
}

func (r *runner) netAddr(req poc.Request) string {
	host := r.target.Host
	port := r.target.Port
	if req.Host != "" {
		h := strings.TrimSpace(req.Host)
		if strings.Contains(h, "://") {
			if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
				host = u.Hostname()
				if p := u.Port(); p != "" {
					port, _ = strconv.Atoi(p)
				}
			}
		} else if hh, pp, err := net.SplitHostPort(h); err == nil {
			host = hh
			port, _ = strconv.Atoi(pp)
		} else {
			host = h
		}
	}
	if req.Port > 0 {
		port = req.Port
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func decodeData(data, typ string) []byte {
	if strings.EqualFold(typ, "hex") {
		cleaned := strings.NewReplacer("0x", "", " ", "", "\n", "", "\r", "", "\t", "").Replace(data)
		if len(cleaned)%2 != 0 {
			cleaned = "0" + cleaned
		}
		if b, err := hex.DecodeString(cleaned); err == nil {
			return b
		}
		return []byte(data)
	}
	return []byte(data)
}

// readConn 读一次响应：直到读满 size / 超时 / 遇到 readUntil。
func readConn(conn net.Conn, size int, timeout time.Duration, readUntil string) ([]byte, error) {
	if size <= 0 || size > 1<<20 {
		size = 1 << 16
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	var buf []byte
	tmp := make([]byte, 2048)
	for len(buf) < size {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if readUntil != "" && strings.Contains(string(buf), readUntil) {
				return buf, nil
			}
		}
		if err != nil {
			if len(buf) > 0 {
				return buf, nil
			}
			return buf, err
		}
	}
	return buf, nil
}

// responseMap 把响应转成表达式可访问的 map。
//
// 字段与 xray v2 对齐：status/body/headers/content_type/raw/raw_header/latency/url。
func responseMap(rr *netx.RichResponse) map[string]any {
	if rr == nil {
		return map[string]any{
			"status":       int64(0),
			"body":         []byte{},
			"headers":      map[string]string{},
			"content_type": "",
			"raw":          []byte{},
			"raw_header":   []byte{},
			"latency":      int64(0),
			"url":          urlMap(nil),
			"proto":        "",
		}
	}
	headers := make(map[string]string, len(rr.Header))
	for k, vs := range rr.Header {
		headers[k] = strings.Join(vs, "; ")
	}
	u, _ := url.Parse(rr.FinalURL)
	raw := rr.ResponseRaw
	if raw == "" {
		raw = string(rr.Body)
	}
	return map[string]any{
		"status":       int64(rr.Code),
		"body":         rr.Body,
		"headers":      headers,
		"content_type": headerGet(rr.Header, "Content-Type"),
		"raw":          []byte(raw),
		"raw_header":   []byte(rr.HeaderText()),
		"latency":      int64(rr.Latency / time.Millisecond),
		"url":          urlMap(u),
		"proto":        rr.FinalURL,
	}
}

func headerGet(h interface{ Get(string) string }, name string) string {
	if h == nil {
		return ""
	}
	return h.Get(name)
}

func requestMap(spec *netx.RequestSpec, rr *netx.RichResponse) map[string]any {
	headers := map[string]string{}
	if spec != nil {
		for _, h := range spec.Headers {
			if prev, ok := headers[h.Key]; ok && prev != "" {
				headers[h.Key] = prev + "; " + h.Value
				continue
			}
			headers[h.Key] = h.Value
		}
		if spec.HostOverride != "" {
			headers["Host"] = spec.HostOverride
		}
	}
	u := (*url.URL)(nil)
	if spec != nil {
		u, _ = url.Parse(spec.URL)
	}
	raw := ""
	if rr != nil {
		raw = rr.RequestRaw
	}
	m := map[string]any{
		"url":          urlMap(u),
		"method":       methodOf(spec),
		"headers":      headers,
		"content_type": headers["Content-Type"],
		"raw":          []byte(raw),
		"raw_header":   []byte(""),
		"body":         []byte{},
	}
	if spec != nil {
		m["body"] = spec.Body
	}
	return m
}

func methodOf(spec *netx.RequestSpec) string {
	if spec == nil {
		return ""
	}
	return spec.Method
}

// urlObject 是 request.url / {{hosturl}} 这类“URL 对象”。
//
// 它既是 map（支持 url.host / url.path 字段访问，走 expr.MapLike），
// 又是 fmt.Stringer（渲染成完整 URL）。早先直接返回 map[string]any，
// 模板里 {{hosturl}} 会被渲染成 "map[domain:... host:... ]" 发给目标。
type urlObject map[string]any

// MapValue 实现 expr.MapLike：字段访问走这里（大小写不敏感）
func (u urlObject) MapValue(key string) (any, bool) {
	if v, ok := u[key]; ok {
		return v, true
	}
	for k, v := range u {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// String 渲染成标准 URL：scheme://host/path?query#fragment
func (u urlObject) String() string {
	scheme, _ := u["scheme"].(string)
	host, _ := u["host"].(string)
	path, _ := u["path"].(string)
	query, _ := u["query"].(string)
	fragment, _ := u["fragment"].(string)
	var b strings.Builder
	if scheme != "" {
		b.WriteString(scheme)
		b.WriteString("://")
	}
	b.WriteString(host)
	if path != "" {
		b.WriteString(path)
	}
	if query != "" {
		b.WriteString("?")
		b.WriteString(query)
	}
	if fragment != "" {
		b.WriteString("#")
		b.WriteString(fragment)
	}
	return b.String()
}

func urlMap(u *url.URL) urlObject {
	if u == nil {
		return urlObject{
			"scheme": "", "domain": "", "host": "", "port": "",
			"path": "", "query": "", "fragment": "",
		}
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else if u.Scheme == "http" {
			port = "80"
		}
	}
	return urlObject{
		"scheme":   u.Scheme,
		"domain":   u.Hostname(),
		"host":     u.Host,
		"port":     port,
		"path":     u.Path,
		"query":    u.RawQuery,
		"fragment": u.Fragment,
	}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[已截断]"
}

// snapshotEvidence 取当前请求/响应的证据快照。
func (r *runner) snapshotEvidence(rule string) *Evidence {
	ev := &Evidence{Rule: rule}
	if rr, ok := r.lastReq["raw"].([]byte); ok {
		ev.Request = truncate(string(rr), 8192)
	}
	if r.lastResp != nil {
		if raw, ok := r.lastResp["raw"].([]byte); ok {
			ev.Response = truncate(string(raw), 16384)
		}
		ev.Latency = time.Duration(toInt(r.lastResp["latency"])) * time.Millisecond
	}
	if ev.Request == "" && ev.Response == "" {
		return nil
	}
	return ev
}

// selectEvidences 从全部命中证据里挑最多 5 条写进 Outcome。
//
// 优先级：带外反连证据（最硬的证据，保持原实现放在首位）→ 最终判定规则
// 那条证据 → 其余按时间倒序补足。早先直接截前 5 条：像 CVE-2021-3129
// 这种 5 条前置步骤 + 1 条最终判定的模板，报告里只剩前置请求（可能还是
// 404/500 的过程响应），真正打出漏洞特征的最后一条反而被截掉了。
func selectEvidences(all []Evidence, decisiveRule string) []Evidence {
	const maxEvidence = 5
	out := make([]Evidence, 0, maxEvidence)
	if len(all) == 0 {
		return out
	}
	if len(all) <= maxEvidence {
		return append(out, all...)
	}
	used := make(map[int]bool, maxEvidence)
	add := func(i int) {
		if len(out) >= maxEvidence || used[i] {
			return
		}
		used[i] = true
		out = append(out, all[i])
	}
	for i := range all {
		if all[i].Rule == "oob" {
			add(i)
		}
	}
	if decisiveRule != "" && decisiveRule != "oob" {
		for i := len(all) - 1; i >= 0; i-- {
			if all[i].Rule == decisiveRule {
				add(i)
				break
			}
		}
	}
	for i := len(all) - 1; i >= 0 && len(out) < maxEvidence; i-- {
		add(i)
	}
	return out
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	default:
		return 0
	}
}
