package oob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// 客户端默认超时：反连平台一般就在本机/同网段，2s 足够；
// 拉长只会让“平台挂了”这件事更晚被发现。
const (
	DefaultTimeout      = 2 * time.Second
	DefaultPollInterval = 500 * time.Millisecond
	maxHitsBody         = 1 << 20
)

// Client 跑扫描一侧的反连客户端。
//
// 它只依赖 net/http：反连这条链路要和端口内核（internal/netx）解耦，
// 后者带限速/代理语义，把反连请求塞进去会让“平台不可达”变成“扫描被限速”，
// 排查时非常难区分。
type Client struct {
	base     string // 形如 http://127.0.0.1:9999，去掉结尾斜杠
	hostPort string // 127.0.0.1:9999
	httpc    *http.Client
}

// New 校验并归一化收集器地址。接受 "10.0.0.5:9999" 这种省略 scheme 的写法。
func New(serverURL string) (*Client, error) {
	raw := strings.TrimSpace(serverURL)
	if raw == "" {
		return nil, fmt.Errorf("反连平台地址为空")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("反连平台地址非法 %q: %w", serverURL, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("反连平台地址只支持 http/https: %q", serverURL)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("反连平台地址缺少主机: %q", serverURL)
	}
	return &Client{
		base:     strings.TrimRight(u.String(), "/"),
		hostPort: u.Host,
		httpc:    &http.Client{Timeout: DefaultTimeout},
	}, nil
}

// BaseURL 返回归一化后的收集器地址（日志/报告用）
func (c *Client) BaseURL() string { return c.base }

// Token 生成一次 (模板 × 目标) 使用的反连 token。
//
// 加 lscan 前缀是为了在自建收集器/网关日志里一眼区分来源；16 hex 来自
// crypto/rand，避免 token 被相邻扫描猜到后串数据。
func (c *Client) Token() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败极罕见；退化成纳秒时间戳，仍保持“每次不同”这一最低要求
		return "lscan" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return "lscan" + hex.EncodeToString(b)
}

// URL 返回模板可直接渲染的完整反连地址。
func (c *Client) URL(token string) string {
	return c.base + "/" + url.PathEscape(strings.TrimSpace(token))
}

// Host 返回 host 形式（DNS 语义的场景会把它当域名用；本地 mock 只有 HTTP，
// 但渲染出来的字符串仍然带 token 路径，便于同一套 hit API 归因）。
func (c *Client) Host(token string) string {
	return c.hostPort + "/" + url.PathEscape(strings.TrimSpace(token))
}

// Health 探活。引擎启动时调用：失败只告警，不阻断扫描。
func (c *Client) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+apiPrefix+"api/health", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return fmt.Errorf("反连平台不可达（%s）: %w", c.base, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("反连平台健康检查失败（%s）: HTTP %d", c.base, resp.StatusCode)
	}
	return nil
}

// Check 查询某个 token 的命中。空 token 会让收集器返回全量，这里直接拒绝，
// 避免“忘了传 token”变成“把别人的命中算到自己头上”。
func (c *Client) Check(ctx context.Context, token string) ([]Hit, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("空 token")
	}
	endpoint := c.base + apiPrefix + "api/hits?token=" + url.QueryEscape(token)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("查询反连命中失败: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHitsBody))
	if err != nil {
		return nil, fmt.Errorf("读取反连命中响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("查询反连命中失败: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		Token string `json:"token"`
		Hits  []Hit  `json:"hits"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("解析反连命中响应失败: %w", err)
	}
	return payload.Hits, nil
}

// Wait 在 wait 时间内轮询 Check，命中即返回；超时/ctx 取消返回 nil。
//
// 轮询而不是长连接：收集器可以是任何实现了 hit API 的自建服务（包括只支持
// 同步 HTTP 的那种），把复杂度留在客户端这一侧。
func (c *Client) Wait(ctx context.Context, token string, wait time.Duration) []Hit {
	if wait < 0 {
		wait = 0
	}
	deadline := time.Now().Add(wait)
	for {
		if hits, err := c.Check(ctx, token); err == nil && len(hits) > 0 {
			return hits
		}
		remain := time.Until(deadline)
		if remain <= 0 {
			return nil
		}
		step := DefaultPollInterval
		if remain < step {
			step = remain
		}
		timer := time.NewTimer(step)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// Close 释放空闲连接（引擎退出时调用）
func (c *Client) Close() {
	if c != nil && c.httpc != nil {
		c.httpc.CloseIdleConnections()
	}
}
