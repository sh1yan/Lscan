// Package plugins 存放 Lscan 的内置插件实现。
//
// 每个文件一个插件，通过 init() 自注册；新增插件无需修改引擎或任何映射表。
package plugins

import (
	"io"
	"net"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/plugin"
)

// isOpen 快速确认端口开放。端口扫描阶段已确认过的目标只需一次极短连接；
// 单插件模式（-m xxx）下这是唯一的开放判定，避免对关闭端口空转字典。
func isOpen(c *plugin.Context) bool {
	conn, err := c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), c.Timeout())
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// bruteProgress 生成节流后的爆破进度回调（最多每秒一次）
func bruteProgress(c *plugin.Context, service string) func(int, int) {
	var last time.Time
	return func(tried, total int) {
		now := time.Now()
		if now.Sub(last) < time.Second && tried < total {
			return
		}
		last = now
		pct := 0.0
		if total > 0 {
			pct = float64(tried) * 100 / float64(total)
		}
		c.Log.Info("[%s] %s 爆破进度 %d/%d (%.0f%%)", service, c.Target.Addr(), tried, total, pct)
	}
}

// runBrute 统一调用爆破引擎，返回是否命中与命中凭据
func runBrute(c *plugin.Context, service string, check brute.CheckFunc) brute.Result {
	// -upf 优先：只验证已知凭据对，不跑字典（避免无谓尝试触发账号锁定）
	fixed := c.FixedCredentials()
	users := c.Users()
	passes := c.Passwords()
	tmpl := c.PassTemplates()

	if len(fixed) == 0 {
		if len(users) == 0 || (len(passes) == 0 && len(tmpl) == 0) {
			c.Log.Debug("[%s] 账号或密码字典为空，跳过", service)
			return brute.Result{}
		}
		c.Log.Debug("[%s] 开始爆破 %s（账号 %d × 密码 %d%+d，并发 %d）",
			service, c.Target.Addr(), len(users), len(passes), len(tmpl), c.Threads())
	} else {
		c.Log.Debug("[%s] 按 -upf 验证 %d 组已知凭据 %s", service, len(fixed), c.Target.Addr())
	}

	res := c.Brute.Run(c.Ctx, users, passes, brute.Options{
		Threads:       c.Threads(),
		Progress:      bruteProgress(c, service),
		PassTemplates: tmpl,
		Fixed:         fixed,
	}, check)

	// 限流/网络错误次数打到日志：命中率低时这两个数字是唯一能解释原因的东西
	if res.Throttled > 0 {
		c.Log.Info("[%s] %s 被服务端限流 %d 次（建议降低 -t 并发或用 -rate 限速）",
			service, c.Target.Addr(), res.Throttled)
	}
	if res.NetErrors > 0 && !res.Hit {
		c.Log.Debug("[%s] %s 网络层失败 %d 次（目标不稳或已被打挂）",
			service, c.Target.Addr(), res.NetErrors)
	}
	return res
}

// dial 建立到目标的连接
func dial(c *plugin.Context) (net.Conn, error) {
	return c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), c.Timeout())
}

// dialerFunc 适配 exploit 包的 DialFunc 签名，同时带上插件 ctx：
// Ctrl-C / 单插件超时时，正在建立的连接会被立刻打断。
func dialerFunc(c *plugin.Context) func(addr string, timeout time.Duration) (net.Conn, error) {
	return func(addr string, timeout time.Duration) (net.Conn, error) {
		return c.Dialer.DialCtx(c.Ctx, addr, timeout)
	}
}

// readSome 读取最多 n 字节（带超时），用于 banner/协议探针
func readSome(conn net.Conn, n int, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, n)
	nr, err := conn.Read(buf)
	if nr > 0 {
		return buf[:nr], nil
	}
	return nil, err
}

// readAll 读完（带超时与大小上限）
func readAll(conn net.Conn, max int, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	return io.ReadAll(io.LimitReader(conn, int64(max)))
}

// writeWithDeadline 写数据（带超时）
func writeWithDeadline(conn net.Conn, data []byte, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := conn.Write(data)
	return err
}

// readLine 读一行（带超时与长度上限）
func readLine(conn net.Conn, max int, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	var b strings.Builder
	buf := make([]byte, 1)
	for b.Len() < max {
		n, err := conn.Read(buf)
		if n > 0 {
			if buf[0] == '\n' {
				return strings.TrimRight(b.String(), "\r\n"), nil
			}
			b.WriteByte(buf[0])
		}
		if err != nil {
			if b.Len() > 0 {
				return b.String(), nil
			}
			return "", err
		}
	}
	return b.String(), nil
}

// deadline 计算超时时间点
func deadline(d time.Duration) time.Time {
	if d <= 0 {
		d = 2 * time.Second
	}
	return time.Now().Add(d)
}

// firstNonEmpty 返回第一个非空字符串
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// truncate 截断过长的输出，避免报告被单条数据撑爆
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
