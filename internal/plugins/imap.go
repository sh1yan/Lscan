package plugins

// IMAP 插件：弱口令 + 能力枚举。
//
// 为什么需要它：
// IMAP 的 LOGIN 命令同样是明文（143/TCP），base64 只是编码不是加密，链路上
// 能直接还原邮箱口令；993 的 implicit TLS 常配自签证书，客户端跳过校验后
// 依然是可爆破的静态口令。IMAP 账号比 POP3 更危险——登录后可以遍历全部
// 邮箱目录（含已发送、归档、回收站），配合搜索命令能在几秒内捞到所有
// 密码重置邮件、验证码和附件。
//
// 判定关键点：
//  1. 服务端先发 "* OK ..."（也可能带 [CAPABILITY ...]），没读到 "*" 说明
//     端口上不是 IMAP。
//  2. 每条命令必须带 tag，服务端用 "<tag> OK/NO/BAD" 收尾。tag 必须递增且
//     唯一，否则服务端直接回 BAD 并关闭会话。这里统一用 a001、a002…
//  3. 认证成功 = 收到 "<tag> OK"；"NO" 就是失败。文本里的
//     [AUTHENTICATIONFAILED]/[UNAVAILABLE] 只用于区分限流与密码错误。
//  4. 用户名/密码要做 quoted string 转义（\ → \\，" → \"），否则带引号或
//     反斜杠的账号会把命令截断成语法错误，被误判成"口令错误"。
//  5. banner 里出现 PREAUTH 说明服务端已经默认认证过（少见但存在），
//     这种情况无需爆破，单独按免认证上报。

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/plugin"
)

// imapListMax 邮箱目录最多采集条数
const imapListMax = 20

// imapTag 递增 tag 生成器。
// IMAP 按 tag 关联请求与应答：tag 重复或倒序会被服务端当成协议错误，
// 所以每条命令都必须拿一个新的。
type imapTag struct{ n int }

func (t *imapTag) next() string {
	t.n++
	return fmt.Sprintf("a%03d", t.n)
}

// imapPlugin IMAP 弱口令 + 能力枚举插件
type imapPlugin struct{}

func (imapPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "imap",
		Kind:          plugin.KindAuth,
		Description:   "IMAP 口令爆破 + 能力枚举",
		Ports:         []int{143, 993},
		DefaultUsers:  []string{"root", "admin", "test", "mail", "user"},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"mail", "legacy"},
	}
}

func (imapPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[IMAP] %s 端口未开放", c.Target.Addr())
		return nil
	}

	banner := imapBanner(c)
	if banner != "" {
		c.Log.Debug("[IMAP] %s 服务端标识: %s", c.Target.Addr(), banner)
	} else {
		c.Miss("[IMAP] %s 未读到 \"* OK\" banner（可能不是 IMAP，或 TLS 握手失败）", c.Target.Addr())
	}
	caps := imapCapabilities(c)
	if len(caps) > 0 {
		c.Log.Info("[IMAP] %s 支持能力: %s", c.Target.Addr(), truncate(strings.Join(caps, " "), 200))
	}

	// PREAUTH：服务端在 banner 里就宣告已认证，等于不需要凭据
	if strings.Contains(strings.ToUpper(banner), "PREAUTH") {
		data := map[string]any{"banner": banner, "capabilities": caps}
		c.Log.Success("[IMAP] %s banner 为 PREAUTH，无需认证", c.Target.Addr())
		c.Vuln(plugin.SeverityHigh, "IMAP PREAUTH 免认证访问",
			"服务端在 banner 中返回 PREAUTH，会话直接进入已认证状态，可读取邮箱", data)
		return nil
	}

	res := runBrute(c, "IMAP", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		ok, err := imapLogin(c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[IMAP] %s 未发现弱口令", c.Target.Addr())
		return nil
	}

	user, pass := res.Cred.User, res.Cred.Pass
	data := map[string]any{
		"user":     user,
		"password": pass,
	}
	if banner != "" {
		data["banner"] = banner
	}
	if len(caps) > 0 {
		data["capabilities"] = caps
	}
	detail := fmt.Sprintf("账号 %s 密码 %s", user, pass)

	// 登录成功后列一次邮箱目录，用"能看到哪些文件夹"证明凭据真实可用
	if boxes := imapListBoxes(c, user, pass); len(boxes) > 0 {
		data["mailboxes"] = boxes
		detail += fmt.Sprintf("，可列举 %d 个邮箱: %s", len(boxes), truncate(strings.Join(boxes, " | "), 300))
	}
	if banner != "" {
		detail += "，服务端 " + banner
	}
	c.Log.Success("[IMAP] %s 命中弱口令 %s:%s", c.Target.Addr(), user, pass)
	c.Auth("IMAP 弱口令", detail, data)
	return nil
}

func init() { plugin.Register(imapPlugin{}) }

// ---- IMAP 协议实现 ----

// imapDialTLS 用 TLS 包一层原始连接（993 是 implicit TLS：握手后才是 IMAP）。
// 证书必为自签，跳过校验；ServerName 保留以支持 SNI 分流的邮件网关。
func imapDialTLS(c *plugin.Context) (net.Conn, error) {
	raw, err := dial(c)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(deadline(c.Timeout()))
	tlsConn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         c.Target.Host,
		MinVersion:         tls.VersionTLS10,
	})
	if herr := tlsConn.Handshake(); herr != nil {
		_ = raw.Close()
		return nil, herr
	}
	return tlsConn, nil
}

// imapConn 993 走 TLS，143 明文
func imapConn(c *plugin.Context) (net.Conn, error) {
	if c.Target.Port == 993 {
		return imapDialTLS(c)
	}
	return dial(c)
}

// imapQuote 把字符串转成 IMAP quoted string：\ → \\，" → \"，两侧加引号。
// 不做这层转义，带引号/反斜杠的用户名会把 LOGIN 命令截断成语法错误。
func imapQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// imapBannerLine 读 banner 一行，并校验像不像 IMAP 应答
func imapBannerLine(conn net.Conn, timeout time.Duration) (string, error) {
	line, err := readLine(conn, 2048, timeout)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(line, "*") {
		return line, fmt.Errorf("imap: banner 不是 \"*\" 开头: %q", truncate(line, 40))
	}
	return line, nil
}

// imapReadUnit 读一条命令的完整应答：若干条 "*" 无标签行，最后是 "<tag> OK/NO/BAD"。
// 返回所有行与最终状态（OK/NO/BAD，未读到 tagged 行时为空）。
func imapReadUnit(conn net.Conn, tag string, timeout time.Duration, maxLines int) ([]string, string, error) {
	var (
		lines  []string
		status string
	)
	prefix := tag + " "
	for i := 0; i < maxLines; i++ {
		line, err := readLine(conn, 2048, timeout)
		if err != nil {
			if len(lines) > 0 {
				return lines, status, nil
			}
			return lines, status, err
		}
		lines = append(lines, line)
		if strings.HasPrefix(line, prefix) {
			if f := strings.Fields(line); len(f) >= 2 {
				status = strings.ToUpper(f[1])
			}
			return lines, status, nil
		}
	}
	return lines, status, nil
}

// imapBanner 读 banner 并压成一行，用于日志/结果
func imapBanner(c *plugin.Context) string {
	conn, err := imapConn(c)
	if err != nil {
		return ""
	}
	defer conn.Close()
	line, err := imapBannerLine(conn, c.Timeout())
	if err != nil {
		return ""
	}
	return truncate(strings.Join(strings.Fields(line), " "), 160)
}

// imapCapabilities 抓能力列表：banner 里的 [CAPABILITY ...] 加上 CAPABILITY 命令的应答。
// 能力列表能看出是否支持 STARTTLS / AUTH=PLAIN / IDLE 等，是判断协议面宽窄的依据。
func imapCapabilities(c *plugin.Context) []string {
	timeout := c.Timeout()
	conn, err := imapConn(c)
	if err != nil {
		c.Log.Debug("[IMAP] %s 能力探测连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer conn.Close()

	banner, err := imapBannerLine(conn, timeout)
	if err != nil {
		return nil
	}
	caps := imapParseCaps(banner)

	tags := &imapTag{}
	t := tags.next()
	if werr := writeWithDeadline(conn, []byte(t+" CAPABILITY\r\n"), timeout); werr != nil {
		return caps
	}
	lines, _, rerr := imapReadUnit(conn, t, timeout, 16)
	if rerr != nil && len(lines) == 0 {
		return caps
	}
	caps = imapDedupe(append(caps, imapParseCaps(strings.Join(lines, "\n"))...))
	// 礼貌收尾：先发 LOGOUT 再读 BYE，顺序反过来会一直阻塞到读超时
	if werr := writeWithDeadline(conn, []byte(tags.next()+" LOGOUT\r\n"), timeout); werr == nil {
		_, _ = readLine(conn, 1024, timeout) // "* BYE ..."
	}
	return caps
}

// imapParseCaps 从 "* OK [CAPABILITY ...]" 或 "* CAPABILITY ..." 里抽能力名。
// 有 "]" 就截断在 "]"：banner 后面常跟人类可读文本（"Dovecot ready."），
// 不截断会把 "ready." 也当成能力名。
func imapParseCaps(text string) []string {
	const kw = "CAPABILITY"
	var out []string
	for _, line := range strings.Split(text, "\n") {
		idx := strings.Index(strings.ToUpper(line), kw)
		if idx < 0 {
			continue
		}
		seg := line[idx+len(kw):]
		if j := strings.Index(seg, "]"); j >= 0 {
			seg = seg[:j]
		}
		for _, f := range strings.Fields(seg) {
			f = strings.TrimSpace(f)
			if f == "" || strings.ContainsAny(f, "[]{}(),;") {
				continue
			}
			out = append(out, f)
		}
	}
	return imapDedupe(out)
}

// imapDedupe 去重且保持顺序
func imapDedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// imapLogin 单次认证尝试：banner → <tag> LOGIN "user" "pass" → <tag> OK
func imapLogin(c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := imapConn(c)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	banner, err := imapBannerLine(conn, timeout)
	if err != nil {
		return false, err
	}
	// PREAUTH：已经认证过，任何凭据都"成功"；这种情况由 Run 单独上报，
	// 这里返回 false 免得出一个假的弱口令命中。
	if strings.Contains(strings.ToUpper(banner), "PREAUTH") {
		return false, nil
	}

	tags := &imapTag{}
	t := tags.next()
	cmd := t + " LOGIN " + imapQuote(user) + " " + imapQuote(pass) + "\r\n"
	if werr := writeWithDeadline(conn, []byte(cmd), timeout); werr != nil {
		return false, werr
	}
	lines, status, rerr := imapReadUnit(conn, t, timeout, 32)
	if rerr != nil {
		return false, rerr
	}
	if status == "OK" {
		return true, nil
	}

	// NO/BAD：区分"密码错"和其它"没打成"的情况
	text := strings.ToLower(strings.Join(lines, " "))
	for _, busy := range []string{"[unavailable]", "[limit]", "too many", "rate limit", "try again later", "throttl"} {
		if strings.Contains(text, busy) {
			return false, brute.Throttle(fmt.Errorf("imap: 服务端限流 %q", truncate(strings.Join(lines, " "), 60)))
		}
	}
	return false, nil
}

// imapListBoxes 命中后列一次邮箱目录（<tag> LIST "" "*"），最多 imapListMax 条。
func imapListBoxes(c *plugin.Context, user, pass string) []string {
	timeout := c.Timeout()
	conn, err := imapConn(c)
	if err != nil {
		c.Log.Debug("[IMAP] %s 邮箱列表连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer conn.Close()

	banner, err := imapBannerLine(conn, timeout)
	if err != nil {
		return nil
	}
	tags := &imapTag{}
	if !strings.Contains(strings.ToUpper(banner), "PREAUTH") {
		t := tags.next()
		cmd := t + " LOGIN " + imapQuote(user) + " " + imapQuote(pass) + "\r\n"
		if werr := writeWithDeadline(conn, []byte(cmd), timeout); werr != nil {
			return nil
		}
		if _, status, lerr := imapReadUnit(conn, t, timeout, 32); lerr != nil || status != "OK" {
			return nil
		}
	}

	t := tags.next()
	if werr := writeWithDeadline(conn, []byte(t+" LIST \"\" \"*\"\r\n"), timeout); werr != nil {
		return nil
	}
	lines, _, _ := imapReadUnit(conn, t, timeout, 64)

	var out []string
	for _, line := range lines {
		if !strings.HasPrefix(strings.ToUpper(line), "* LIST") {
			continue
		}
		out = append(out, imapListName(line))
		if len(out) >= imapListMax {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return imapDedupe(out)
}

// imapListName 从 "* LIST (\HasNoChildren) "/" "INBOX"" 里取邮箱名。
// 取最后一个字段并去掉外层引号：分隔符字段 "/" 也带引号，但它不是最后一个。
// 名字里带空格的不带引号写法会被切成多段，这种情况退化成返回整行原文。
func imapListName(line string) string {
	trimmed := strings.TrimSpace(line)
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return truncate(trimmed, 120)
	}
	name := fields[len(fields)-1]
	if strings.HasPrefix(name, `"`) {
		if strings.HasSuffix(name, `"`) && len(name) >= 2 {
			name = name[1 : len(name)-1]
		} else {
			name = strings.TrimPrefix(name, `"`)
		}
	}
	name = strings.ReplaceAll(name, `\\`, `\`)
	name = strings.ReplaceAll(name, `\"`, `"`)
	if name == "" {
		return truncate(trimmed, 120)
	}
	return truncate(name, 120)
}
