package plugins

// SMTP 插件：弱口令 + 用户枚举 + 开放中继（指示性判定）。
//
// 为什么需要它：
// SMTP 的 AUTH LOGIN/PLAIN 只做 base64，不是加密——同一条链路上的任何人
// 都能还原出邮箱账号密码；而邮箱往往是"身份根"，拿到邮件密码就能重置
// 一大片站点的密码。更常见的是另外两个问题：
//  1. 用户枚举：未认证状态下 VRFY / RCPT TO 的返回码就能区分账号是否存在，
//     配合社工话术可以精确钓鱼；
//  2. 开放中继：任意人可以让这台服务器代发邮件，发件域是受害者自己的域，
//     垃圾邮件/钓鱼信直接绕过 SPF 之外的所有信任。
//
// 判定关键点：
//  1. 先读 220 banner 记进 data，既能识别产品，也是"这确实是 SMTP"的证据。
//  2. VRFY 可单独使用，MAIL FROM / RCPT TO 必须先 HELO；顺序错了服务端回 503。
//  3. 很多 MTA 故意模糊化（对所有账号都回 250/251，或统一回 252/550）。
//     这里先用一个随机不存在的账号探一次：如果它也"存在"，就判定服务端不
//     区分用户，不产出枚举结果——宁可漏报也不要造出一堆假账号。
//  4. 开放中继只看 RCPT 回 250 是**指示性**的：catch-all、先收后弹（DATA 阶段
//     才校验）、灰名单都会让 RCPT 回 250。真正的验证要完整投递一封信并收退信，
//     那属于会打扰真实用户的动作，扫描器不做。因此这里按 Medium 上报并注明。
//  5. AUTH 被 530/538（Must issue a STARTTLS）拒绝时，说明凭据压根没被校验，
//     这种情况按"未命中"返回而不是"密码错误"，避免把整本字典白打一遍。

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/plugin"
)

// smtpHeloName EHLO/HELO 用的本地域名。用保留域 lscan.local，避免被当成真实域做反查。
const smtpHeloName = "lscan.local"

// smtpPlugin SMTP 弱口令 / 枚举 / 中继插件
type smtpPlugin struct{}

func (smtpPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "smtp",
		Kind:          plugin.KindAuth,
		Description:   "SMTP 口令爆破 + 用户枚举 + 开放中继检测",
		Ports:         []int{25, 465, 587, 2525},
		DefaultUsers:  []string{"root", "admin", "postmaster", "mail", "test", "user"},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"mail", "relay"},
	}
}

func (smtpPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[SMTP] %s 端口未开放", c.Target.Addr())
		return nil
	}

	banner := smtpBanner(c)
	if banner != "" {
		c.Log.Debug("[SMTP] %s 服务端标识: %s", c.Target.Addr(), banner)
	} else {
		c.Miss("[SMTP] %s 未读到 220 banner（可能不是 SMTP，或需要 STARTTLS）", c.Target.Addr())
	}

	// 1) 用户枚举：不需要任何凭据，先做（也最不容易触发账户锁定）
	users, fuzzy, err := smtpEnumUsers(c, banner)
	if err != nil {
		c.Log.Debug("[SMTP] %s 用户枚举失败: %v", c.Target.Addr(), err)
	}
	switch {
	case fuzzy:
		c.Log.Info("[SMTP] %s 对任意账号都返回成功码，服务端不区分用户，枚举结果不可用", c.Target.Addr())
		c.Success("SMTP 服务端不区分用户",
			"VRFY/RCPT 对随机不存在的账号同样返回 250/251（MTA 故意模糊化），无法通过返回码判定账号是否存在",
			map[string]any{"banner": banner, "probe": "uniform_response"})
	case len(users) > 0:
		data := map[string]any{"users": users, "banner": banner}
		detail := fmt.Sprintf("未认证即确认存在 %d 个账号: %s", len(users), truncate(strings.Join(users, ", "), 200))
		c.Log.Info("[SMTP] %s 用户枚举命中: %s", c.Target.Addr(), strings.Join(users, ","))
		smtpReportMedium(c, "SMTP 用户枚举", detail, data)
	}

	// 2) 开放中继（指示性）
	if relay, evidence := smtpRelayTest(c, banner); relay {
		data := map[string]any{"banner": banner, "evidence": evidence}
		detail := "未认证状态下 MAIL FROM + 外部域 RCPT TO 返回 250，疑似开放中继: " + truncate(evidence, 160)
		c.Log.Info("[SMTP] %s 疑似开放中继", c.Target.Addr())
		smtpReportMedium(c, "SMTP 开放中继", detail, data)
	}

	// 3) 弱口令
	res := runBrute(c, "SMTP", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		ok, err := smtpLogin(c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[SMTP] %s 未发现弱口令", c.Target.Addr())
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
	if len(users) > 0 {
		data["enumerated_users"] = users
	}
	detail := fmt.Sprintf("账号 %s 密码 %s", user, pass)
	if banner != "" {
		detail += "，服务端 " + banner
	}
	c.Log.Success("[SMTP] %s 命中弱口令 %s:%s", c.Target.Addr(), user, pass)
	c.Auth("SMTP 弱口令", detail, data)
	return nil
}

func init() { plugin.Register(smtpPlugin{}) }

// smtpReportMedium 上报 Medium 级 Auth 结论。
//
// c.Auth 固定是 High，枚举/中继这类"严重但需人工确认"的结论用 Emit 显式给级别，
// Kind 仍然是 auth（都属于认证/信任面问题），而不是 vuln（没有可 RCE 的漏洞）。
func smtpReportMedium(c *plugin.Context, title, detail string, data map[string]any) {
	c.Emit(plugin.Result{
		Kind:     plugin.KindAuth,
		Severity: plugin.SeverityMedium,
		Title:    title,
		Detail:   detail,
		Data:     data,
	})
}

// ---- SMTP 协议实现 ----

// smtpDialTLS 用 TLS 包一层原始连接（465 SMTPS：连上就是 TLS）。
// 证书一定是自签/域名不匹配的伪造目标，所以跳过校验；ServerName 仍然填上，
// 这样遇到 SNI 路由的网关也能拿到正确的后端。
func smtpDialTLS(c *plugin.Context) (net.Conn, error) {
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

// smtpConn 按端口选明文或 implicit TLS：465 是 SMTPS，其余（25/587/2525）
// 明文开口读 220 banner，587 一般再走 STARTTLS（这里不实现 STARTTLS，
// 遇到 530 会被识别为"需要加密"而不是口令错误）。
func smtpConn(c *plugin.Context) (net.Conn, error) {
	if c.Target.Port == 465 {
		return smtpDialTLS(c)
	}
	return dial(c)
}

// smtpReadReply 读一条 SMTP 应答。多行应答形如 "250-XXX" 一直读到 "250 YYY"。
func smtpReadReply(conn net.Conn, timeout time.Duration) (int, string, error) {
	line, err := readLine(conn, 2048, timeout)
	if err != nil {
		return 0, "", err
	}
	if len(line) < 3 {
		return 0, "", fmt.Errorf("smtp: 应答过短 %q", truncate(line, 40))
	}
	code, cerr := strconv.Atoi(line[:3])
	if cerr != nil {
		return 0, "", fmt.Errorf("smtp: 应答码非法 %q", truncate(line, 40))
	}
	text := line
	if len(line) > 3 && line[3] == '-' {
		prefix := line[:3] + " "
		for i := 0; i < 32; i++ {
			next, nerr := readLine(conn, 2048, timeout)
			if nerr != nil {
				break
			}
			text += "\n" + next
			if strings.HasPrefix(next, prefix) {
				break
			}
		}
	}
	return code, text, nil
}

// smtpCmd 发一条命令并读应答
func smtpCmd(conn net.Conn, cmd string, timeout time.Duration) (int, string, error) {
	if err := writeWithDeadline(conn, []byte(cmd+"\r\n"), timeout); err != nil {
		return 0, "", err
	}
	return smtpReadReply(conn, timeout)
}

// smtpBanner 读取 220 欢迎行，用于识别服务端与后续推导本地域
func smtpBanner(c *plugin.Context) string {
	conn, err := smtpConn(c)
	if err != nil {
		return ""
	}
	defer conn.Close()
	code, text, err := smtpReadReply(conn, c.Timeout())
	if err != nil || code != 220 {
		return ""
	}
	return truncate(strings.Join(strings.Fields(text), " "), 160)
}

// smtpUserExists 250/251 表示账号存在（251 = 会转发到非本地地址）
func smtpUserExists(code int) bool { return code == 250 || code == 251 }

// smtpBusy 判断应答是否属于限流
func smtpBusy(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{"too many", "rate limit", "try again later", "slow down", "exceeded"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// smtpLocalDomain 推测目标自己的邮件域：优先用 220 banner 里的 FQDN，
// 退化到目标主机名。只有发到本地域的 RCPT 才会被真正做收件人校验。
func smtpLocalDomain(host, banner string) string {
	for _, f := range strings.Fields(banner) {
		f = strings.Trim(f, "<>()[],;:")
		if strings.Count(f, ".") < 1 {
			continue
		}
		if strings.ContainsAny(f, "@/:") {
			continue
		}
		return strings.ToLower(f)
	}
	return host
}

// smtpEnumUsers 未认证枚举账号。
//
// 返回 (存在的账号, 服务端是否不区分用户, err)。
// 先建立一个连接做完 banner/HELO，然后优先用 VRFY（不需要信封），
// VRFY 被禁用（500/501/502/504/252）时退回 RCPT 路径。
func smtpEnumUsers(c *plugin.Context, banner string) ([]string, bool, error) {
	users := c.Users()
	if len(users) == 0 {
		return nil, false, nil
	}
	timeout := c.Timeout()
	conn, err := smtpConn(c)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	code, _, err := smtpReadReply(conn, timeout)
	if err != nil {
		return nil, false, err
	}
	if code != 220 {
		return nil, false, fmt.Errorf("smtp: banner 应答码 %d", code)
	}
	// VRFY 可以独立使用，但 MAIL/RCPT 必须先 HELO，否则回 503
	code, _, err = smtpCmd(conn, "HELO "+smtpHeloName, timeout)
	if err != nil {
		return nil, false, err
	}
	if code != 250 {
		return nil, false, fmt.Errorf("smtp: HELO 被拒绝 %d", code)
	}

	// 随机账号探针：用来识别"服务端不区分用户"的模糊化行为
	bogus := "lscan-no-such-user-" + strconv.FormatInt(time.Now().UnixNano()%1000000, 10)
	code, _, err = smtpCmd(conn, "VRFY "+bogus, timeout)
	if err != nil {
		return nil, false, err
	}
	if smtpUserExists(code) {
		// 不存在的账号也被判为存在 → VRFY 不可用于枚举，且再问一遍也没有意义
		return nil, true, nil
	}
	switch code {
	case 252, 500, 501, 502, 503, 504:
		// 252 = 无法验证但会尝试投递；其余是实现未提供。改走 RCPT。
		return smtpEnumRcpt(c, conn, users, banner, bogus)
	}

	var found []string
	for _, u := range users {
		code, _, cerr := smtpCmd(conn, "VRFY "+u, timeout)
		if cerr != nil {
			if len(found) == 0 {
				return nil, false, cerr
			}
			break
		}
		if code == 421 {
			break // 服务端主动断开
		}
		if smtpUserExists(code) {
			found = append(found, u)
		}
	}
	_, _, _ = smtpCmd(conn, "QUIT", timeout)
	return found, false, nil
}

// smtpEnumRcpt VRFY 不可用时的回落路径：MAIL FROM 之后逐个 RCPT TO。
// 收件人写成本地域（user@localdomain），否则服务端会因为"非本地域无法投递"
// 而对所有账号都回 550，枚举就失效了。
func smtpEnumRcpt(c *plugin.Context, conn net.Conn, users []string, banner, bogus string) ([]string, bool, error) {
	timeout := c.Timeout()
	domain := smtpLocalDomain(c.Target.Host, banner)

	code, text, err := smtpCmd(conn, "MAIL FROM:<lscan@example.com>", timeout)
	if err != nil {
		return nil, false, err
	}
	if code != 250 {
		return nil, false, fmt.Errorf("smtp: MAIL FROM 被拒绝 %d %s", code, truncate(text, 60))
	}

	// 同样的模糊化探针，只是换成 RCPT
	code, _, err = smtpCmd(conn, "RCPT TO:<"+bogus+"@"+domain+">", timeout)
	if err != nil {
		return nil, false, err
	}
	if smtpUserExists(code) {
		return nil, true, nil
	}

	var found []string
	for _, u := range users {
		code, _, cerr := smtpCmd(conn, "RCPT TO:<"+u+"@"+domain+">", timeout)
		if cerr != nil {
			if len(found) == 0 {
				return nil, false, cerr
			}
			break
		}
		if code == 421 {
			break
		}
		if smtpUserExists(code) {
			found = append(found, u)
		}
	}
	_, _, _ = smtpCmd(conn, "QUIT", timeout)
	return found, false, nil
}

// smtpRelayTest 开放中继的指示性判定。
//
// 只断言"未认证状态下对**外部域**的收件人回 250"。这在三种情况下会误报：
// catch-all 域、先收后弹（DATA 阶段才校验）、以及宽容的灰名单。
// 真实验证需要完整投递（DATA + 信封 + 收退信），会打扰真实用户，扫描器不做，
// 所以结论按 Medium 上报并在 detail 里说明。
func smtpRelayTest(c *plugin.Context, banner string) (bool, string) {
	timeout := c.Timeout()
	conn, err := smtpConn(c)
	if err != nil {
		c.Log.Debug("[SMTP] %s 中继测试连接失败: %v", c.Target.Addr(), err)
		return false, ""
	}
	defer conn.Close()

	code, _, err := smtpReadReply(conn, timeout)
	if err != nil || code != 220 {
		return false, ""
	}
	// 用 EHLO 而不是 HELO：部分服务器只对 EHLO 走完整策略（含中继 ACL）
	if code, _, err = smtpCmd(conn, "EHLO "+smtpHeloName, timeout); err != nil || code != 250 {
		return false, ""
	}

	local := smtpLocalDomain(c.Target.Host, banner)
	// 外部域固定用 example.org（IANA 保留域）：即使服务器真去投递，也只会
	// 落到保留域，不会骚扰任何第三方邮箱。
	const probeDomain = "example.org"
	if strings.EqualFold(local, probeDomain) {
		// 目标自己就是 example.org：无法区分"本地投递"和"中继"
		return false, ""
	}

	code, text, err := smtpCmd(conn, "MAIL FROM:<lscan@example.com>", timeout)
	if err != nil || code != 250 {
		return false, ""
	}
	code, text, err = smtpCmd(conn, "RCPT TO:<relay-test@"+probeDomain+">", timeout)
	if err != nil {
		return false, ""
	}
	_, _, _ = smtpCmd(conn, "QUIT", timeout)
	if !smtpUserExists(code) {
		return false, ""
	}

	evidence := fmt.Sprintf("MAIL FROM:<lscan@example.com> → 250；RCPT TO:<relay-test@%s> → %d %s",
		probeDomain, code, truncate(strings.Join(strings.Fields(text), " "), 100))
	return true, evidence
}

// smtpLogin 单次认证尝试：连接 → 220 → EHLO → AUTH PLAIN（必要时回落 AUTH LOGIN）
func smtpLogin(c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := smtpConn(c)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	code, _, err := smtpReadReply(conn, timeout)
	if err != nil {
		return false, err
	}
	if code != 220 {
		return false, nil // 421 连接过多之类：这次没打成，但不计入网络错误
	}
	code, caps, err := smtpCmd(conn, "EHLO "+smtpHeloName, timeout)
	if err != nil {
		return false, err
	}
	if code != 250 {
		return false, nil
	}
	return smtpAuthTry(conn, caps, user, pass, timeout)
}

// smtpAuthTry 按服务端公布的机制选 AUTH 方式。
func smtpAuthTry(conn net.Conn, caps, user, pass string, timeout time.Duration) (bool, error) {
	up := strings.ToUpper(caps)
	// 只公布 LOGIN 的服务器（不少 Exchange/老 qmail）直接走交互式 LOGIN
	if strings.Contains(up, "LOGIN") && !strings.Contains(up, "PLAIN") {
		return smtpAuthLoginFlow(conn, user, pass, timeout)
	}

	// AUTH PLAIN 一次发完：base64("\0user\0pass")
	token := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	code, text, err := smtpCmd(conn, "AUTH PLAIN "+token, timeout)
	if err != nil {
		return false, err
	}
	switch code {
	case 235:
		return true, nil
	case 334:
		// 少数实现收到初始响应后还要一次 334 确认
		if code, text, err = smtpCmd(conn, token, timeout); err != nil {
			return false, err
		}
		if code == 235 {
			return true, nil
		}
	case 500, 501, 502, 504:
		// 不认识 AUTH PLAIN，回落到 AUTH LOGIN
		return smtpAuthLoginFlow(conn, user, pass, timeout)
	case 530, 538:
		// 必须先 STARTTLS：凭据根本没被校验，不能算"密码错误"
		return false, nil
	}
	if smtpBusy(text) {
		return false, brute.Throttle(fmt.Errorf("smtp: 服务端限流 %q", truncate(text, 60)))
	}
	return false, nil
}

// smtpAuthLoginFlow AUTH LOGIN 交互：334 用户名挑战 → base64(user) → 334 密码挑战 → base64(pass) → 235
func smtpAuthLoginFlow(conn net.Conn, user, pass string, timeout time.Duration) (bool, error) {
	code, _, err := smtpCmd(conn, "AUTH LOGIN", timeout)
	if err != nil {
		return false, err
	}
	if code != 334 {
		return false, nil
	}
	code, _, err = smtpCmd(conn, base64.StdEncoding.EncodeToString([]byte(user)), timeout)
	if err != nil {
		return false, err
	}
	if code != 334 {
		return false, nil
	}
	code, text, err := smtpCmd(conn, base64.StdEncoding.EncodeToString([]byte(pass)), timeout)
	if err != nil {
		return false, err
	}
	if code == 235 {
		return true, nil
	}
	if smtpBusy(text) {
		return false, brute.Throttle(fmt.Errorf("smtp: 服务端限流 %q", truncate(text, 60)))
	}
	return false, nil
}
