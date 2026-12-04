package plugins

// Telnet 插件：弱口令 + 无认证 shell 检测。
//
// 为什么需要它：
// Telnet 把账号、密码乃至之后敲的每一个按键都明文放在 TCP 流里，路径上任何
// 一跳（交换机、代理、同网段嗅探者）都能完整还原凭据。这类服务今天几乎只
// 出现在交换机、路由器、摄像头、打印机、工控设备上——恰恰是 root/root、
// admin/admin 这类弱口令最密集的地方；登录成功即拿到设备 shell，可以改配置、
// 开端口转发、甚至以该设备为跳板进内网。
//
// 判定关键点：
//  1. Telnet 有 IAC 选项协商（0xFF <verb> <opt>）。服务端发 DO/WILL 之后若
//     一直收不到 WONT/DONT 应答，很多设备实现会阻塞在协商阶段，永远不打印
//     login:。所以必须"先应答协商、再读可见文本"，否则每次尝试都会超时。
//  2. 提示符极不统一：login: / username: / user: / Password: / # / $ / >。
//     这里按"出现登录提示"和"直接出现 shell 提示符"分两条判定路径：
//     有提示走口令爆破；直接给 shell 说明设备根本没做认证，单列 Critical。
//  3. 失败回显同样五花八门（incorrect / failed / denied / 什么都不说直接重新
//     回到 login:），成功也未必有欢迎语。因此判定顺序是"先排失败、再认成功"，
//     避免把"重新要求登录"误判成提示符命中。

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/plugin"
)

// Telnet 协议字节常量（RFC 854）
const (
	telnetIAC  = 0xFF // Interpret As Command
	telnetDONT = 0xFE
	telnetDO   = 0xFD
	telnetWONT = 0xFC
	telnetWILL = 0xFB
	telnetSB   = 0xFA // 子协商开始
	telnetSE   = 0xF0 // 子协商结束
)

// telnetNegotiator 的状态机取值
const (
	telnetStNormal = iota
	telnetStIAC
	telnetStOption
	telnetStSub
	telnetStSubIAC
)

// telnetPromptMax 单次读取可见文本的上限，防止对端一直刷 MOTD 把内存吃掉
const telnetPromptMax = 4096

// 探针结论
const (
	telnetProbeLogin  = "login"  // 有登录提示，可以爆破
	telnetProbeShell  = "shell"  // 直接给了 shell，无需认证
	telnetProbeSilent = "silent" // 既没提示也没 shell：多半不是 Telnet 或被 ACL 挡住
)

// telnetPlugin Telnet 弱口令插件
type telnetPlugin struct{}

func (telnetPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "telnet",
		Kind:          plugin.KindAuth,
		Description:   "Telnet 弱口令 + 无认证 shell 检测",
		Ports:         []int{23, 2323, 2324},
		DefaultUsers:  []string{"root", "admin", "user", "support", "test"},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy", "iot", "embedded"},
	}
}

func (telnetPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[TELNET] %s 端口未开放", c.Target.Addr())
		return nil
	}

	banner, state := telnetProbe(c)
	switch state {
	case telnetProbeShell:
		// 端口一开就是 shell：等于没有认证。先发一条无副作用的 echo 确认
		// 输入真的被 shell 执行了，避免把"欢迎语里恰好带 # 的 banner"误报成 shell。
		echoed := telnetExecProbe(c)
		data := map[string]any{
			"banner":       truncate(strings.Join(strings.Fields(banner), " "), 200),
			"command_echo": echoed,
		}
		detail := "连接后直接获得 shell 提示符，未要求任何认证"
		if echoed {
			detail += "，且 echo 回显确认命令可执行"
		} else {
			detail += "，但 echo 未回显（提示符可能是伪装的 banner，建议人工复核）"
		}
		c.Log.Success("[TELNET] %s 无需认证即可执行命令", c.Target.Addr())
		c.Vuln(plugin.SeverityCritical, "Telnet 无认证直接可执行命令", detail, data)
		return nil

	case telnetProbeSilent:
		c.Miss("[TELNET] %s 未取得登录提示（可能不是 Telnet，或被 ACL/端口复用占用）: %s",
			c.Target.Addr(), truncate(strings.Join(strings.Fields(banner), " "), 80))
		return nil
	}

	if banner != "" {
		c.Log.Debug("[TELNET] %s 欢迎信息: %s", c.Target.Addr(), truncate(strings.Join(strings.Fields(banner), " "), 160))
	}

	res := runBrute(c, "TELNET", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		ok, err := telnetLogin(c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[TELNET] %s 未发现弱口令", c.Target.Addr())
		return nil
	}

	user, pass := res.Cred.User, res.Cred.Pass
	data := map[string]any{
		"user":     user,
		"password": pass,
	}
	detail := fmt.Sprintf("账号 %s 密码 %s", user, pass)
	if banner != "" {
		b := truncate(strings.Join(strings.Fields(banner), " "), 120)
		data["banner"] = b
		detail += "，服务端 " + b
	}
	c.Log.Success("[TELNET] %s 命中弱口令 %s:%s", c.Target.Addr(), user, pass)
	c.Auth("Telnet 弱口令", detail, data)
	return nil
}

func init() { plugin.Register(telnetPlugin{}) }

// ---- Telnet 协议实现 ----

// telnetDial 建立到目标的连接。
// Telnet 本身不加密，这里保留独立入口是为了和其它文件和同事的插件解耦。
func telnetDial(c *plugin.Context) (net.Conn, error) {
	return c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), c.Timeout())
}

// telnetNegotiator 剥离 IAC 协商字节并生成最小应答。
//
// 只做最小实现：DO → WONT、WILL → DONT、SB..SE 整段跳过。够用的原因是
// 我们不需要真的协商任何选项（不回显、不做终端类型/窗口大小交换），
// 目标只要收到"明确拒绝"就会继续走登录流程，不会卡在协商上。
type telnetNegotiator struct {
	state int
	verb  byte
	reply []byte
}

// feed 喂入一段原始字节，返回其中的可见文本
func (t *telnetNegotiator) feed(chunk []byte) []byte {
	out := make([]byte, 0, len(chunk))
	for _, b := range chunk {
		switch t.state {
		case telnetStNormal:
			if b == telnetIAC {
				t.state = telnetStIAC
				continue
			}
			out = append(out, b)

		case telnetStIAC:
			switch b {
			case telnetIAC: // 转义的 0xFF 数据字节
				out = append(out, telnetIAC)
				t.state = telnetStNormal
			case telnetDO, telnetDONT, telnetWILL, telnetWONT:
				t.verb = b
				t.state = telnetStOption
			case telnetSB:
				t.state = telnetStSub
			default:
				t.state = telnetStNormal
			}

		case telnetStOption:
			switch t.verb {
			case telnetDO:
				t.reply = append(t.reply, telnetIAC, telnetWONT, b)
			case telnetWILL:
				t.reply = append(t.reply, telnetIAC, telnetDONT, b)
			}
			t.state = telnetStNormal

		case telnetStSub:
			// 子协商内容全部丢弃，只等 IAC SE 收尾
			if b == telnetIAC {
				t.state = telnetStSubIAC
			}

		case telnetStSubIAC:
			if b == telnetSE {
				t.state = telnetStNormal
			} else {
				// 子协商内部的 IAC 转义数据，继续跳过
				t.state = telnetStSub
			}
		}
	}
	return out
}

// takeReply 取走待发送的协商应答
func (t *telnetNegotiator) takeReply() []byte {
	if len(t.reply) == 0 {
		return nil
	}
	out := t.reply
	t.reply = nil
	return out
}

// telnetReadVisible 在 budget 时间内持续读取，剥离协商字节、即时应答，
// 直到看到登录提示/提示符或读取超时。返回已剥离的可见文本。
func telnetReadVisible(conn net.Conn, neg *telnetNegotiator, budget time.Duration) (string, error) {
	if budget <= 0 {
		budget = 2 * time.Second
	}
	deadlineAt := time.Now().Add(budget)
	var out strings.Builder
	buf := make([]byte, 1024)
	var lastErr error

	for out.Len() < telnetPromptMax {
		remain := time.Until(deadlineAt)
		if remain <= 0 {
			break
		}
		_ = conn.SetReadDeadline(deadlineAt)
		n, err := conn.Read(buf)
		if n > 0 {
			out.Write(neg.feed(buf[:n]))
			if reply := neg.takeReply(); len(reply) > 0 {
				_ = writeWithDeadline(conn, reply, time.Until(deadlineAt))
			}
			lastErr = nil
			if telnetLookPrompt(out.String()) {
				break
			}
		}
		if err != nil {
			lastErr = err
			break
		}
	}
	if out.Len() == 0 && lastErr != nil {
		return "", lastErr
	}
	return out.String(), nil
}

// telnetNeedLogin 文本里是否出现了"要求输入账号"的提示
func telnetNeedLogin(text string) bool {
	return telnetNeedLoginLower(strings.ToLower(text))
}

func telnetNeedLoginLower(low string) bool {
	for _, p := range []string{"login:", "username:", "user name:", "user:", "password:", "passcode:"} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// telnetLookShell 文本末尾是否是 shell 提示符（# / $ / > / %）。
// 只看最后一个非空白字符：设备 MOTD 里常出现 "#"、"PS>" 之类的装饰，
// 但真正的提示符一定在末尾等着输入。
func telnetLookShell(text string) bool {
	t := strings.TrimRight(text, " \t\r\n\x00")
	if t == "" {
		return false
	}
	switch t[len(t)-1] {
	case '#', '$', '>', '%':
		return true
	}
	return false
}

// telnetLookPrompt 是否已经可以判定"该发输入了"
func telnetLookPrompt(text string) bool {
	return telnetNeedLogin(text) || telnetLookShell(text)
}

// telnetProbe 首次探测：读欢迎信息并判断设备处于哪种状态。
// 有些交换机/摄像头必须收到一个回车才会输出提示，所以首读为空时补一个 CRLF 再读。
func telnetProbe(c *plugin.Context) (string, string) {
	conn, err := telnetDial(c)
	if err != nil {
		c.Log.Debug("[TELNET] %s 建立连接失败: %v", c.Target.Addr(), err)
		return "", telnetProbeSilent
	}
	defer conn.Close()

	timeout := c.Timeout()
	budget := time.Second
	if budget > timeout {
		budget = timeout
	}
	neg := &telnetNegotiator{}
	text, _ := telnetReadVisible(conn, neg, budget)
	if strings.TrimSpace(text) == "" {
		if werr := writeWithDeadline(conn, []byte("\r\n"), timeout); werr == nil {
			more, _ := telnetReadVisible(conn, neg, timeout)
			text += more
		}
	}

	switch {
	case telnetNeedLogin(text):
		return text, telnetProbeLogin
	case telnetLookShell(text):
		return text, telnetProbeShell
	default:
		return text, telnetProbeSilent
	}
}

// telnetExecProbe 在"无需认证"的连接上发一条 echo，确认输入真的被 shell 执行。
// 只发无副作用的内建命令，用来把"提示符像 shell"升级成"确实能执行命令"的证据。
func telnetExecProbe(c *plugin.Context) bool {
	const token = "LSCAN_TELNET_OK"
	timeout := c.Timeout()
	conn, err := telnetDial(c)
	if err != nil {
		c.Log.Debug("[TELNET] %s 命令验证连接失败: %v", c.Target.Addr(), err)
		return false
	}
	defer conn.Close()

	neg := &telnetNegotiator{}
	text, _ := telnetReadVisible(conn, neg, timeout)
	if !telnetLookPrompt(text) {
		if werr := writeWithDeadline(conn, []byte("\r\n"), timeout); werr != nil {
			return false
		}
		if _, rerr := telnetReadVisible(conn, neg, timeout); rerr != nil {
			return false
		}
	}
	if werr := writeWithDeadline(conn, []byte("echo "+token+"\r\n"), timeout); werr != nil {
		c.Log.Debug("[TELNET] %s 写入验证命令失败: %v", c.Target.Addr(), werr)
		return false
	}
	out, _ := telnetReadVisible(conn, neg, timeout)
	return strings.Contains(out, token)
}

// telnetLogin 单次口令尝试：连接 → 协商 → 等 login: → 发账号 → 等 Password: → 发密码 → 判定结果。
func telnetLogin(c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := telnetDial(c)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	neg := &telnetNegotiator{}
	text, err := telnetReadVisible(conn, neg, timeout)
	if err != nil {
		return false, err
	}
	if !telnetLookPrompt(text) {
		// 没有提示说明这个服务不是可交互登录的 Telnet，别继续把字典打完
		return false, fmt.Errorf("telnet: 未读到登录提示 %q", truncate(strings.TrimSpace(text), 40))
	}
	if !telnetNeedLogin(text) {
		// 已经是 shell：属于"无认证"路径，由 Run 单独上报，这里按未命中处理
		return false, nil
	}

	if werr := writeWithDeadline(conn, []byte(user+"\r\n"), timeout); werr != nil {
		return false, werr
	}
	text, err = telnetReadVisible(conn, neg, timeout)
	if err != nil && strings.TrimSpace(text) == "" {
		return false, err
	}
	// 账号被接受后应该出现 Password:。若直接回到 login: 或给了提示符，说明
	// 服务端不按"账号→密码"两步走（免密账号 / 用户名即密码），按未命中处理。
	low := strings.ToLower(text)
	if !strings.Contains(low, "password") && !telnetLookShell(text) {
		return false, nil
	}
	if telnetLookShell(text) {
		return false, nil
	}

	if werr := writeWithDeadline(conn, []byte(pass+"\r\n"), timeout); werr != nil {
		return false, werr
	}
	out, rerr := telnetReadVisible(conn, neg, timeout)
	if rerr != nil && strings.TrimSpace(out) == "" {
		return false, rerr
	}

	low = strings.ToLower(out)
	// 限流/连接数打满：判为"没打成"，交给爆破引擎退避，避免把目标打挂
	for _, busy := range []string{"too many", "connection refused", "busy", "try again later"} {
		if strings.Contains(low, busy) {
			return false, brute.Throttle(fmt.Errorf("telnet: 服务端拒绝/限流 %q", truncate(out, 60)))
		}
	}
	return telnetVerdict(out), nil
}

// telnetVerdict 结果判定：先排失败特征，再认成功特征。
//
// 顺序很重要：登录失败的设备通常会把 "Login incorrect" 连同新的 "login:"
// 一起打出来，如果先看提示符就会把每一组错误密码都误判成命中。
func telnetVerdict(text string) bool {
	low := strings.ToLower(text)
	for _, bad := range []string{"incorrect", "failed", "failure", "denied", "invalid", "not authorized", "authentication error", "access denied"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	// 登录成功的强特征：Last login / Welcome
	if strings.Contains(low, "last login") || strings.Contains(low, "welcome") {
		return true
	}
	// 又出现账号/密码提示 → 这是在要求重新输入
	if telnetNeedLoginLower(low) {
		return false
	}
	// 退化判定：命令提示符
	return strings.ContainsAny(text, "#$>")
}
