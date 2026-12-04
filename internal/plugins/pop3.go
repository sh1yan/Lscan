package plugins

// POP3 插件：弱口令 + 用户枚举。
//
// 为什么需要它：
// POP3 的 USER/PASS 是**明文**（110/TCP 完全裸奔），凭据在链路上一览无余；
// 995 虽然套了 TLS，但证书通常是自签的，客户端习惯性点"继续"之后依然
// 是同一套可爆破的静态口令。邮局账号一旦失守，攻击者可以读走全部历史邮件
// （密码重置邮件、合同、发票），也可以直接以受害者身份发信。
//
// 判定关键点：
//  1. 登录前服务端先发一行 +OK banner；没读到 +OK 说明端口上跑的不是 POP3。
//  2. USER 的返回码可以枚举账号：+OK = 存在，-ERR = 不存在。但不少实现
//     （尤其 Dovecot + 反枚举配置）对任何 USER 都回 +OK，只在 PASS 阶段拒绝。
//     这里先用随机不存在的账号探一次，若也回 +OK 就判定"不区分用户"，
//     不产出枚举结果，避免把字典里的名字全报成"存在"。
//  3. 认证成功的唯一标志是 PASS 之后回 +OK；-ERR 一律是失败，文本不作判据。
//  4. 命中后只做 STAT/LIST 这类元数据查询，绝不 RETR：拉取正文会改变
//     "已读/未读"状态并可能触发客户端把邮件收走，属于会扰动用户数据的动作。

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/plugin"
)

// pop3Plugin POP3 弱口令 + 用户枚举插件
type pop3Plugin struct{}

func (pop3Plugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "pop3",
		Kind:          plugin.KindAuth,
		Description:   "POP3 口令爆破 + 用户枚举",
		Ports:         []int{110, 995},
		DefaultUsers:  []string{"root", "admin", "test", "mail", "user"},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"mail", "legacy"},
	}
}

func (pop3Plugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[POP3] %s 端口未开放", c.Target.Addr())
		return nil
	}

	banner := pop3Banner(c)
	if banner != "" {
		c.Log.Debug("[POP3] %s 服务端标识: %s", c.Target.Addr(), banner)
	} else {
		c.Miss("[POP3] %s 未读到 +OK banner（可能不是 POP3，或 TLS 握手失败）", c.Target.Addr())
	}

	users, fuzzy, err := pop3EnumUsers(c)
	if err != nil {
		c.Log.Debug("[POP3] %s 用户枚举失败: %v", c.Target.Addr(), err)
	}
	switch {
	case fuzzy:
		c.Log.Info("[POP3] %s 对任意 USER 都回 +OK，服务端不区分用户，枚举结果不可用", c.Target.Addr())
	case len(users) > 0:
		data := map[string]any{"users": users, "banner": banner}
		detail := fmt.Sprintf("未认证即确认存在 %d 个账号: %s", len(users), truncate(strings.Join(users, ", "), 200))
		c.Log.Info("[POP3] %s 用户枚举命中: %s", c.Target.Addr(), strings.Join(users, ","))
		c.Emit(plugin.Result{
			Kind:     plugin.KindAuth,
			Severity: plugin.SeverityMedium,
			Title:    "POP3 用户枚举",
			Detail:   detail,
			Data:     data,
		})
	}

	res := runBrute(c, "POP3", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		ok, err := pop3Login(c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[POP3] %s 未发现弱口令", c.Target.Addr())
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

	// 只读统计：邮件数/总大小/前几条大小，用于证明"不仅登录成功，还能看到真实邮箱内容"
	if count, size, list, ok := pop3Mailbox(c, user, pass); ok {
		data["messages"] = count
		data["size_bytes"] = size
		if len(list) > 0 {
			data["list_top"] = list
		}
		detail += fmt.Sprintf("，邮箱 %d 封邮件 / %d 字节", count, size)
	}
	if banner != "" {
		detail += "，服务端 " + banner
	}
	c.Log.Success("[POP3] %s 命中弱口令 %s:%s", c.Target.Addr(), user, pass)
	c.Auth("POP3 弱口令", detail, data)
	return nil
}

func init() { plugin.Register(pop3Plugin{}) }

// ---- POP3 协议实现 ----

// pop3DialTLS 用 TLS 包一层原始连接（995 是 implicit TLS：连上立刻握手，没有明文协商）。
// 目标是任意自签证书，必然校验失败，所以 InsecureSkipVerify；ServerName 保留是为了
// 让走 SNI 分流的邮件网关能选到正确后端。
func pop3DialTLS(c *plugin.Context) (net.Conn, error) {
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

// pop3Conn 995 走 TLS，110 明文
func pop3Conn(c *plugin.Context) (net.Conn, error) {
	if c.Target.Port == 995 {
		return pop3DialTLS(c)
	}
	return dial(c)
}

// pop3Cmd 发一条命令并读一行应答；ok 表示 +OK
func pop3Cmd(conn net.Conn, cmd string, timeout time.Duration) (bool, string, error) {
	if err := writeWithDeadline(conn, []byte(cmd+"\r\n"), timeout); err != nil {
		return false, "", err
	}
	line, err := readLine(conn, 2048, timeout)
	if err != nil {
		return false, "", err
	}
	return strings.HasPrefix(line, "+OK"), line, nil
}

// pop3Multi 读多行应答（LIST/UIDL 之类），到单独一行 "." 结束
func pop3Multi(conn net.Conn, timeout time.Duration, maxLines int) ([]string, error) {
	var out []string
	// 上界按 4 倍兜底：防止对端不按协议发 "." 时死读
	for i := 0; i < maxLines*4 && len(out) < maxLines; i++ {
		line, err := readLine(conn, 2048, timeout)
		if err != nil {
			return out, err
		}
		if line == "." {
			return out, nil
		}
		if strings.HasPrefix(line, "..") {
			line = line[1:] // dot-stuffing 还原
		}
		out = append(out, line)
	}
	return out, nil
}

// pop3Banner 读取 +OK 欢迎行
func pop3Banner(c *plugin.Context) string {
	conn, err := pop3Conn(c)
	if err != nil {
		return ""
	}
	defer conn.Close()
	line, err := readLine(conn, 1024, c.Timeout())
	if err != nil || !strings.HasPrefix(line, "+OK") {
		return ""
	}
	return truncate(strings.Join(strings.Fields(line), " "), 160)
}

// pop3Busy 判断 -ERR 文本是否是限流
func pop3Busy(text string) bool {
	low := strings.ToLower(text)
	for _, kw := range []string{"too many", "rate limit", "try again later", "locked", "exceeded", "throttl"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// pop3UserExists 单次 USER 探测：每个账号建独立连接。
//
// 不复用连接是因为 POP3 的 USER 已经把会话推进到 AUTHORIZATION 状态的
// "已给出账号"子状态，没有 RSET 能干净退回去（RSET 只在认证后的 TRANSACTION
// 状态有效），复用只能靠 QUIT 重建，代码更绕；账号字典通常只有几个，
// 多建几条连接反而更稳。
func pop3UserExists(c *plugin.Context, user string) (bool, error) {
	timeout := c.Timeout()
	conn, err := pop3Conn(c)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	line, err := readLine(conn, 1024, timeout)
	if err != nil {
		return false, err
	}
	if !strings.HasPrefix(line, "+OK") {
		return false, fmt.Errorf("pop3: banner 异常 %q", truncate(line, 40))
	}
	ok, text, err := pop3Cmd(conn, "USER "+user, timeout)
	if err != nil {
		return false, err
	}
	if ok {
		return true, nil
	}
	if pop3Busy(text) {
		return false, brute.Throttle(fmt.Errorf("pop3: 服务端限流 %q", truncate(text, 60)))
	}
	return false, nil
}

// pop3EnumUsers 枚举账号。先用随机账号判断服务端是否会"一律 +OK"。
func pop3EnumUsers(c *plugin.Context) ([]string, bool, error) {
	users := c.Users()
	if len(users) == 0 {
		return nil, false, nil
	}
	bogus := "lscan-probe-" + strconv.FormatInt(time.Now().UnixNano()%1000000, 10)
	if ok, err := pop3UserExists(c, bogus); err == nil && ok {
		return nil, true, nil
	}

	var found []string
	for _, u := range users {
		ok, err := pop3UserExists(c, u)
		if err != nil {
			if len(found) == 0 {
				return nil, false, err
			}
			break
		}
		if ok {
			found = append(found, u)
		}
	}
	return found, false, nil
}

// pop3Login 单次认证尝试：+OK banner → USER → +OK → PASS → +OK
func pop3Login(c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := pop3Conn(c)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	line, err := readLine(conn, 1024, timeout)
	if err != nil {
		return false, err
	}
	if !strings.HasPrefix(line, "+OK") {
		return false, fmt.Errorf("pop3: banner 异常 %q", truncate(line, 40))
	}

	ok, _, err := pop3Cmd(conn, "USER "+user, timeout)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil // 账号不存在，没必要再发密码
	}

	ok, text, err := pop3Cmd(conn, "PASS "+pass, timeout)
	if err != nil {
		return false, err
	}
	if ok {
		return true, nil
	}
	if pop3Busy(text) {
		return false, brute.Throttle(fmt.Errorf("pop3: 服务端限流 %q", truncate(text, 60)))
	}
	return false, nil
}

// pop3Mailbox 命中后读取邮箱元数据：STAT 给总数/总字节，LIST 给每封大小。
// 刻意不发 RETR/TOP：那会读走正文并可能改变服务端/客户端的未读状态。
func pop3Mailbox(c *plugin.Context, user, pass string) (int, int, []string, bool) {
	timeout := c.Timeout()
	conn, err := pop3Conn(c)
	if err != nil {
		c.Log.Debug("[POP3] %s 邮箱信息连接失败: %v", c.Target.Addr(), err)
		return 0, 0, nil, false
	}
	defer conn.Close()

	if line, lerr := readLine(conn, 1024, timeout); lerr != nil || !strings.HasPrefix(line, "+OK") {
		return 0, 0, nil, false
	}
	if ok, _, cerr := pop3Cmd(conn, "USER "+user, timeout); cerr != nil || !ok {
		return 0, 0, nil, false
	}
	if ok, _, cerr := pop3Cmd(conn, "PASS "+pass, timeout); cerr != nil || !ok {
		return 0, 0, nil, false
	}

	count, size := 0, 0
	// STAT → "+OK 12 34567"
	if ok, text, cerr := pop3Cmd(conn, "STAT", timeout); cerr == nil && ok {
		f := strings.Fields(text)
		if len(f) >= 3 {
			count, _ = strconv.Atoi(f[1])
			size, _ = strconv.Atoi(f[2])
		}
	}

	// LIST → "+OK ..." 然后每封一行 "1 1234"，最多取 10 条
	var list []string
	if werr := writeWithDeadline(conn, []byte("LIST\r\n"), timeout); werr == nil {
		if line, lerr := readLine(conn, 1024, timeout); lerr == nil && strings.HasPrefix(line, "+OK") {
			if entries, merr := pop3Multi(conn, timeout, 10); merr == nil {
				for _, e := range entries {
					list = append(list, truncate(e, 80))
				}
			}
		}
	}

	_, _, _ = pop3Cmd(conn, "QUIT", timeout)
	return count, size, list, true
}
