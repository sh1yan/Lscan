package plugins

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

// ftpPlugin FTP 口令爆破 + 命中后的目录列举。
//
// 与老版本 systemapp.FtpAttack 的差异：
//  1. 不再用第三方 gftp 库（早期 vendor 副本已从仓库移除）：它的 Connect 内部是裸
//     net.Dial，既不支持 socks5 也无法注入
//     超时/限速，这里用 c.Dialer 直接跑原始 FTP 协议（USER/PASS/PASV/LIST），
//     连接、超时、全局限速全部由框架接管；
//  2. 爆破交给 runBrute（并发 + 命中即停 + 统一进度），不再串行把字典跑完；
//  3. 老版本其 Connect 失败时 Lftp 为 nil，紧接着 defer Lftp.Close() 直接 panic，
//     这里每次尝试都是独立连接 + defer，失败路径安全；
//  4. 老版本命中后还会再连一次打印目录，这里把目录结果并入同一条命中记录。
type ftpPlugin struct{}

func (ftpPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "ftp",
		Kind:          plugin.KindAuth,
		Description:   "FTP 口令爆破 + 目录列举",
		Ports:         []int{21},
		DefaultUsers:  config.Users("ftp"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy"},
	}
}

func (ftpPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[FTP] %s 端口未开放", c.Target.Addr())
		return nil
	}

	banner := ftpBanner(c)
	if banner != "" {
		c.Log.Debug("[FTP] %s 服务端标识: %s", c.Target.Addr(), banner)
	}

	res := runBrute(c, "FTP", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		ok, err := ftpLogin(c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[FTP] %s 未发现弱口令", c.Target.Addr())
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
	detail := fmt.Sprintf("账号 %s 密码 %s", user, pass)
	if banner != "" {
		detail += "，服务端 " + banner
	}
	if dirs := ftpList(c, user, pass); len(dirs) > 0 {
		data["dirs"] = dirs
		detail += fmt.Sprintf("，可列举 %d 个条目: %s", len(dirs), truncate(strings.Join(dirs, " | "), 300))
	}

	c.Log.Success("[FTP] %s 命中弱口令 %s:%s", c.Target.Addr(), user, pass)
	c.Auth("FTP 弱口令", detail, data)
	return nil
}

func init() { plugin.Register(ftpPlugin{}) }

// ---- FTP 协议实现 ----

// ftpReply 一行/一段 FTP 应答
type ftpReply struct {
	code int
	text string
}

// ftpBanner 读取 21 端口欢迎信息（220 行），用于识别服务端与版本
func ftpBanner(c *plugin.Context) string {
	conn, err := dial(c)
	if err != nil {
		return ""
	}
	defer conn.Close()
	rep, err := ftpReadReply(conn, c.Timeout())
	if err != nil {
		return ""
	}
	return truncate(strings.Join(strings.Fields(rep.text), " "), 160)
}

// ftpLogin 单次认证尝试：连接 → 220 欢迎 → USER → (331) → PASS → 230
func ftpLogin(c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	rep, err := ftpReadReply(conn, timeout)
	if err != nil {
		return false, err
	}
	// 220 就绪 / 120 稍后就绪；其它（421 连接过多等）不算认证失败，直接跳过
	if rep.code != 220 && rep.code != 120 {
		return false, nil
	}

	rep, err = ftpCmd(conn, "USER "+user, timeout)
	if err != nil {
		return false, err
	}
	switch rep.code {
	case 230, 202: // 免密登录
		return true, nil
	case 331, 332: // 需要密码
	default:
		return false, nil
	}

	rep, err = ftpCmd(conn, "PASS "+pass, timeout)
	if err != nil {
		return false, err
	}
	if rep.code == 230 || rep.code == 202 {
		return true, nil
	}
	return false, nil
}

// ftpList 命中后列举根目录（PASV + LIST），失败时返回 nil
func ftpList(c *plugin.Context, user, pass string) []string {
	timeout := c.Timeout()
	conn, err := c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	if rep, err := ftpReadReply(conn, timeout); err != nil || (rep.code != 220 && rep.code != 120) {
		return nil
	}
	if rep, err := ftpCmd(conn, "USER "+user, timeout); err != nil || (rep.code != 230 && rep.code != 331 && rep.code != 332) {
		return nil
	}
	if rep, err := ftpCmd(conn, "PASS "+pass, timeout); err != nil || (rep.code != 230 && rep.code != 202) {
		return nil
	}

	rep, err := ftpCmd(conn, "PASV", timeout)
	if err != nil || rep.code != 227 {
		return nil
	}
	port, ok := ftpPasvPort(rep.text)
	if !ok {
		return nil
	}
	// 数据连接也走同一个 Dialer（被动模式返回的 IP 常为内网地址，这里统一用目标 IP + 返回端口）
	dataConn, err := c.Dialer.DialCtx(c.Ctx, net.JoinHostPort(c.Target.Host, strconv.Itoa(port)), timeout)
	if err != nil {
		return nil
	}
	defer dataConn.Close()

	if err := writeWithDeadline(conn, []byte("LIST\r\n"), timeout); err != nil {
		return nil
	}
	if rep, err := ftpReadReply(conn, timeout); err != nil || (rep.code != 125 && rep.code != 150) {
		return nil
	}
	raw, _ := readAll(dataConn, 32<<10, timeout)
	_, _ = ftpReadReply(conn, timeout) // 226 Transfer complete

	return ftpParseList(string(raw))
}

// ftpCmd 发送命令并读取应答
func ftpCmd(conn net.Conn, cmd string, timeout time.Duration) (ftpReply, error) {
	if err := writeWithDeadline(conn, []byte(cmd+"\r\n"), timeout); err != nil {
		return ftpReply{}, err
	}
	return ftpReadReply(conn, timeout)
}

// ftpReadReply 读取一条（可能多行）应答，多行格式为 "211-xxx" 直到 "211 yyy"
func ftpReadReply(conn net.Conn, timeout time.Duration) (ftpReply, error) {
	line, err := readLine(conn, 1024, timeout)
	if err != nil {
		return ftpReply{}, err
	}
	if len(line) < 3 {
		return ftpReply{}, fmt.Errorf("ftp: 应答过短 %q", truncate(line, 40))
	}
	code, cerr := strconv.Atoi(line[:3])
	if cerr != nil {
		return ftpReply{}, fmt.Errorf("ftp: 应答码非法 %q", truncate(line, 40))
	}
	text := line
	if len(line) > 3 && line[3] == '-' {
		for i := 0; i < 32; i++ {
			next, nerr := readLine(conn, 1024, timeout)
			if nerr != nil {
				break
			}
			text += "\n" + next
			if strings.HasPrefix(next, line[:3]+" ") {
				break
			}
		}
	}
	return ftpReply{code: code, text: text}, nil
}

// ftpPasvPort 解析 "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)"
func ftpPasvPort(reply string) (int, bool) {
	start := strings.Index(reply, "(")
	end := strings.Index(reply, ")")
	if start < 0 || end <= start {
		return 0, false
	}
	parts := strings.Split(reply[start+1:end], ",")
	if len(parts) != 6 {
		return 0, false
	}
	hi, err1 := strconv.Atoi(strings.TrimSpace(parts[4]))
	lo, err2 := strconv.Atoi(strings.TrimSpace(parts[5]))
	if err1 != nil || err2 != nil {
		return 0, false
	}
	port := hi*256 + lo
	if port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

// ftpParseList 解析 LIST 输出，提取文件名（最多 50 条）
func ftpParseList(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		name := ""
		if len(fields) >= 9 { // -rw-r--r-- 1 ftp ftp 1024 Jan 1 00:00 name
			name = strings.Join(fields[8:], " ")
		} else {
			name = fields[len(fields)-1]
		}
		if name == "." || name == ".." || name == "" {
			continue
		}
		out = append(out, truncate(name, 120))
		if len(out) >= 50 {
			break
		}
	}
	return out
}
