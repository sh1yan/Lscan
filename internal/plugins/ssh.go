package plugins

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

// sshPlugin SSH 口令爆破，附带服务端版本识别。
//
// 与老版本 systemapp.SshAttack 的差异：
//  1. 先读 banner 记录服务端版本（老版本直接进爆破，没有任何版本信息），
//     版本随 c.Success 上报，便于识别老版本 OpenSSH 的攻击面；
//  2. 不再用 ssh.Dial：ssh.Dial 内部自己建连，既绕过了 c.Dialer（socks5/限速/超时全部失效）
//     又无法被 context 打断。这里先用 c.Dialer 拿到 net.Conn，再用 ssh.NewClientConn
//     在其上做握手与认证，超时由 context + SetDeadline 双重保证；
//  3. 老代码把 ssh.ClientConfig.Timeout 写死 1s，-time 完全不起作用，慢目标全部误判失败，
//     这里统一用 c.Timeout()；
//  4. 老代码 session.Run("echo ISOK") 失败时连已认证成功的会话也判为失败，
//     这里认证成功即命中。
type sshPlugin struct{}

func (sshPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "ssh",
		Kind:          plugin.KindAuth,
		Description:   "SSH 口令爆破 + 服务端版本识别",
		Ports:         []int{22},
		DefaultUsers:  config.Users("ssh"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy"},
	}
}

func (sshPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[SSH] %s 端口未开放", c.Target.Addr())
		return nil
	}

	banner := sshBanner(c)
	if banner != "" {
		version := sshVersionOf(banner)
		c.Log.Info("[SSH] %s 服务端版本 %s", c.Target.Addr(), version)
		c.Success("SSH 服务", "服务端版本 "+version, map[string]any{
			"banner":  banner,
			"version": version,
		})
	}

	res := runBrute(c, "SSH", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		ok, err := sshLogin(ctx, c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[SSH] %s 未发现弱口令", c.Target.Addr())
		return nil
	}

	data := map[string]any{
		"user":     res.Cred.User,
		"password": res.Cred.Pass,
	}
	if banner != "" {
		data["banner"] = banner
		data["version"] = sshVersionOf(banner)
	}
	detail := fmt.Sprintf("账号 %s 密码 %s", res.Cred.User, res.Cred.Pass)
	if banner != "" {
		detail += "，服务端 " + sshVersionOf(banner)
	}
	c.Log.Success("[SSH] %s 命中弱口令 %s:%s", c.Target.Addr(), res.Cred.User, res.Cred.Pass)
	c.Auth("SSH 弱口令", detail, data)
	return nil
}

func init() { plugin.Register(sshPlugin{}) }

// sshBanner 读取 SSH 服务端标识行（SSH-2.0-OpenSSH_x.y）
func sshBanner(c *plugin.Context) string {
	conn, err := dial(c)
	if err != nil {
		return ""
	}
	defer conn.Close()
	line, err := readLine(conn, 512, c.Timeout())
	if err != nil {
		return ""
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "SSH-") {
		return ""
	}
	return truncate(line, 160)
}

// sshVersionOf 从 banner 提取软件版本（SSH-2.0-OpenSSH_8.0 → OpenSSH_8.0）
func sshVersionOf(banner string) string {
	v := strings.TrimSpace(banner)
	if parts := strings.SplitN(v, "-", 3); len(parts) == 3 && strings.HasPrefix(v, "SSH-") {
		return strings.TrimSpace(parts[2])
	}
	return v
}

// sshLogin 单次认证尝试：Dialer 建连 → ssh.NewClientConn 握手+认证
func sshLogin(ctx context.Context, c *plugin.Context, user, pass string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	timeout := c.Timeout()
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	// 握手 + 认证通常比纯 TCP 连接慢，给两倍余量，避免慢目标误判
	budget := timeout * 2

	dialCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	raw, err := c.Dialer.DialContext(dialCtx, "tcp", c.Target.Addr())
	if err != nil {
		return false, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(budget))

	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(pass),
			ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pass
				}
				return answers, nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         budget,
	}

	clientConn, chans, reqs, err := ssh.NewClientConn(raw, c.Target.Addr(), cfg)
	if err != nil {
		return false, err
	}
	_ = ssh.NewClient(clientConn, chans, reqs).Close()
	return true, nil
}
