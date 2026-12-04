package plugins

import (
	"context"
	"fmt"

	smbsess "Lscan/pkg/smb/smb"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

// smbPlugin SMB 口令爆破。
//
// 与老版本 systemapp.SmbAttack 的差异：
//  1. 走 runBrute 并发爆破并命中即停，不再串行跑完字典（老版本还会在成功后再跑剩余密码，
//     极易触发账户锁定）；
//  2. 老版本 `if res == true && err == nil` 判断，配合 NewSession 的 err 语义会出现
//     "认证失败但 err 非空" 时继续尝试却永远不报错的分支，这里只以 IsAuthenticated 为准；
//  3. 连接前先 isOpen，避免对关闭端口空转整本字典。
//
// 4. 连接层：upstream 的 stacktitan/smb 内部自持 socket，这里把库 vendor 到 pkg/smb
// 并加了 Options.DialFunc 钩子，SMB 握手也走 c.Dialer —— socks5、全局限速、-time 对 SMB 全部生效。
type smbPlugin struct{}

func (smbPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "smb",
		Kind:          plugin.KindAuth,
		Description:   "SMB 口令爆破",
		Ports:         []int{445},
		DefaultUsers:  config.Users("smb"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy", "windows", "smb"},
	}
}

func (smbPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[SMB] %s 端口未开放", c.Target.Addr())
		return nil
	}

	res := runBrute(c, "SMB", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		ok, err := smbLogin(c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[SMB] %s 未发现弱口令", c.Target.Addr())
		return nil
	}

	data := map[string]any{
		"user":     res.Cred.User,
		"password": res.Cred.Pass,
		"domain":   "",
	}
	detail := fmt.Sprintf("账号 %s 密码 %s（域为空，工作站在默认工作组）", res.Cred.User, res.Cred.Pass)
	c.Log.Success("[SMB] %s 命中弱口令 %s:%s", c.Target.Addr(), res.Cred.User, res.Cred.Pass)
	c.Auth("SMB 弱口令", detail, data)
	return nil
}

func init() { plugin.Register(smbPlugin{}) }

// smbLogin 单次认证尝试（仅以 IsAuthenticated 判定命中）
func smbLogin(c *plugin.Context, user, pass string) (bool, error) {
	opt := smbsess.Options{
		Host:     c.Target.Host,
		Port:     c.Target.Port,
		User:     user,
		Password: pass,
		Domain:   "",
		// 注入统一拨号器：socks5 / 限速 / 超时与其它插件保持一致
		DialFunc: c.DialFunc(),
		Timeout:  c.Timeout(),
	}
	session, err := smbsess.NewSession(opt, false)
	if err != nil {
		return false, err
	}
	defer func() {
		if session != nil {
			session.Close()
		}
	}()
	return session.IsAuthenticated, nil
}
