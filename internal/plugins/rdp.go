package plugins

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
	"Lscan/pkg/grdp"
)

// rdpPlugin RDP 口令爆破（走 pkg/grdp 的 NLA/SSL 登录流程）。
//
// 与老版本 systemapp.RdpAttack 的差异：
//  1. 老版本 rdpAuth 直接 grdp.Login(ip, ...)，把裸 IP 当 target，缺端口；
//     这里统一传 c.Target.Addr()（ip:port），非 3389 端口也能正确工作；
//  2. 老版本没有结果上限/超时保护，grdp 内部固定 3s 建连 + 3s 等待，串行字典会拖很久；
//     这里用 runBrute 并发 + 命中即停，并且每次尝试额外套一层超时闸门，
//     防止个别目标把整个插件卡死（grdp 内部 socket 不受 context 控制，只能外部兜底）；
//  3. 单次尝试用独立 goroutine + select 收敛，避免库内部 panic/挂起污染其它目标。
//
// 4. 连接层：pkg/grdp 已加 DialFunc 钩子，RDP 的 TCP 建连走 c.Dialer，
// socks5 代理与全局限速对 RDP 同样生效（库不再自己 net.Dial）。
type rdpPlugin struct{}

func (rdpPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "rdp",
		Kind:          plugin.KindAuth,
		Description:   "RDP 口令爆破",
		Ports:         []int{3389},
		DefaultUsers:  config.Users("rdp"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy", "windows", "rdp"},
	}
}

// errRDPTimeout 单次 RDP 尝试超时
var errRDPTimeout = errors.New("rdp: 单次登录尝试超时")

func (rdpPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[RDP] %s 端口未开放", c.Target.Addr())
		return nil
	}
	c.Log.Info("[RDP] %s 开始口令爆破（RDP 单次握手较慢，进度可能不连续）", c.Target.Addr())

	res := runBrute(c, "RDP", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		ok, err := rdpLogin(ctx, c, cred.User, cred.Pass)
		if err != nil {
			return false, nil, err
		}
		return ok, nil, nil
	})
	if !res.Hit {
		c.Miss("[RDP] %s 未发现弱口令", c.Target.Addr())
		return nil
	}

	data := map[string]any{
		"user":     res.Cred.User,
		"password": res.Cred.Pass,
		"domain":   "",
		"port":     c.Target.Port,
	}
	c.Log.Success("[RDP] %s 命中弱口令 %s:%s", c.Target.Addr(), res.Cred.User, res.Cred.Pass)
	c.Auth("RDP 弱口令", fmt.Sprintf("账号 %s 密码 %s", res.Cred.User, res.Cred.Pass), data)
	return nil
}

func init() { plugin.Register(rdpPlugin{}) }

// rdpLogin 单次认证尝试，带超时闸门
func rdpLogin(ctx context.Context, c *plugin.Context, user, pass string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	budget := c.Timeout() * 4
	if budget < 8*time.Second {
		budget = 8 * time.Second
	}

	// ctx 到期会关闭底层连接，让 grdp 内部阻塞的读写立刻返回（否则半开连接会把 goroutine 挂死）。
	// 拨号也挂在这个 ctx 上：预算用完时，连正在建立的 TCP 连接一起取消。
	runCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	dial := func(addr string) (net.Conn, error) {
		return c.Dialer.DialCtx(runCtx, addr, c.Timeout())
	}

	done := make(chan error, 1)
	go func() {
		done <- grdp.LoginWithDialerContext(runCtx, c.Target.Addr(), "", user, pass, dial)
	}()

	timer := time.NewTimer(budget)
	defer timer.Stop()

	select {
	case err := <-done:
		if err != nil {
			return false, err
		}
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	case <-timer.C:
		return false, errRDPTimeout
	}
}
