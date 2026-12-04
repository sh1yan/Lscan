package plugins

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/go-redis/redis/v8"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

type redisPlugin struct{}

func (redisPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "redis",
		Kind:          plugin.KindAuth,
		Description:   "Redis 未授权访问检测与口令爆破",
		Ports:         []int{6379},
		DefaultUsers:  config.Users("redis"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database", "unauth"},
	}
}

func (redisPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	// 1) 先测未授权：不带密码直接 PING
	if err := redisPing(c.Ctx, c, ""); err == nil {
		c.Auth("Redis 未授权访问", fmt.Sprintf("%s:%d 无需认证即可执行命令", c.Target.Host, c.Target.Port),
			map[string]any{"mode": "unauthorized"})
		// 只有用户显式给了载荷参数才会真的动手（-redis-file / -redis-shell /
		// -redis-write-path），默认模式到此为止
		redisReportExploit(c, "")
		return nil
	}

	// 2) 再走口令爆破。redis 认证只有密码（ACL 用户名另说），所以只用 cred.Pass；
	//    空密码上面已经测过，这里跳过，避免重复无谓连接。
	res := runBrute(c, "REDIS", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if cred.Pass == "" {
			return false, nil, nil
		}
		if err := redisPing(ctx, c, cred.Pass); err != nil {
			return false, nil, err
		}
		return true, map[string]any{"pass": cred.Pass}, nil
	})
	if res.Hit {
		c.Auth("Redis 口令命中", fmt.Sprintf("%s:%d %s", c.Target.Host, c.Target.Port, res.Cred.Pass),
			map[string]any{"pass": res.Cred.Pass})
		redisReportExploit(c, res.Cred.Pass)
	} else {
		c.Miss("[REDIS] %s 未命中", c.Target.Addr())
	}
	return nil
}

// redisPing 用给定密码连接并 PING。password 为空即"未授权探测"。
// redis 客户端可以通过 Options.Dialer 注入拨号函数，这里统一走 c.Dialer，
// 因此 socks5 代理与全局限速对 redis 同样生效（老代码只对部分模块生效）。
func redisPing(ctx context.Context, c *plugin.Context, password string) error {
	timeout := dbAuthTimeout(c)
	client := redis.NewClient(&redis.Options{
		Addr:         c.Target.Addr(),
		Password:     password,
		DB:           0,
		DialTimeout:  timeout,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
		PoolSize:     1,
		MaxRetries:   0,
		Dialer: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return c.Dialer.DialContext(dctx, network, addr)
		},
	})
	if client == nil {
		return errors.New("redis 客户端创建失败")
	}
	defer client.Close() // 老代码从不关闭客户端，连接泄漏

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return client.Ping(pingCtx).Err()
}

// redisReportExploit 执行利用链并把每条动作上报成独立结果。
//
// 单独上报（而不是并进"未授权"那一条）的理由：一次利用是**多个可独立成败的
// 动作**，"写公钥成功但写 webshell 失败"必须能看出来，否则现场只有一个笼统的
// "Redis 未授权"，运维不知道该相信哪一条。
func redisReportExploit(c *plugin.Context, password string) {
	results := redisExploit(c, password)
	for _, r := range results {
		data := map[string]any{"action": r.Action}
		if password != "" {
			data["pass"] = password
		}
		if r.OK {
			c.Vuln(plugin.SeverityCritical, "Redis "+r.Action, r.Detail, data)
		} else {
			// 失败也要报：这说明"未授权成立但利用链走不通"，
			// 对判断目标的实际风险很关键（例如 CONFIG 被 disable）
			c.Vuln(plugin.SeverityMedium, "Redis "+r.Action+" 失败", r.Detail, data)
		}
	}
}

func init() { plugin.Register(redisPlugin{}) }
