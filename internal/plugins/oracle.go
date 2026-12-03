package plugins

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"

	go_ora "github.com/sijms/go-ora/v2"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

type oraclePlugin struct{}

func (oraclePlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "oracle",
		Kind:          plugin.KindAuth,
		Description:   "Oracle 口令爆破",
		Ports:         []int{1521},
		DefaultUsers:  config.Users("oracle"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database"},
	}
}

func (oraclePlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	res := runBrute(c, "ORACLE", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		return oracleAuth(ctx, c, cred.User, cred.Pass)
	})
	if res.Hit {
		c.Auth("Oracle 口令命中", fmt.Sprintf("%s:%d %s / %s", c.Target.Host, c.Target.Port, res.Cred.User, res.Cred.Pass), map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass})
	} else {
		c.Miss("[ORACLE] %s 未命中", c.Target.Addr())
	}
	return nil
}

// oracleServices 常见服务名。老代码写死 /orcl 且连驱动都没导入（sql.Open("godror")
// 在本项目里没有任何实现），必然全部失败。
func oracleServices() []string { return []string{"orcl", "XE"} }

// oracleAuth 单次 Oracle 认证。
// go-ora 支持注入 Dialer（OracleConnector.Dialer），所以这里能走 socks5 与全局限速；
// 同时在连接串 options 里带 TIMEOUT（秒）作为拨号超时兜底。
func oracleAuth(ctx context.Context, c *plugin.Context, user, pass string) (bool, map[string]any, error) {
	timeout := dbAuthTimeout(c)
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}

	services := oracleServices()
	if svc := c.Target.Get("service"); svc != "" {
		services = []string{svc}
	}

	var lastErr error
	for _, svc := range services {
		dsn := go_ora.BuildUrl(c.Target.Host, c.Target.Port, svc, user, pass, map[string]string{
			"TIMEOUT": strconv.Itoa(secs),
		})

		connector := go_ora.NewConnector(dsn)
		if oc, ok := connector.(*go_ora.OracleConnector); ok {
			oc.Dialer(c.Dialer)
		}
		db := sql.OpenDB(connector)
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(0)

		pingCtx, cancel := context.WithTimeout(ctx, timeout)
		err := db.PingContext(pingCtx)
		cancel()
		// 每次尝试都关闭，避免老代码那种"开了不关"
		db.Close()

		if err == nil {
			return true, map[string]any{"user": user, "pass": pass, "service": svc}, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return false, nil, lastErr
}

func init() { plugin.Register(oraclePlugin{}) }
