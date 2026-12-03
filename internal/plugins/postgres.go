package plugins

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strconv"

	_ "github.com/lib/pq"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

type postgresPlugin struct{}

func (postgresPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "postgres",
		Kind:          plugin.KindAuth,
		Description:   "PostgreSQL 口令爆破",
		Ports:         []int{5432},
		DefaultUsers:  config.Users("postgres"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database"},
	}
}

func (postgresPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	res := runBrute(c, "POSTGRES", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		return postgresAuth(ctx, c, cred.User, cred.Pass)
	})
	if res.Hit {
		c.Auth("PostgreSQL 口令命中", fmt.Sprintf("%s:%d %s / %s", c.Target.Host, c.Target.Port, res.Cred.User, res.Cred.Pass), map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass})
	} else {
		c.Miss("[POSTGRES] %s 未命中", c.Target.Addr())
	}
	return nil
}

// postgresAuth 单次 PostgreSQL 认证。
// 该驱动（lib/pq）不支持 socks5 注入，只能直连，因此连接串里必须带 connect_timeout
// （单位秒）。老代码的 connect_timeout 取的是一个从未赋值的包级 Timeout，恒为 0，
// 等于没有超时。
func postgresAuth(ctx context.Context, c *plugin.Context, user, pass string) (bool, map[string]any, error) {
	timeout := dbAuthTimeout(c)
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}

	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(user, pass),
		Host:   net.JoinHostPort(c.Target.Host, strconv.Itoa(c.Target.Port)),
		Path:   "/postgres",
	}
	q := url.Values{}
	q.Set("sslmode", "disable")
	q.Set("connect_timeout", strconv.Itoa(secs))
	u.RawQuery = q.Encode()

	db, err := sql.Open("postgres", u.String())
	if err != nil {
		return false, nil, err
	}
	// 修复老代码：只在 Ping 失败的分支里 db.Close()，成功路径泄漏连接池
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return false, nil, err
	}
	return true, map[string]any{"user": user, "pass": pass, "db": "postgres"}, nil
}

func init() { plugin.Register(postgresPlugin{}) }
