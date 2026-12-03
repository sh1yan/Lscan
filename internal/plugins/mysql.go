package plugins

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	mysqldrv "github.com/go-sql-driver/mysql"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

type mysqlPlugin struct{}

func (mysqlPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "mysql",
		Kind:          plugin.KindAuth,
		Description:   "MySQL 口令爆破",
		Ports:         []int{3306},
		DefaultUsers:  config.Users("mysql"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database"},
	}
}

func (mysqlPlugin) Run(c *plugin.Context) error {
	// 把驱动内部日志（如连接被半开时的 "unexpected EOF"）收进插件日志，
	// 避免它绕过 c.Log 直接写 stderr 打乱报告输出。
	_ = mysqldrv.SetLogger(mysqlDriverLog{log: c.Log})
	if !isOpen(c) {
		return nil
	}
	res := runBrute(c, "MYSQL", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		return mysqlAuth(ctx, c, cred.User, cred.Pass)
	})
	if res.Hit {
		c.Auth("MySQL 口令命中", fmt.Sprintf("%s:%d %s / %s", c.Target.Host, c.Target.Port, res.Cred.User, res.Cred.Pass), map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass})
	} else {
		c.Miss("[MYSQL] %s 未命中", c.Target.Addr())
	}
	return nil
}

// dbAuthTimeout 单次认证尝试的超时上限：插件 Timeout 过小时给一个下限，
// 避免网络略慢就把正确口令判成失败；上限交给调用方 -time 控制。
func dbAuthTimeout(c *plugin.Context) time.Duration {
	t := c.Timeout()
	if t <= 0 {
		t = 5 * time.Second
	}
	if t < 3*time.Second {
		t = 3 * time.Second
	}
	return t
}

// mysqlDriverLog 把 go-sql-driver/mysql 的内部日志转成插件日志
type mysqlDriverLog struct{ log *logging.Logger }

func (l mysqlDriverLog) Print(v ...any) {
	if l.log == nil {
		return
	}
	l.log.Debug("[MYSQL] 驱动日志: %v", fmt.Sprint(v...))
}

// mysqlAuth 单次 MySQL 认证。
// 该驱动（go-sql-driver/mysql）不支持 socks5 注入，只能直连目标，
// 所以超时必须写进 DSN：timeout=...&readTimeout=...&writeTimeout=...。
func mysqlAuth(ctx context.Context, c *plugin.Context, user, pass string) (bool, map[string]any, error) {
	timeout := dbAuthTimeout(c)

	cfg := mysqldrv.NewConfig()
	cfg.User = user
	cfg.Passwd = pass
	cfg.Net = "tcp"
	cfg.Addr = c.Target.Addr()
	cfg.DBName = "mysql"
	cfg.Timeout = timeout
	cfg.ReadTimeout = timeout
	cfg.WriteTimeout = timeout
	cfg.AllowNativePasswords = true

	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return false, nil, err
	}
	// 修复老代码：老实现从不 db.Close()，每次尝试都泄漏一个连接池。
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return false, nil, err
	}
	return true, map[string]any{"user": user, "pass": pass, "db": "mysql"}, nil
}

func init() { plugin.Register(mysqlPlugin{}) }
