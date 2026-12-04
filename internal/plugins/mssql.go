package plugins

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

type mssqlPlugin struct{}

func (mssqlPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "mssql",
		Kind:          plugin.KindAuth,
		Description:   "MSSQL 口令爆破",
		Ports:         []int{1433},
		DefaultUsers:  config.Users("mssql"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database"},
	}
}

func (mssqlPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	res := runBrute(c, "MSSQL", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		return mssqlAuth(ctx, c, cred.User, cred.Pass)
	})
	if res.Hit {
		c.Auth("MSSQL 口令命中", fmt.Sprintf("%s:%d %s / %s", c.Target.Host, c.Target.Port, res.Cred.User, res.Cred.Pass), map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass})
	} else {
		c.Miss("[MSSQL] %s 未命中", c.Target.Addr())
	}
	return nil
}

// mssqlAuth 单次 MSSQL 认证。
// 老代码既没有导入驱动（sql.Open("mssql") 必然报 unknown driver），也没有任何超时；
// 这里用 Connector：既能通过 Dialer 注入走 socks5/全局限速，又能显式设置
// DialTimeout / ConnTimeout（等价于连接串里的 dial timeout / connection timeout）。
func mssqlAuth(ctx context.Context, c *plugin.Context, user, pass string) (bool, map[string]any, error) {
	timeout := dbAuthTimeout(c)

	connector := mssql.NewConnectorConfig(mssqlConfig(c.Target.Host, c.Target.Port, user, pass, timeout))
	// Connector.Dialer 接受 DialContext(ctx, network, addr) 签名，netx.Dialer 正好实现它
	connector.Dialer = c.Dialer

	db := sql.OpenDB(connector)
	// 修复老代码：超时/失败路径下 db 未关闭
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		return false, nil, err
	}
	return true, map[string]any{"user": user, "pass": pass, "db": "master"}, nil
}

// mssqlConfig 构造驱动配置。
//
// Protocols 必须显式给：go-mssqldb 的 msdsn.Config 只在「解析连接串」那条路径上
// 补默认协议，直接构造结构体时 Protocols 是空的，dialConnection() 的协议循环
// 一次都不执行、返回 (nil, nil)，随后 newTimeoutConn(nil) 在第一次 Write 时
// 空指针崩溃（整进程 SIGSEGV）。之前 -m mssql 打非 MSSQL 端口就是栽在这里。
func mssqlConfig(host string, port int, user, pass string, timeout time.Duration) msdsn.Config {
	return msdsn.Config{
		Host:        host,
		Port:        uint64(port),
		User:        user,
		Password:    pass,
		Database:    "master",
		Encryption:  msdsn.EncryptionOff,
		DialTimeout: timeout,
		ConnTimeout: timeout,
		Protocols:   []string{"tcp"},
	}
}

func init() { plugin.Register(mssqlPlugin{}) }
