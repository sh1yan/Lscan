package plugins

import (
	"context"
	"fmt"
	"strings"

	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

type memcachedPlugin struct{}

func (memcachedPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "memcached",
		Kind:          plugin.KindAuth,
		Description:   "Memcached 未授权访问检测",
		Ports:         []int{11211},
		DefaultUsers:  config.Users("memcached"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database", "unauth"},
	}
}

func (memcachedPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	ok, stats, err := memcachedStats(c)
	if ok {
		c.Auth("Memcached 未授权访问", fmt.Sprintf("%s:%d 无需认证即可执行 stats（%s）",
			c.Target.Host, c.Target.Port, truncate(stats, 160)),
			map[string]any{"mode": "unauthorized", "stats": truncate(stats, 512)})
		return nil
	}
	if err != nil {
		c.Log.Debug("[MEMCACHED] %s 探测失败：%v", c.Target.Addr(), err)
	}
	c.Miss("[MEMCACHED] %s 未命中", c.Target.Addr())
	return nil
}

// memcachedStats 发送 stats\r\n 并解析响应。
// 老代码的 bug：判定 !strings.Contains(line, "STAT") 之后没有 return，
// 无论失败与否都会继续打印"存在未授权访问"，这里只有真的读到 STAT 行才算命中。
func memcachedStats(c *plugin.Context) (bool, string, error) {
	timeout := dbAuthTimeout(c)
	ctx, cancel := context.WithTimeout(c.Ctx, timeout)
	defer cancel()

	conn, err := c.Dialer.DialContext(ctx, "tcp", c.Target.Addr())
	if err != nil {
		return false, "", err
	}
	defer conn.Close() // 老代码依赖 defer func 包裹，这里直接关，错误可忽略

	if err := writeWithDeadline(conn, []byte("stats\r\n"), timeout); err != nil {
		return false, "", err
	}

	var sb strings.Builder
	hit := false
	for i := 0; i < 64; i++ {
		if ctx.Err() != nil {
			break
		}
		line, rerr := readLine(conn, 512, timeout)
		if line != "" {
			sb.WriteString(line)
			sb.WriteByte('\n')
			if strings.HasPrefix(line, "STAT ") {
				hit = true
			}
			// END 表示统计块结束；ERROR / CLIENT_ERROR 表示服务端拒绝
			if line == "END" || strings.HasPrefix(line, "ERROR") || strings.HasPrefix(line, "CLIENT_ERROR") {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	return hit, sb.String(), nil
}

func init() { plugin.Register(memcachedPlugin{}) }
