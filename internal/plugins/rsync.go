package plugins

import (
	"fmt"
	"strings"

	"Lscan/internal/plugin"
)

// rsyncPlugin 检测 rsync 守护进程未授权访问（模块可匿名列举/读取）。
//
// 为什么需要这个插件：rsync daemon（873/tcp）的模块权限完全靠配置文件里的一行
// "auth users" 决定，缺了这一行就是匿名可读写。互联网上大量备份机、CI 产物机、
// NAS 同步端都是这个状态，模块里常见网站源码、数据库备份、SSH 私钥备份——
// 一次模块列举往往就能直接拿到凭据链。模块注释里还经常写着用途和负责人，
// 对后续横向很有价值。
//
// 判定关键点：连上后服务端立即发 "@RSYNCD: <版本>" 问候行；客户端发 "#list"
// 后服务端逐行返回 "模块名\tabbr注释"，最后以 "@RSYNCD: EXIT" 收尾。
// 只有真的拿到模块行才算未授权——"能连上并收到问候"只说明跑了 rsync。
type rsyncPlugin struct{}

func (rsyncPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "rsync",
		Kind:          plugin.KindVuln,
		Description:   "Rsync 未授权访问（模块可匿名列举）",
		Ports:         []int{873},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"storage", "unauth", "backup"},
	}
}

func (rsyncPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[RSYNC] %s 端口未开放", c.Target.Addr())
		return nil
	}

	banner, modules, err := rsyncList(c, false)
	if err != nil {
		// 部分 daemon 坚持先收到客户端的版本问候行，否则把 "#list" 当协议错误；
		// 这时补发一次带 "@RSYNCD: 31.0" 的完整握手再试（新连接，不复用旧状态）
		c.Log.Debug("[RSYNC] %s 直接 #list 失败（%v），改走完整版本握手重试", c.Target.Addr(), err)
		b2, m2, err2 := rsyncList(c, true)
		if err2 != nil {
			c.Miss("[RSYNC] %s 模块列举失败: %v", c.Target.Addr(), err2)
			return nil
		}
		banner, modules = firstNonEmpty(b2, banner), m2
	}

	// 直接 #list 没拿到模块但也没报错时，同样补一次完整握手，避免漏报
	if len(modules) == 0 {
		b2, m2, err2 := rsyncList(c, true)
		if err2 == nil {
			banner = firstNonEmpty(b2, banner)
			modules = m2
		}
	}

	if len(modules) == 0 {
		if banner == "" {
			c.Miss("[RSYNC] %s 非 rsync 服务", c.Target.Addr())
			return nil
		}
		// 服务在跑但列不出模块：可能只允许带认证的模块，也可能是权限受限
		c.Success("Rsync 服务（无可列模块）",
			fmt.Sprintf("%s %s，但 #list 未返回任何模块", c.Target.Addr(), banner),
			map[string]any{"banner": banner})
		return nil
	}

	if len(modules) > 50 {
		modules = modules[:50]
	}
	c.Vuln(plugin.SeverityHigh, "Rsync 未授权访问",
		fmt.Sprintf("%s 允许匿名列举模块（%d 个），可直接 rsync 同步其中内容", c.Target.Addr(), len(modules)),
		map[string]any{
			"banner":  banner,
			"modules": modules,
		})
	return nil
}

// rsyncList 完成一次 rsync 会话并取回模块列表。
//
// sendGreeting 为真时先发客户端的版本问候行再发 "#list"；为假时直接 "#list"。
// 两种都试是因为不同版本的 daemon 对首行要求不一致（老版本宽松，新版本严格）。
func rsyncList(c *plugin.Context, sendGreeting bool) (string, []string, error) {
	conn, err := dial(c)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	timeout := c.Timeout()

	// 协议第一步：服务端主动发问候 "@RSYNCD: <版本>"
	banner, err := readLine(conn, 512, timeout)
	if err != nil {
		return "", nil, fmt.Errorf("读问候行失败: %w", err)
	}
	if !strings.HasPrefix(banner, "@RSYNCD:") {
		return "", nil, fmt.Errorf("非 rsync 问候: %q", truncate(banner, 48))
	}

	// 协议第二步（可选）：客户端版本问候，严格模式的 daemon 会等这一行
	if sendGreeting {
		if err := writeWithDeadline(conn, []byte("@RSYNCD: 31.0\n"), timeout); err != nil {
			return banner, nil, err
		}
		// 服务端可能回一行 "@RSYNCD: OK"，读到就丢；读不到也不影响后续 #list
		if _, err := readLine(conn, 512, timeout); err != nil {
			return banner, nil, err
		}
	}

	// 协议第三步：请求模块列表
	if err := writeWithDeadline(conn, []byte("#list\n"), timeout); err != nil {
		return banner, nil, err
	}

	var modules []string
	for i := 0; i < 256; i++ {
		line, err := readLine(conn, 4096, timeout)
		if err != nil {
			if len(modules) > 0 {
				return banner, modules, nil // 已经拿到模块，尾部异常不算失败
			}
			return banner, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		// 协议行：@RSYNCD: EXIT 收尾；其它 @ 开头的都是控制行；@ERROR 是明确拒绝
		if strings.HasPrefix(line, "@ERROR") {
			return banner, nil, fmt.Errorf("服务端拒绝: %s", truncate(line, 120))
		}
		if strings.HasPrefix(line, "@RSYNCD:") {
			if strings.Contains(line, "EXIT") {
				break
			}
			continue
		}
		// 模块行格式 "name\tabbr comment"，保留原始行以免丢注释信息
		modules = append(modules, truncate(line, 200))
	}
	return banner, modules, nil
}

func init() { plugin.Register(rsyncPlugin{}) }
