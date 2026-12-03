package plugins

import (
	"bytes"
	"fmt"
	"strings"

	"Lscan/internal/plugin"
)

// zookeeperPlugin ZooKeeper 未授权访问检测（2181，四字命令 envi）。
//
// 与老版本 systemapp.ZookeeperAttack 的差异：
//  1. 老版本在响应**不含** "Environment" 时先打一条失败日志，
//     然后仍然无条件走到最后的 "Zookeeper has an unauthorized access vulnerability!" 成功日志，
//     任何开放端口都会误报成功；这里命中/未命中互斥，只有一个终态；
//  2. 老版本用 lcc.WrapperTcpWithTimeout 自建连接（绕过 socks5/限速），这里统一走 c.Dialer；
//  3. 老版本读一行就判定，imok/stat 等短响应也可能被截断；这里读到超时或上限再判定，
//     并要求出现 "Environment"（envi 命令固定输出该标题）。
type zookeeperPlugin struct{}

// zkEnviCmd ZooKeeper 四字命令：输出服务器环境（未授权时可直接读取）
var zkEnviCmd = []byte("envi\r\n")

func (zookeeperPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "zookeeper",
		Kind:          plugin.KindVuln,
		Description:   "ZooKeeper 未授权访问（四字命令）",
		Ports:         []int{2181},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy", "zookeeper", "unauth"},
	}
}

func (zookeeperPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[ZOOKEEPER] %s 端口未开放", c.Target.Addr())
		return nil
	}

	timeout := c.Timeout()
	conn, err := c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), timeout)
	if err != nil {
		c.Miss("[ZOOKEEPER] %s 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	if err := writeWithDeadline(conn, zkEnviCmd, timeout); err != nil {
		c.Miss("[ZOOKEEPER] %s 发送 envi 命令失败: %v", c.Target.Addr(), err)
		return nil
	}
	resp, err := readSome(conn, 8192, timeout*2)
	if len(resp) == 0 {
		if err != nil {
			c.Miss("[ZOOKEEPER] %s 读取 envi 响应失败: %v", c.Target.Addr(), err)
		} else {
			c.Miss("[ZOOKEEPER] %s envi 无响应（可能已禁用四字命令）", c.Target.Addr())
		}
		return nil
	}
	if !bytes.Contains(resp, []byte("Environment")) {
		c.Miss("[ZOOKEEPER] %s 响应不含 Environment，未授权访问不成立: %s",
			c.Target.Addr(), truncate(string(resp), 80))
		return nil
	}

	info := truncate(strings.Join(strings.Fields(string(resp)), " "), 500)
	c.Log.Success("[ZOOKEEPER] %s ZooKeeper 未授权访问（envi 可读）", c.Target.Addr())
	c.Auth("ZooKeeper 未授权访问",
		fmt.Sprintf("2181 端口 envi 命令可直接读取服务器环境信息: %s", truncate(info, 120)),
		map[string]any{
			"cmd":  "envi",
			"info": info,
		})
	return nil
}

func init() { plugin.Register(zookeeperPlugin{}) }
