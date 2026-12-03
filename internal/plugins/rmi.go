package plugins

import (
	"bytes"
	"encoding/hex"
	"fmt"

	"Lscan/internal/plugin"
)

// rmiPlugin RMI Registry 反序列化检测（JRMI 握手探针）。
//
// 与老版本 systemapp.RmiAttack 的差异：
//  1. 老版本 `conn, _ := lcc.WrapperTcpWithTimeout(...)` 后无条件
//     `defer conn.Close()`，连接失败时 conn 为 nil，defer 里 nil.Close() 直接 panic；
//     这里先判 err / conn，再挂 defer（并且 defer 里二次判 nil）；
//  2. 老版本用 lcc.WrapperTcpWithTimeout 自建连接，绕过 socks5/限速；这里统一走 c.Dialer；
//  3. 老版本 `hex.EncodeToString(r1[:1])` 在读到 0 字节时越界 panic，这里先判长度；
//  4. 老版本判定只认首字节 0x4e，漏掉标准 "JRMI"+协议应答字节 0x4e 的返回；这里两种都认。
type rmiPlugin struct{}

// rmiHeader Java RMI 客户端握手头："JRMI" + version 2 + StreamProtocol(0x4b)
var rmiHeader = []byte{0x4a, 0x52, 0x4d, 0x49, 0x00, 0x02, 0x4b}

// rmiMagic RMI 协议魔数 "JRMI"
var rmiMagic = []byte("JRMI")

// rmiProtoAck RMI 协议应答字节（StreamProtocol / SingleOpProtocol 的 ack）
const rmiProtoAck = 0x4e

func (rmiPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "rmi",
		Kind:          plugin.KindVuln,
		Description:   "RMI Registry 反序列化检测",
		Ports:         []int{1099},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy", "java", "rce"},
	}
}

func (rmiPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[RMI] %s 端口未开放", c.Target.Addr())
		return nil
	}

	timeout := c.Timeout()
	conn, err := c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), timeout)
	if err != nil {
		c.Miss("[RMI] %s 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	// conn 一定非 nil 才挂 defer，避免老版本的 nil defer panic
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	_ = conn.SetDeadline(deadline(timeout * 2))

	if err := writeWithDeadline(conn, rmiHeader, timeout); err != nil {
		c.Miss("[RMI] %s 发送 JRMI 握手失败: %v", c.Target.Addr(), err)
		return nil
	}
	reply, err := readSome(conn, 512, timeout*2)
	if len(reply) == 0 {
		if err != nil {
			c.Miss("[RMI] %s 读取握手响应失败: %v", c.Target.Addr(), err)
		} else {
			c.Miss("[RMI] %s 无握手响应", c.Target.Addr())
		}
		return nil
	}

	if !rmiVulnerable(reply) {
		c.Miss("[RMI] %s 响应首字节 0x%02x，非 RMI 协议应答", c.Target.Addr(), reply[0])
		return nil
	}

	snip := reply
	if len(snip) > 16 {
		snip = snip[:16]
	}
	data := map[string]any{
		"port":  c.Target.Port,
		"proto": "JRMI/StreamProtocol",
		"reply": hex.EncodeToString(snip),
	}
	c.Log.Success("[RMI] %s RMI Registry 可匿名握手（反序列化风险）", c.Target.Addr())
	c.Vuln(plugin.SeverityHigh, "RMI Registry 反序列化风险",
		fmt.Sprintf("1099 端口返回 RMI 协议应答 0x%02x，注册表可匿名交互，存在反序列化利用风险", rmiProtoAck),
		data)
	return nil
}

func init() { plugin.Register(rmiPlugin{}) }

// rmiVulnerable 判定响应是否为 RMI 协议应答
func rmiVulnerable(reply []byte) bool {
	if len(reply) == 0 {
		return false
	}
	if reply[0] == rmiProtoAck {
		return true
	}
	// 标准实现："JRMI"(4B) + version(2B，小端 0x00 0x02) + protocol ack(1B) = 7 字节
	// 即索引 6 为 ack；老版本只比对首字节，标准实现会漏判。
	if bytes.HasPrefix(reply, rmiMagic) {
		if len(reply) > 6 && reply[6] == rmiProtoAck {
			return true
		}
		// 少数实现忽略版本字段，退化为 5 字节
		if len(reply) > 4 && reply[4] == rmiProtoAck {
			return true
		}
	}
	return false
}
