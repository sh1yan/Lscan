package plugins

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"Lscan/internal/plugin"
)

// jdwpPlugin 检测暴露在公网/内网的 Java 远程调试端口（JDWP）。
//
// 为什么需要这个插件：JDWP 是 JVM 的调试协议，设计前提是"只有开发者本机的
// IDE 会连过来"，因此协议层没有任何认证——只要 TCP 握手成功，任何客户端都能
// 下发断点、读改变量、调用方法。而 JDWP 的 ClassType/InvokeMethod 这类命令
// 允许直接调用 java.lang.Runtime.exec，所以"JDWP 可达"等价于"以该 JVM 的
// 用户身份执行任意命令"，这就是本插件把它的严重级别定为 Critical 的原因。
//
// 判定关键点：客户端先发 14 字节 ASCII "JDWP-Handshake"，服务端必须原样回
// 这 14 字节——这是协议唯一的版本协商，也是区分"真 JDWP"与"随便一个监听端口"
// 的关键。只发不收、或收到别的内容都不算命中。
//
// 命中后额外拉一次 VirtualMachine.Version：调试协议一旦通了，版本信息会直接
// 告诉我们 JVM 厂商/版本与启动类名，比单纯的"端口开着"对研判价值大得多。
type jdwpPlugin struct{}

func (jdwpPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "jdwp",
		Kind:          plugin.KindVuln,
		Description:   "JDWP 远程调试端口暴露（可导致远程代码执行）",
		Ports:         []int{8000, 8001, 8002, 8008, 8787, 9009, 5005, 5050, 9090},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"java", "rce", "debug"},
	}
}

func (jdwpPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[JDWP] %s 端口未开放", c.Target.Addr())
		return nil
	}

	conn, err := dial(c)
	if err != nil {
		c.Miss("[JDWP] %s 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer conn.Close()
	timeout := c.Timeout()

	// 协议第一步：JDWP 是客户端先开口，明文 14 字节 ASCII 握手串
	const handshake = "JDWP-Handshake"
	if err := writeWithDeadline(conn, []byte(handshake), timeout); err != nil {
		c.Miss("[JDWP] %s 发送握手失败: %v", c.Target.Addr(), err)
		return nil
	}

	// 协议第二步：服务端原样回 14 字节。回得不一样（或回的别的东西）就不是 JDWP
	echo, err := jdwpReadN(conn, len(handshake), timeout)
	if err != nil {
		c.Miss("[JDWP] %s 读握手回显失败: %v", c.Target.Addr(), err)
		return nil
	}
	if string(echo) != handshake {
		c.Miss("[JDWP] %s 回显不匹配（%q），不是 JDWP", c.Target.Addr(), truncate(string(echo), 32))
		return nil
	}

	// 到这里握手已成立：未认证的调试通道已经建立
	data := map[string]any{"handshake": handshake}

	// 附加探测：VirtualMachine.Version（command set 0x01 / command 0x01）
	// 拿 JVM 描述、JDWP 协议版本、VM 版本与启动主类。失败不影响命中结论。
	if desc, jdwpVer, vmVersion, vmName, ok := jdwpVersionInfo(conn, timeout); ok {
		data["description"] = desc
		data["jdwp_version"] = jdwpVer
		if vmVersion != "" {
			data["vm_version"] = vmVersion
		}
		if vmName != "" {
			data["main_class"] = vmName
		}
		c.Log.Debug("[JDWP] %s %s / %s", c.Target.Addr(), desc, vmVersion)
	}

	c.Vuln(plugin.SeverityCritical, "JDWP 调试端口暴露",
		fmt.Sprintf("%s 可完成 JDWP 握手且无需任何认证，攻击者可下发 InvokeMethod 调用 Runtime.exec 执行任意命令", c.Target.Addr()),
		data)
	return nil
}

// jdwpReadN 精确读满 n 字节。JDWP 服务端握手后不会关闭连接，
// 用 readAll 会一直阻塞到超时，因此需要按需读取。
func jdwpReadN(conn net.Conn, n int, timeout time.Duration) ([]byte, error) {
	buf := make([]byte, 0, n)
	for len(buf) < n {
		chunk, err := readSome(conn, n-len(buf), timeout)
		if len(chunk) > 0 {
			buf = append(buf, chunk...)
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// jdwpVersionInfo 发送 VirtualMachine.Version 命令并解析回复。
//
// JDWP 报文头固定 11 字节：长度(4) + 包 ID(4) + 标志(1) + 命令集(1) + 命令(1)。
// 回复体是 4 个 JDWP string（4 字节长度 + 内容）夹两个 int32：
//
//	description, jdwpMajor, jdwpMinor, vmVersion, vmName
func jdwpVersionInfo(conn net.Conn, timeout time.Duration) (desc, jdwpVer, vmVersion, vmName string, ok bool) {
	pkt := make([]byte, 11)
	binary.BigEndian.PutUint32(pkt[0:4], 11) // 包总长
	binary.BigEndian.PutUint32(pkt[4:8], 1)  // 包 ID
	pkt[8] = 0x00                            // 标志：命令
	pkt[9] = 0x01                            // 命令集：VirtualMachine
	pkt[10] = 0x01                           // 命令：Version
	if err := writeWithDeadline(conn, pkt, timeout); err != nil {
		return "", "", "", "", false
	}

	head, err := jdwpReadN(conn, 11, timeout)
	if err != nil {
		return "", "", "", "", false
	}
	total := int(binary.BigEndian.Uint32(head[0:4]))
	if total < 11 || total > 64*1024 {
		return "", "", "", "", false
	}
	body, err := jdwpReadN(conn, total-11, timeout)
	if err != nil {
		return "", "", "", "", false
	}

	off := 0
	if desc, off, ok = jdwpString(body, off); !ok {
		return "", "", "", "", false
	}
	if off+8 > len(body) {
		return desc, "", "", "", true
	}
	major := int32(binary.BigEndian.Uint32(body[off : off+4]))
	minor := int32(binary.BigEndian.Uint32(body[off+4 : off+8]))
	off += 8
	jdwpVer = fmt.Sprintf("%d.%d", major, minor)

	if vmVersion, off, ok = jdwpString(body, off); !ok {
		return desc, jdwpVer, "", "", true
	}
	if vmName, _, ok = jdwpString(body, off); !ok {
		return desc, jdwpVer, vmVersion, "", true
	}
	return desc, jdwpVer, vmVersion, vmName, true
}

// jdwpString 读一个 JDWP string（4 字节大端长度 + 内容），返回值和下一个偏移
func jdwpString(b []byte, off int) (string, int, bool) {
	if off+4 > len(b) {
		return "", off, false
	}
	n := int(binary.BigEndian.Uint32(b[off : off+4]))
	off += 4
	if n < 0 || off+n > len(b) {
		return "", off, false
	}
	return truncate(string(bytes.TrimRight(b[off:off+n], "\x00")), 200), off + n, true
}

func init() { plugin.Register(jdwpPlugin{}) }
