package plugins

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"Lscan/internal/plugin"
)

// dnstcpPlugin DNS over TCP 可用性探测（TCP 53）＋ CHAOS version.bind 版本获取。
//
// 为什么要这个插件（与 dns.go 的分工）
//
//	dns.go 走 UDP 53，dnstcp.go 走 TCP 53，两者是**同一种协议的两个传输**，不是重复实现：
//	  - 引擎按端口分流：UDP 53 命中 dns.go，TCP 53 命中本插件，两个插件互不干扰，
//	    同一目标同时开两个也不会互相误判（各自独立的连接、独立的事务号）；
//	  - 实战里常见"UDP 53 被 ACL 丢掉但 TCP 53 通"的策略，只测 UDP 会直接漏掉这台 DNS；
//	  - 更重要的是 TCP 53 开放通常意味着这是一台**完整 DNS 服务**而不是 dnsmasq/stub：
//	    Windows 域控（AD DS 集成 DNS）同时监听 53/tcp、88、389、445、3268，
//	    所以"TCP 53 可读 + 能拿到 version"是判定域控的重要旁证；
//	  - TCP 没有 512 字节限制、不截断，AXFR 也只能走 TCP。
//
// 真实风险
//
//	能匿名查询就说明没有 IP/TSIG ACL 限制。加上域控身份，攻击面立刻扩大：
//	域内主机/用户/组枚举（后续 ldap/smb 插件配合）、SRV 记录暴露所有域控与站点、
//	_kerberos/_ldap 记录直接指路；DNS 管理接口若也暴露，改记录即可做域内劫持。
//
// 判定方法
//
//	TCP DNS 在报文前加 2 字节长度前缀（网络序），其余报文格式与 UDP 完全一致。
//	这里发同样的 CHAOS TXT `version.bind` 查询，收到解析得出的应答即报"DNS over TCP 可用"，
//	能读到 TXT 就顺带把版本带出来；REFUSED 也算"服务在但拒绝 CHAOS"。
//
// 局限
//
//   - 只做一次查询，不做 AXFR（同样需要真实域名，理由见 dns.go 注释）。
//   - version.bind 被隐藏时只能报"TCP 53 可用"，拿不到版本号。
//   - 只看 53/tcp；DoT(853)/DoH(443) 不在本插件范围。
type dnstcpPlugin struct{}

const (
	dnsTCPTypeTXT uint16 = 16
	dnsTCPClassCH uint16 = 3
	dnsTCPTxID    uint16 = 0x4C55 // "LU"：TCP 侧独立事务号，避免与 UDP 侧结果混淆
)

var (
	errDNSTCPShort = errors.New("dnstcp: 报文长度不足")
	errDNSTCPLen   = errors.New("dnstcp: 长度前缀非法")
)

func (dnstcpPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "dnstcp",
		Aliases:       []string{"dns-tcp"},
		Kind:          plugin.KindDiscovery,
		Description:   "DNS over TCP 可用性探测 + 版本获取（TCP 53，域控旁证）",
		Ports:         []int{53},
		DefaultInfo:   true,
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"dns", "tcp", "recon", "ad"},
	}
}

func (dnstcpPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	c.Log.Debug("[DNSTCP] %s TCP 53 开放，尝试 version.bind 查询", c.Target.Addr())

	conn, err := dial(c)
	if err != nil {
		c.Miss("[DNSTCP] %s 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer conn.Close()

	query, err := dnsTCPBuildQuery("version.bind", dnsTCPTypeTXT, dnsTCPClassCH, dnsTCPTxID)
	if err != nil {
		c.Miss("[DNSTCP] %s 构造查询失败: %v", c.Target.Addr(), err)
		return nil
	}

	// 2 字节长度前缀 + 查询报文
	frame := make([]byte, 0, 2+len(query))
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	if err := writeWithDeadline(conn, frame, c.Timeout()); err != nil {
		c.Miss("[DNSTCP] %s 发送查询失败: %v", c.Target.Addr(), err)
		return nil
	}

	raw, err := dnsTCPReadMessage(conn, c.Timeout())
	if err != nil {
		c.Miss("[DNSTCP] %s TCP 53 端口开放但无 DNS 应答（可能只允许特定源/非 DNS 服务）: %v",
			c.Target.Addr(), err)
		return nil
	}
	resp, err := dnsTCPParseResponse(raw, dnsTCPTxID)
	if err != nil {
		c.Miss("[DNSTCP] %s 应答解析失败（可能不是 DNS）: %v", c.Target.Addr(), err)
		return nil
	}

	version := strings.Join(resp.txt, " ")
	data := map[string]any{
		"port":         53,
		"via":          "tcp",
		"rcode":        resp.rcode,
		"answer_count": resp.answerCount,
	}
	detail := fmt.Sprintf("%s TCP 53 返回了合法的 DNS 应答（rcode=%d）；"+
		"UDP 53 被过滤时仍可用此通道查询，TCP 53 开放常见于域控/完整 DNS 服务", c.Target.Addr(), resp.rcode)
	if version != "" {
		data["version"] = version
		detail += fmt.Sprintf("；version.bind = %s", version)
	}
	c.Success("DNS over TCP 可用", detail, data)
	return nil
}

// dnsTCPReadMessage 读 2 字节长度前缀 + 报文（TCP 是流，必须读满）
func dnsTCPReadMessage(conn net.Conn, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetReadDeadline(deadline(timeout))
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(head))
	if n < 12 || n > 65535 { // 12 = DNS 固定头，小于它不可能是报文
		return nil, fmt.Errorf("%w: %d", errDNSTCPLen, n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

// dnsTCPBuildQuery 构造查询（与 UDP 报文格式完全相同，不含长度前缀）
func dnsTCPBuildQuery(name string, qtype, qclass uint16, id uint16) ([]byte, error) {
	qname, err := dnsTCPEncodeName(name)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, 12+len(qname)+4)
	msg = binary.BigEndian.AppendUint16(msg, id)     // ID
	msg = binary.BigEndian.AppendUint16(msg, 0x0100) // FLAGS：RD=1
	msg = binary.BigEndian.AppendUint16(msg, 1)      // QDCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)      // ANCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)      // NSCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)      // ARCOUNT
	msg = append(msg, qname...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, qclass)
	return msg, nil
}

// dnsTCPEncodeName 字符串 → length-prefixed labels + 根标签
func dnsTCPEncodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, fmt.Errorf("%w: 空域名", errDNSTCPShort)
	}
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("dnstcp: 非法标签 %q", label)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0x00), nil
}

// dnsTCPResponse 应答摘要
type dnsTCPResponse struct {
	flags       uint16
	rcode       int
	answerCount int
	txt         []string
}

// dnsTCPParseResponse 解析 header + question + answer，提取 TXT
func dnsTCPParseResponse(msg []byte, id uint16) (dnsTCPResponse, error) {
	var out dnsTCPResponse
	if len(msg) < 12 {
		return out, errDNSTCPShort
	}
	if got := binary.BigEndian.Uint16(msg[0:2]); got != id {
		return out, fmt.Errorf("dnstcp: 事务号不符（期望 %#04x 实际 %#04x）", id, got)
	}
	out.flags = binary.BigEndian.Uint16(msg[2:4])
	out.rcode = int(out.flags & 0x000F)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	out.answerCount = an

	off := 12
	for i := 0; i < qd; i++ {
		next, err := dnsTCPSkipName(msg, off)
		if err != nil {
			return out, err
		}
		off = next + 4 // QTYPE + QCLASS
		if off > len(msg) {
			return out, errDNSTCPShort
		}
	}
	for i := 0; i < an; i++ {
		next, err := dnsTCPSkipName(msg, off)
		if err != nil {
			break
		}
		off = next
		if off+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		rdata := off + 10
		if rdata+rdlen > len(msg) {
			break
		}
		if rtype == dnsTCPTypeTXT {
			out.txt = append(out.txt, dnsTCPDecodeTXT(msg[rdata:rdata+rdlen])...)
		}
		off = rdata + rdlen
	}
	return out, nil
}

// dnsTCPSkipName 跳过域名（支持 0xC0 压缩指针）
func dnsTCPSkipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errDNSTCPShort
		}
		b := msg[off]
		switch {
		case b == 0x00:
			return off + 1, nil
		case b&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, errDNSTCPShort
			}
			return off + 2, nil
		case b&0xC0 != 0:
			return 0, fmt.Errorf("dnstcp: 非法 label 类型 0x%02X", b&0xC0)
		default:
			off += 1 + int(b)
		}
	}
}

// dnsTCPDecodeTXT TXT RDATA：多个「长度前缀 + 字节」串
func dnsTCPDecodeTXT(rd []byte) []string {
	var out []string
	for len(rd) > 0 {
		n := int(rd[0])
		if 1+n > len(rd) {
			break
		}
		out = append(out, string(rd[1:1+n]))
		rd = rd[1+n:]
	}
	return out
}

func init() { plugin.Register(dnstcpPlugin{}) }
