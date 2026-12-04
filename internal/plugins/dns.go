package plugins

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"Lscan/internal/plugin"
)

// dnsPlugin DNS 版本探测与开放递归检测（UDP 53）。
//
// 为什么要这个插件
//
//	每个内网都有 DNS。它是最容易被忽略、信息量却很大的一类目标：
//	  - CHAOS TXT `version.bind` 会直接吐出 BIND/dnsmasq 的版本号（BIND 9.11.x 这种），
//	    版本号对应公开 CVE，是快速定位"有没有 N 年前的老洞"的捷径；
//	  - 开放递归（RA=1 且对外可查）会被拿去做 DNS 放大攻击，出网一条 60 字节的查询能
//	    放大成几百字节打到受害者，源头却是这台内网服务器；
//	  - 内网 DNS 往往同时是域控（见 dnstcp.go），或者管理员图省事把它设成了转发器。
//
// 真实风险
//
//	version.bind 泄露版本 → 攻击者不用爆破就知道该打哪个 CVE；
//	开放递归 → 服务器替攻击者打工（放大反射 + 缓存投毒面），且日志里全是受害者地址；
//	两者叠加意味着这台机器既是情报源又是攻击跳板。
//
// 判定方法
//
//  1. 手工构造 CHAOS 类 TXT 查询 `version.bind`（class CH=3, type TXT=16），
//     从应答的 TXT 记录里取版本串。名字必须按 label 编码（07 "version" 04 "bind" 00），
//     这里用 dnsEncodeName 由字符串生成，不硬编码 hex。
//  2. 再对 www.example.com 做一次 A 查询（带 RD）：RA 位为 1 且 ANSWER 非空 → 开放递归。
//     若返回 REFUSED(5) 或空 ANSWER，说明只对自己域负责，不算开放。
//
// 为什么不做 AXFR 区域传送
//
//	AXFR 需要一个**真实存在的域名**（zone 名），而扫描器只拿到 IP。猜 example.com/
//	internal.local 这类名字没有意义（答错就是 NXDOMAIN，白费一次请求），
//	从 IP 反解出的 in-addr.arpa 名也基本不会配 AXFR。AXFR 属于"知道域名之后"的
//	二次利用动作，交给专门的模块在拿到域信息后做，本插件只做上面两项不猜的检测。
//
// 局限
//
//   - 管理员配置 `version none;` 时 TXT 为空，只能报"服务在、版本已隐藏"。
//   - 部分 DNS 直接丢弃 version.bind（不回 REFUSED 而是超时），此时只做递归判定。
//   - 开放递归判定用的是 www.example.com：目标若被隔离在纯内网（无出网 DNS），
//     会因为没有 ANSWER 而判成"非开放"，属于假阴性（不是假阳性，方向安全）。
type dnsPlugin struct{}

const (
	dnsTypeA        uint16 = 1      // A 记录
	dnsTypeTXT      uint16 = 16     // TXT 记录（version.bind 用）
	dnsClassIN      uint16 = 1      // Internet
	dnsClassCH      uint16 = 3      // CHAOS（version.bind / hostname.bind 用）
	dnsFlagRD       uint16 = 0x0100 // 期望递归
	dnsFlagRA       uint16 = 0x0080 // 服务端可递归
	dnsFlagTC       uint16 = 0x0200 // 截断
	dnsRcodeRefused        = 5
	dnsTxIDVersion  uint16 = 0x4C53 // "LS"：version.bind 查询的事务号
	dnsTxIDRecurse  uint16 = 0x4C54 // 开放递归查询的事务号（与上面区分）
)

var (
	errDNSShort   = errors.New("dns: 报文长度不足")
	errDNSName    = errors.New("dns: 名字编码非法")
	errDNSID      = errors.New("dns: 事务号不匹配")
	errDNSNoReply = errors.New("dns: 无应答")
)

// dnsResponse 解析后的应答摘要
type dnsResponse struct {
	flags   uint16
	qdCount int
	anCount int
	rcode   int
	txt     []string
	answers []string
}

// recursionAvailable 服务端是否声明可递归
func (r dnsResponse) recursionAvailable() bool { return r.flags&dnsFlagRA != 0 }

func (dnsPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "dns",
		Kind:          plugin.KindDiscovery,
		Description:   "DNS 版本探测与开放递归检测（UDP 53）",
		UDPPorts:      []int{53},
		DefaultInfo:   true,
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"dns", "udp", "recon"},
	}
}

func (dnsPlugin) Run(c *plugin.Context) error {
	port := c.Target.Port
	if port == 0 {
		port = 53
	}
	addr := net.JoinHostPort(c.Target.Host, fmt.Sprintf("%d", port))

	conn, err := c.Dialer.DialUDPCtx(c.Ctx, addr, c.Timeout())
	if err != nil {
		c.Miss("[DNS] %s UDP 拨号失败: %v", addr, err)
		return nil
	}
	defer conn.Close()

	// 1) version.bind（CHAOS TXT）：拿版本
	version, gotVersion := dnsProbeVersion(c, conn, addr)

	// 2) 开放递归
	rec := dnsProbeRecursion(c, conn, addr)

	if !gotVersion && rec == nil {
		c.Miss("[DNS] %s 无有效应答（非 DNS / 仅 TCP / 被 ACL 丢弃）", addr)
		return nil
	}

	if gotVersion {
		if version == "" {
			c.Success("DNS 服务存在（版本已隐藏）",
				fmt.Sprintf("%s 应答 version.bind 但 TXT 为空（管理员配置了 hide version）", addr),
				map[string]any{"port": port, "version": "", "version_hidden": true})
		} else {
			c.Success("DNS 服务版本",
				fmt.Sprintf("%s 版本: %s", addr, version),
				map[string]any{"port": port, "version": version, "version_hidden": false})
		}
	}

	if rec != nil {
		c.Vuln(plugin.SeverityMedium, "DNS 开放递归",
			fmt.Sprintf("%s 对外提供递归解析（RA=1 且返回了外部域名的 A 记录）；"+
				"可被用于 DNS 放大反射攻击，攻击流量会以该服务器为源", addr),
			map[string]any{
				"port":         port,
				"ra":           true,
				"answer_count": rec.anCount,
				"answers":      rec.answers,
			})
	}
	return nil
}

// dnsProbeVersion 查 CHAOS TXT version.bind，返回版本串与"是否收到应答"
func dnsProbeVersion(c *plugin.Context, conn net.Conn, addr string) (string, bool) {
	query, err := dnsBuildQuery("version.bind", dnsTypeTXT, dnsClassCH, dnsTxIDVersion, false)
	if err != nil {
		c.Miss("[DNS] %s 构造 version.bind 查询失败: %v", addr, err)
		return "", false
	}
	if err := writeWithDeadline(conn, query, c.Timeout()); err != nil {
		c.Miss("[DNS] %s 发送 version.bind 查询失败: %v", addr, err)
		return "", false
	}
	raw, err := dnsReadDatagram(conn, c.Timeout())
	if err != nil {
		c.Miss("[DNS] %s version.bind 无应答: %v", addr, err)
		return "", false
	}
	resp, err := dnsParseResponse(raw, dnsTxIDVersion)
	if err != nil {
		c.Miss("[DNS] %s version.bind 应答解析失败: %v", addr, err)
		return "", false
	}
	if resp.rcode == dnsRcodeRefused {
		c.Log.Debug("[DNS] %s 拒绝 CHAOS 查询（REFUSED），版本不可读", addr)
		return "", false
	}
	c.Log.Debug("[DNS] %s version.bind 应答 rcode=%d TXT=%v", addr, resp.rcode, resp.txt)
	// 收到 TXT 记录即算"有应答"；内容可能为空串（hide version）
	return strings.Join(resp.txt, " "), len(resp.txt) > 0 || resp.anCount > 0
}

// dnsProbeRecursion 测开放递归：返回 nil 表示不开放
func dnsProbeRecursion(c *plugin.Context, conn net.Conn, addr string) *dnsResponse {
	const probeName = "www.example.com" // 公网稳定存在的域名，用于验证是否替我们解析
	query, err := dnsBuildQuery(probeName, dnsTypeA, dnsClassIN, dnsTxIDRecurse, true)
	if err != nil {
		c.Miss("[DNS] %s 构造递归探测查询失败: %v", addr, err)
		return nil
	}
	if err := writeWithDeadline(conn, query, c.Timeout()); err != nil {
		c.Miss("[DNS] %s 发送递归探测查询失败: %v", addr, err)
		return nil
	}
	raw, err := dnsReadDatagram(conn, c.Timeout())
	if err != nil {
		c.Miss("[DNS] %s 递归探测无应答: %v", addr, err)
		return nil
	}
	resp, err := dnsParseResponse(raw, dnsTxIDRecurse)
	if err != nil {
		c.Miss("[DNS] %s 递归探测应答解析失败: %v", addr, err)
		return nil
	}
	if resp.flags&dnsFlagTC != 0 {
		c.Log.Debug("[DNS] %s 应答被截断（TC=1），换 TCP 才能拿全（见 dnstcp 插件）", addr)
	}
	if !resp.recursionAvailable() {
		c.Log.Debug("[DNS] %s RA=0，不提供递归", addr)
		return nil
	}
	if resp.anCount == 0 || len(resp.answers) == 0 {
		c.Log.Debug("[DNS] %s RA=1 但未返回 %s 的 A 记录（rcode=%d），不算开放递归",
			addr, probeName, resp.rcode)
		return nil
	}
	return &resp
}

// dnsReadDatagram 读一个 UDP 应答（带超时）
func dnsReadDatagram(conn net.Conn, timeout time.Duration) ([]byte, error) {
	pkt, err := readSome(conn, 2048, timeout)
	if err != nil && len(pkt) == 0 {
		return nil, errDNSNoReply
	}
	return pkt, nil
}

// dnsBuildQuery 手工构造 DNS 查询报文：header(12) + QNAME + QTYPE + QCLASS
func dnsBuildQuery(name string, qtype, qclass uint16, id uint16, recursionDesired bool) ([]byte, error) {
	qname, err := dnsEncodeName(name)
	if err != nil {
		return nil, err
	}
	var flags uint16
	if recursionDesired {
		flags |= dnsFlagRD
	}
	msg := make([]byte, 0, 12+len(qname)+4)
	msg = binary.BigEndian.AppendUint16(msg, id)    // ID
	msg = binary.BigEndian.AppendUint16(msg, flags) // QR/Opcode/AA/TC/RD/RA/Z/RCODE
	msg = binary.BigEndian.AppendUint16(msg, 1)     // QDCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)     // ANCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)     // NSCOUNT
	msg = binary.BigEndian.AppendUint16(msg, 0)     // ARCOUNT
	msg = append(msg, qname...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, qclass)
	return msg, nil
}

// dnsEncodeName 把 "version.bind" 编码成 07 version 04 bind 00 形式的 label 序列
func dnsEncodeName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, fmt.Errorf("%w: 空域名", errDNSName)
	}
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return nil, fmt.Errorf("%w: %q 含空标签", errDNSName, name)
		}
		if len(label) > 63 { // 单 label 上限 63 字节
			return nil, fmt.Errorf("%w: 标签过长 %q", errDNSName, label)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0x00), nil // 根标签
}

// dnsSkipName 跳过一个（可能带压缩指针的）域名，返回下一个字段的偏移。
// 压缩指针 0xC0 表示"名字在别处"，这里只需跳过 2 字节，不做解引用。
func dnsSkipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errDNSShort
		}
		b := msg[off]
		switch {
		case b == 0x00: // 根标签，名字结束
			return off + 1, nil
		case b&0xC0 == 0xC0: // 压缩指针（2 字节）
			if off+2 > len(msg) {
				return 0, errDNSShort
			}
			return off + 2, nil
		case b&0xC0 != 0: // 0x40/0x80 是保留的 label 类型
			return 0, fmt.Errorf("%w: label 类型 0x%02X", errDNSName, b&0xC0)
		default:
			// 普通 label：1 字节长度 + 内容
			off += 1 + int(b)
		}
	}
}

// dnsParseResponse 解析 header + question + answer 区，提取 TXT 与 A 记录
func dnsParseResponse(msg []byte, id uint16) (dnsResponse, error) {
	var out dnsResponse
	if len(msg) < 12 {
		return out, errDNSShort
	}
	if got := binary.BigEndian.Uint16(msg[0:2]); got != id {
		// 事务号不符：可能是迟到的旧应答或伪造包，直接丢弃
		return out, fmt.Errorf("%w: 期望 %#04x 实际 %#04x", errDNSID, id, got)
	}
	out.flags = binary.BigEndian.Uint16(msg[2:4])
	out.qdCount = int(binary.BigEndian.Uint16(msg[4:6]))
	out.anCount = int(binary.BigEndian.Uint16(msg[6:8]))
	out.rcode = int(out.flags & 0x000F)

	off := 12
	for i := 0; i < out.qdCount; i++ {
		next, err := dnsSkipName(msg, off)
		if err != nil {
			return out, err
		}
		off = next + 4 // QTYPE(2) + QCLASS(2)
		if off > len(msg) {
			return out, errDNSShort
		}
	}

	for i := 0; i < out.anCount; i++ {
		next, err := dnsSkipName(msg, off)
		if err != nil {
			break
		}
		off = next
		// TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) RDATA
		if off+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		rdata := off + 10
		if rdata+rdlen > len(msg) {
			break
		}
		rd := msg[rdata : rdata+rdlen]
		switch rtype {
		case dnsTypeTXT:
			out.txt = append(out.txt, dnsDecodeTXT(rd)...)
		case dnsTypeA:
			if rdlen == 4 {
				out.answers = append(out.answers, net.IP(rd).String())
			}
		}
		off = rdata + rdlen
	}
	return out, nil
}

// dnsDecodeTXT TXT 的 RDATA 是一串「长度前缀 + 字节」，逐段解出
func dnsDecodeTXT(rd []byte) []string {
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

func init() { plugin.Register(dnsPlugin{}) }
