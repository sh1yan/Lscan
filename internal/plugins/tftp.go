package plugins

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"Lscan/internal/plugin"
)

// tftpPlugin TFTP 未授权文件读取（UDP 69）。
//
// 为什么要这个插件
//
//	TFTP 是"网络设备的配置搬运工"：思科/华为/锐捷交换机与路由器备份配置、
//	IP 电话/PBX 下发 provisioning 文件、瘦客户端引导、固件升级都读它。
//	协议本身（RFC 1350）**没有任何认证字段**——连"用户密码"这个概念都不存在，
//	访问控制完全靠服务器端的路径与白名单（而 tftpd 一类的裸实现默认对任何源开放）。
//
// 真实风险
//
//  1. 网络设备把 config.text / startup-config 落在 TFTP 根目录是极常见的运维习惯。
//     这类文件里是明文（或 type 7 弱混淆）的 enable secret、SNMP 团体名、
//     TACACS/RADIUS shared secret、VPN pre-shared key、接口地址规划。
//  2. 拿到 enable 密码 = 直接接管交换/路由设备 → 改 VLAN、改路由、镜像流量；
//     拿到 SNMP 团体名 = 前面 snmp 插件的成果直接翻倍（可写团体名还能改配置）。
//  3. 某些 PBX/固件服务器上还能读到含默认口令的 provisioning 模板，
//     进而批量控制话机。
//
// 判定方法
//
//	发 RRQ（opcode 1）+ filename + 0x00 + "octet" + 0x00：
//	  收到 opcode 3（DATA）→ 文件存在且**可读** → 未授权文件读取（Medium）；
//	  收到 opcode 5（ERROR）→ 文件不存在或拒绝（码 1 = 文件未找到，2 = 访问冲突），正常情况不报。
//
// 只读、不写、不覆盖
//
//	本插件只发 RRQ（读请求）。WRQ（opcode 2）能往服务器写文件，等价于远程投毒/落马，
//	但一来写入会覆盖现场配置（可能直接让设备下次重启失败），二来"能读"已经足以证明
//	未授权访问，所以不实现写请求。
//
// 实现要点：为什么用未 connect 的 socket（而不是直接 conn.Read）
//
//	TFTP 服务端不会从 69 回包，而是**换一个临时端口（新 TID）**回 DATA。
//	如果用 net.Dial 出来的"已连接"UDP socket，内核只会把源地址==69 的包交给应用，
//	数据包会被静默丢弃 → 对真实 tftpd-hpa/atftpd 全部假阴性。
//	因此直连场景用 net.ListenUDP 建一个未连接的本地 socket（SendTo/RecvFrom 收任意源）。
//	配置了 socks5 时只能退回拨号器的已连接 socket（UDP ASSOCIATE 语义如此），
//	此时对"换端口回包"的服务器依赖代理转发，属于已知限制。
//
// 局限
//
//   - 只试 4 个最常见文件名；其他命名（按设备名/日期归档的备份）不猜。
//   - 只取第一个 DATA 块（最多 512 字节左右），不 ACK、不续传：
//     目的是"证明可读"，不是把配置整份拖回来。
//   - 服务器若开了路径白名单/只允许特定源 IP，会返回 ERROR 或不回包，此时不报。
type tftpPlugin struct{}

const (
	tftpOpRRQ      uint16 = 1       // 读请求
	tftpOpWRQ      uint16 = 2       // 写请求（本插件不发，仅注释说明）
	tftpOpDATA     uint16 = 3       // 数据块
	tftpOpERROR    uint16 = 5       // 错误应答
	tftpModeOctet         = "octet" // 二进制模式（netascii 会做换行转换，配置文本文档用 octet 更准）
	tftpPreviewLen        = 200     // data 里保留的可打印预览长度
)

// tftpCandidateFiles 常见配置文件（思科/通用网络设备的备份命名）
var tftpCandidateFiles = []string{
	"config.text",
	"startup-config",
	"router-config",
	"running-config",
}

var errTFTPShort = errors.New("tftp: 应答长度不足")

// tftpReply 解析后的应答
type tftpReply struct {
	opcode  uint16
	data    []byte // opcode==DATA 时的首块内容（已去掉 opcode+block 4 字节）
	errCode int    // opcode==ERROR 时的错误码
	errMsg  string // opcode==ERROR 时的错误文本
	peer    string // 实际回包的地址（服务端 TID）
}

func (tftpPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "tftp",
		Kind:          plugin.KindVuln,
		Description:   "TFTP 未授权文件读取（网络设备配置泄露）",
		UDPPorts:      []int{69},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"tftp", "udp", "unauth", "network-device"},
	}
}

func (tftpPlugin) Run(c *plugin.Context) error {
	port := c.Target.Port
	if port == 0 {
		port = 69
	}
	addr := net.JoinHostPort(c.Target.Host, fmt.Sprintf("%d", port))

	for _, name := range tftpCandidateFiles {
		if c.Ctx.Err() != nil {
			return nil
		}
		rep, err := tftpExchange(c, addr, name, c.Timeout())
		if err != nil {
			c.Miss("[TFTP] %s 读取 %s 无有效应答: %v", addr, name, err)
			continue
		}
		switch rep.opcode {
		case tftpOpDATA:
			preview := tftpPrintable(rep.data, tftpPreviewLen)
			c.Vuln(plugin.SeverityMedium, "TFTP 未授权文件读取",
				fmt.Sprintf("%s 无需认证即可读取 %s（首块 %d 字节）；"+
					"网络设备配置里通常含 enable 密码、SNMP 团体名、RADIUS/TACACS 共享密钥，"+
					"可直接用于接管交换/路由设备",
					addr, name, len(rep.data)),
				map[string]any{
					"port":     port,
					"filename": name,
					"size":     len(rep.data),
					"preview":  preview,
					"peer":     rep.peer,
				})
			return nil // 命中一个就够，不再逐文件拖取
		case tftpOpERROR:
			// 文件不存在/拒绝访问都是常态，不算漏洞
			c.Miss("[TFTP] %s %s 不可读（错误码 %d: %s）", addr, name, rep.errCode, rep.errMsg)
		default:
			c.Miss("[TFTP] %s %s 应答 opcode=%d 非预期", addr, name, rep.opcode)
		}
	}
	return nil
}

// tftpBuildRRQ 构造读请求：opcode(2, BE=1) + filename + 0x00 + mode + 0x00
func tftpBuildRRQ(filename string) []byte {
	out := make([]byte, 0, 4+len(filename)+len(tftpModeOctet)+2)
	out = binary.BigEndian.AppendUint16(out, tftpOpRRQ) // opcode = 1（RRQ）
	out = append(out, filename...)
	out = append(out, 0x00) // filename 以 NUL 结尾
	out = append(out, tftpModeOctet...)
	out = append(out, 0x00) // mode 以 NUL 结尾
	return out
}

// tftpExchange 发一个 RRQ 并取回第一个应答
func tftpExchange(c *plugin.Context, addr, filename string, timeout time.Duration) (tftpReply, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	req := tftpBuildRRQ(filename)

	// 走 socks5 时只能用已连接 socket（限制见文件头注释）
	if c.Dialer.UsingSocks() {
		conn, err := c.Dialer.DialUDPCtx(c.Ctx, addr, timeout)
		if err != nil {
			return tftpReply{}, err
		}
		defer conn.Close()
		if err := writeWithDeadline(conn, req, timeout); err != nil {
			return tftpReply{}, err
		}
		pkt, err := readSome(conn, 1500, timeout)
		if err != nil && len(pkt) == 0 {
			return tftpReply{}, err
		}
		return tftpParseReply(pkt, addr)
	}

	// 直连：未连接的本地 socket，才能收到服务端从新 TID 发来的 DATA
	if err := c.Dialer.Limiter().Wait(c.Ctx); err != nil {
		return tftpReply{}, err
	}
	target, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return tftpReply{}, err
	}
	local, err := net.ListenUDP("udp", tftpLocalAddr(c))
	if err != nil {
		return tftpReply{}, err
	}
	defer local.Close()

	_ = local.SetDeadline(deadline(timeout))
	if _, err := local.WriteToUDP(req, target); err != nil {
		return tftpReply{}, err
	}
	buf := make([]byte, 1500)
	n, from, err := local.ReadFromUDP(buf)
	if err != nil {
		return tftpReply{}, err
	}
	peer := addr
	if from != nil {
		peer = from.String()
	}
	return tftpParseReply(buf[:n], peer)
}

// tftpParseReply 解析应答：DATA 取块内容，ERROR 取错误码与文本
func tftpParseReply(pkt []byte, peer string) (tftpReply, error) {
	if len(pkt) < 4 {
		return tftpReply{}, errTFTPShort
	}
	rep := tftpReply{opcode: binary.BigEndian.Uint16(pkt[0:2]), peer: peer}
	switch rep.opcode {
	case tftpOpDATA:
		// opcode(2) + block number(2) + payload
		rep.data = pkt[4:]
	case tftpOpERROR:
		rep.errCode = int(binary.BigEndian.Uint16(pkt[2:4]))
		msg := pkt[4:]
		if i := bytes.IndexByte(msg, 0x00); i >= 0 {
			msg = msg[:i]
		}
		rep.errMsg = string(msg)
	}
	return rep, nil
}

// tftpLocalAddr 绑定出口 IP（-iface），保证请求从正确网卡出去
func tftpLocalAddr(c *plugin.Context) *net.UDPAddr {
	if iface := c.Dialer.Iface(); iface != "" {
		if ip := net.ParseIP(iface); ip != nil {
			return &net.UDPAddr{IP: ip}
		}
	}
	return nil
}

// tftpPrintable 把二进制内容转成可打印预览：保留可见字符与常用空白，其余替换成 '.'
func tftpPrintable(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	out := make([]byte, 0, len(b))
	for _, ch := range b {
		switch {
		case ch == '\n' || ch == '\r' || ch == '\t':
			out = append(out, ch)
		case ch >= 0x20 && ch <= 0x7E:
			out = append(out, ch)
		default:
			out = append(out, '.')
		}
	}
	return string(out)
}

func init() { plugin.Register(tftpPlugin{}) }
