package plugins

import (
	"encoding/hex"
	"fmt"
	"time"

	"Lscan/internal/plugin"
)

// ipmiPlugin 检测 IPMI 2.0 RAKP 认证信息泄露（CVE-2013-4786）。
//
// 为什么需要这个插件：IPMI 是服务器带外管理（BMC/iDRAC/iLO）的标准协议，
// UDP 623 通常对管理网段全开，很多还直接暴露在公网。IPMI 2.0 的 RAKP 认证流程
// 里，BMC 会在 Message 2 中把"用自己密码派生的 HMAC-SHA1 校验码"连同明文 salt
// 一起发给客户端——这个设计让攻击者不需要任何凭据就能拿到一份可离线爆破的
// 口令哈希。BMC 口令往往是弱口令且无法锁定，一旦破出来就是服务器的完全控制权
// （开关机、挂载 ISO 重装系统、读串口）。这就是它常年排在暴露面风险前列的原因。
//
// 判定关键点：发 RAKP Message 1，只要收到结构合法的 RMCP+ 响应，且载荷里带着
// Message 2 的 key exchange auth code（20 字节 HMAC-SHA1），就能确认存在泄露。
// 本插件只做"发送 + 响应结构判定"，不实现 HMAC 校验——校验需要拿字典里的口令
// 重算，那属于离线爆破阶段的事，扫描阶段算出它没有意义。
//
// 实现说明（降级点）：完整的 RAKP 报文还包含 RMCP+ Open Session 协商（payload
// type 0x12）与后续的 session ID 一致性校验，这里刻意跳过——绝大多数固件对
// 未建会话直接发 RAKP Message 1 同样会回 Message 2，跳过协商可以少两次往返、
// 也不会因为某家固件的会话状态机差异而误判。若解析不出 auth code，只按
// "BMC 响应了 RAKP 请求"上报，并 dump 响应前 64 字节 hex 供人工复核。
type ipmiPlugin struct{}

func (ipmiPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "ipmi",
		Kind:          plugin.KindVuln,
		Description:   "IPMI RAKP 认证信息泄露（CVE-2013-4786）",
		UDPPorts:      []int{623},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"udp", "bmc", "cve-2013-4786", "unauth"},
	}
}

func (ipmiPlugin) Run(c *plugin.Context) error {
	// 623 是纯 UDP：isOpen 探的是 TCP，对 BMC 一定失败，所以这里不做端口预检，
	// 直接以"能否收到合法 RMCP+ 响应"作为存活判定。

	// 协议第一步：Get Channel Authentication Capabilities（NetFn 0x06 / Cmd 0x38）
	// 这是 IPMI 里最轻的"你在不在"探测，请求体是 {channel=0x0e(当前通道), privLevel=0x04}
	if resp, err := ipmiExchange(c, ipmiPacket(0x10, ipmiBuildIPMIMessage(0x06, 0x38, []byte{0x0e, 0x04}))); err == nil {
		if pt, payload, ok := ipmiParseResponse(resp); ok {
			c.Log.Debug("[IPMI] %s 确认 BMC 响应（get channel auth capabilities，payload type 0x%02x，%d 字节）",
				c.Target.Addr(), pt, len(payload))
		} else {
			c.Log.Debug("[IPMI] %s 响应不是合法 RMCP+，丢弃: %q", c.Target.Addr(), truncate(string(resp), 24))
		}
	} else {
		c.Log.Debug("[IPMI] %s get channel auth capabilities 无响应: %v", c.Target.Addr(), err)
	}

	// 协议第二步：RAKP Message 1（NetFn 0x06 / Cmd 0x32）。
	// 两种封装都试一次：A) 作为 IPMI 报文塞进 payload type 0x10 的会话；
	// B) 直接作为 payload type 0x13 的 RAKP 载荷。不同厂商固件对封装宽容度不同，
	// 只发一种会漏掉一部分 BMC。
	var (
		resp    []byte
		payload []byte
		ptype   byte
	)
	for _, pkt := range [][]byte{
		ipmiPacket(0x10, ipmiBuildIPMIMessage(0x06, 0x32, ipmiBuildRAKP1())),
		ipmiPacket(0x13, ipmiBuildRAKP1()),
	} {
		r, err := ipmiExchange(c, pkt)
		if err != nil {
			c.Log.Debug("[IPMI] %s RAKP Message 1 发送失败: %v", c.Target.Addr(), err)
			continue
		}
		pt, pl, ok := ipmiParseResponse(r)
		if !ok {
			continue
		}
		resp, payload, ptype = r, pl, pt
		break
	}
	if resp == nil {
		c.Miss("[IPMI] %s 未响应 RAKP Message 1", c.Target.Addr())
		return nil
	}

	data := map[string]any{
		"cve":          "CVE-2013-4786",
		"payload_type": fmt.Sprintf("0x%02x", ptype),
		"response_len": len(resp),
		"hex":          hex.EncodeToString(ipmiHead(resp, 64)),
	}

	// 协议第三步：判断载荷里是否装着 RAKP Message 2 的 20 字节 key exchange auth code
	body, hasChecksum := ipmiPayloadBody(ptype, payload)
	if salt, ok := ipmiRAKP2AuthCode(body, hasChecksum); ok {
		data["hmac_sha1_salt"] = hex.EncodeToString(salt)
		c.Vuln(plugin.SeverityHigh, "IPMI RAKP 认证信息泄露（CVE-2013-4786）",
			fmt.Sprintf("%s 的 BMC 在 RAKP Message 2 中返回了 HMAC-SHA1 校验码与 salt，可离线爆破 BMC 口令", c.Target.Addr()),
			data)
		return nil
	}

	// 降级分支：只确认"服务响应了 RAKP 请求"。完整 RAKP 解析（含会话 ID 一致性、
	// 20 字节校验码定位）未实现，因此这里不下"已泄露"的结论，但响应本身已经是
	// 强证据，仍需人工用 ipmitool/msf 复核。
	c.Vuln(plugin.SeverityHigh, "IPMI RAKP 认证信息泄露（CVE-2013-4786）",
		fmt.Sprintf("%s 响应了 RAKP Message 1（响应体结构未完全解析，仅确认 BMC 接受未认证的 RAKP 请求，建议人工复核）", c.Target.Addr()),
		data)
	return nil
}

// ipmiExchange 发一个 UDP 报文并读一个响应。
func ipmiExchange(c *plugin.Context, pkt []byte) ([]byte, error) {
	conn, err := c.Dialer.DialUDPCtx(c.Ctx, c.Target.Addr(), c.Timeout())
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := writeWithDeadline(conn, pkt, c.Timeout()); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(c.Timeout()))
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if n > 0 {
		return buf[:n], nil
	}
	return nil, err
}

// ipmiPacket 把载荷包进 RMCP+ 会话头：
//
//	RMCP 头：版本 0x06、保留 0x00、seq 0xff、class 0x07(RMCP+)
//	会话头：authType 0x06(RMCP+)、payloadType、sessionID(4)=0、seq(4)=0
func ipmiPacket(payloadType byte, payload []byte) []byte {
	pkt := make([]byte, 0, 14+len(payload))
	pkt = append(pkt, 0x06, 0x00, 0xff, 0x07)
	pkt = append(pkt, 0x06, payloadType)
	pkt = append(pkt, 0, 0, 0, 0) // 未认证会话 ID 固定 0
	pkt = append(pkt, 0, 0, 0, 0) // 会话序号
	return append(pkt, payload...)
}

// ipmiBuildIPMIMessage 构造 IPMI 报文：
//
//	[rsAddr][netFn/LUN][chk1][rqAddr][rqSeq/LUN][cmd][data...][chk2]
//
// 两处 checksum 都是"使校验段字节和按 256 取模为 0"的补码。
func ipmiBuildIPMIMessage(netFn, cmd byte, data []byte) []byte {
	head := []byte{0x20, netFn << 2} // rsAddr = BMC(0x20)，netFn<<2 | LUN(0)
	pkt := make([]byte, 0, 7+len(data))
	pkt = append(pkt, head...)
	pkt = append(pkt, ipmiChecksum(head))
	pkt = append(pkt, 0x81, 0x04, cmd) // rqAddr = 远程控制端(0x81)，rqSeq=1|LUN 0，命令字
	pkt = append(pkt, data...)
	pkt = append(pkt, ipmiChecksum(pkt[3:])) // 第二校验覆盖 rqAddr..data
	return pkt
}

// ipmiChecksum IPMI 校验字节：补码，使整段和为 0
func ipmiChecksum(b []byte) byte {
	var s byte
	for _, v := range b {
		s += v
	}
	return -s
}

// ipmiBuildRAKP1 构造 RAKP Message 1：
//
//	tag(1) + reserved(3) + managedSessionID(4) + consoleRandom(16) + privLevel(1) + reserved(2)
//
// consoleRandom 的取值不参与判定（BMC 只是把它抄进 Message 2 的回显里），
// 所以用固定序列即可，不需要引入随机源。
func ipmiBuildRAKP1() []byte {
	body := make([]byte, 0, 27)
	body = append(body, 0x00)                   // message tag
	body = append(body, 0x00, 0x00, 0x00)       // reserved
	body = append(body, 0x00, 0x00, 0x00, 0x00) // managed system session ID：未建会话故为 0
	for i := 0; i < 16; i++ {
		body = append(body, byte(0xa5^i))
	}
	body = append(body, 0x04)       // 请求最高权限等级 = Administrator
	body = append(body, 0x00, 0x00) // reserved
	return body
}

// ipmiParseResponse 校验 RMCP 头并返回 payload type 与载荷。
//
// RMCP 头固定 4 字节、RMCP+ 会话头固定 10 字节，因此载荷从偏移 14 开始。
func ipmiParseResponse(resp []byte) (payloadType byte, payload []byte, ok bool) {
	if len(resp) < 14 {
		return 0, nil, false
	}
	if resp[0] != 0x06 || resp[1] != 0x00 || resp[2] != 0xff || resp[3] != 0x07 {
		return 0, nil, false
	}
	authType := resp[4]
	if authType != 0x06 && authType != 0x00 {
		return 0, nil, false
	}
	return resp[5] & 0x3f, resp[14:], true
}

// ipmiPayloadBody 剥掉 IPMI 报文头，返回 RAKP 载荷体。
// 第二个返回值表示尾部是否带 IPMI 校验字节（payload type 0x10 时带，0x13 时不带）。
func ipmiPayloadBody(payloadType byte, payload []byte) ([]byte, bool) {
	// 只在确认是 IPMI 报文时才剥离：[rsAddr][netFn/LUN][chk1][rqAddr][rqSeq/LUN][cmd][data...][chk2]。
	// RAKP Message 2 的 NetFn 是 0x07（请求 0x06 的应答），对应字节是 0x07<<2 = 0x1c；
	// 不带这个特征就说明对端把 RAKP 载荷直接塞进了 0x10 会话（或根本不是 IPMI 报文），
	// 此时盲目剥 6 字节会把 20 字节校验码的位置算错，反而误判成"没有泄露"。
	if payloadType == 0x10 && len(payload) > 7 && payload[1] == 0x1c {
		return payload[6:], true
	}
	return payload, false
}

// ipmiRAKP2AuthCode 从 RAKP Message 2 载荷里取出 key exchange auth code。
//
// Message 2 结构：tag(1) status(1) reserved(2) consoleSessionID(4)
// consoleRandom(16) BMC GUID(16) keyExchangeAuthCode(20) —— 共 60 字节。
// status != 0 表示 BMC 拒绝/出错，此时没有校验码可用。
func ipmiRAKP2AuthCode(body []byte, hasChecksum bool) ([]byte, bool) {
	if len(body) < 60 || body[1] != 0x00 {
		return nil, false
	}
	end := len(body)
	if hasChecksum {
		end-- // 去掉尾部 IPMI 校验字节
	}
	if end-20 < 0 {
		return nil, false
	}
	return body[end-20 : end], true
}

// ipmiHead 取前 n 字节用于 hex dump
func ipmiHead(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

func init() { plugin.Register(ipmiPlugin{}) }
