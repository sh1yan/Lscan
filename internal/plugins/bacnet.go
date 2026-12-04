package plugins

import (
	"encoding/binary"
	"fmt"
	"net"

	"Lscan/internal/plugin"
)

// bacnetPlugin BACnet/IP（UDP 47808）设备识别。
//
// 为什么要这个插件
//
//	BACnet 是楼宇自控（BMS/BAS）的事实标准：暖通空调（HVAC）、门禁、照明、消防联动、
//	电梯监控、冷热源群控都在这条总线上。它跑在 UDP 47808 上，用一层 4 字节的 BVLC 把
//	NPDU/APDU 包起来走 IP，本质是"把串行总线搬到了以太网"，所以网络上一台设备能被
//	全网段直接访问到——不存在传统工控那种"要接到串口才有权限"的门槛。
//
// 真实风险
//
//  1. Who-Is/I-Am 完全无认证：任何人往 47808 打一条 Who-Is，全场设备都会主动报出
//     自己的设备实例号、厂商 ID、对象列表。
//  2. 读写属性（ReadProperty / WriteProperty）同样无认证。能读 → 拿到冷机出水温度、
//     楼层送风设定、门禁点状态；能写 → 改温度设定、开门（门禁点直接是 Binary Output）、
//     关照明回路。物理后果直指办公环境与人员通行。
//  3. 很多设备把 BACnet 直接暴露到办公网（不给 VLAN 隔离），渗透路径是"办公网 →
//     BACnet → 楼控网"，属于典型的横向跳板。
//
// 为什么本插件只做 Who-Is，不做 WriteProperty / DeviceControl
//
//	楼控设备连着真实执行机构。哪怕"测试写一个无关点"也可能落到照明/风机/门锁回路上，
//	现场无人值守时无法回滚。扫描器只做最轻的 Who-Is 广播（设备侧的只读应答），
//	只用于"确认这里有一台 BACnet 设备"，不做对象遍历、不做属性读写。
//
// 判定方法
//
//	收发一条 BVLC-Original-Broadcast-NPDU 包裹的 Who-Is 无确认请求，只要收到以
//	0x81 0x0A（或单播回包 0x81 0x0B / 转发 0x81 0x0C）开头的应答，就说明有 BACnet 设备。
//	若应答 APDU 是 I-Am（0x10 0x00），进一步解出设备实例号：object identifier 4 字节，
//	高 10 bit 是对象类型（8 = Device），低 22 bit 是实例号。
//
// 报文构造说明（与常见网上样例的差异）
//
//	标准 Who-Is 总长 8 字节：
//	  81 0A           BVLC 类型 0x81（BACnet/IP）+ 功能 0x0A（Original-Broadcast-NPDU）
//	  00 08           BVLC 长度 = 整包字节数（含这 4 字节）
//	  01 04           NPDU：版本 1 + 控制位 0x04（期望应答）
//	  10 08           APDU：0x10 Unconfirmed-Request + 服务 0x08 Who-Is
//	长度域必须等于真实总长，否则设备会整包丢弃（这是最常被写错的字段）。
//	网上流传的 12 字节样例（81 0a 00 0c 00 01 04 01 04 10 08 00）在 NPDU 前后多塞了
//	00 01 04 三个字节，不符合 BVLL/NPDU/APDU 布局，真机多半不认，所以这里不照抄。
//
// 局限
//
//   - 只发一条 Who-Is（不做 I-Am 广播、不做 ReadProperty 探测对象树），
//     设备若配置了 BBMD 白名单或关闭了 Who-Is 应答就发现不了。
//   - Who-Is 语义是广播。这里把它单播给目标 IP：绝大多数设备照常应答，
//     但也有严格实现只接受广播目的地址，此时会漏报。
//   - 只解第一个 I-Am 的设备实例号；同一 IP 后面挂多台设备（网关场景）时只报一个。
type bacnetPlugin struct{}

const (
	bacnetBVLCType        byte   = 0x81 // BVLC 类型：BACnet/IP
	bacnetBVLCBroadcast   byte   = 0x0A // 功能：Original-Broadcast-NPDU（Who-Is 用这个）
	bacnetBVLCUnicast     byte   = 0x0B // 功能：Original-Unicast-NPDU（部分设备单播回包用）
	bacnetBVLCForward     byte   = 0x0C // 功能：Forwarded-NPDU（经 BBMD 转发）
	bacnetNPDUVersion     byte   = 0x01 // NPDU 版本恒为 1
	bacnetNPDUExpectReply byte   = 0x04 // 控制位：期望应答
	bacnetAPDUUnconfirmed byte   = 0x10 // APDU 类型：Unconfirmed-Request
	bacnetServiceWhoIs    byte   = 0x08 // 服务：Who-Is
	bacnetServiceIAm      byte   = 0x00 // 服务：I-Am
	bacnetObjTypeDevice   uint32 = 8    // 对象类型 8 = Device
)

func (bacnetPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "bacnet",
		Kind:          plugin.KindDiscovery,
		Description:   "BACnet/IP 设备识别（楼宇自控，UDP 47808）",
		UDPPorts:      []int{47808},
		DefaultInfo:   true,
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"ics", "scada", "building", "udp"},
	}
}

func (bacnetPlugin) Run(c *plugin.Context) error {
	port := c.Target.Port
	if port == 0 {
		port = 47808
	}
	addr := net.JoinHostPort(c.Target.Host, fmt.Sprintf("%d", port))

	conn, err := c.Dialer.DialUDPCtx(c.Ctx, addr, c.Timeout())
	if err != nil {
		c.Miss("[BACNET] %s UDP 拨号失败: %v", addr, err)
		return nil
	}
	defer conn.Close()

	req := bacnetBuildWhoIs()
	if err := writeWithDeadline(conn, req, c.Timeout()); err != nil {
		c.Miss("[BACNET] %s 发送 Who-Is 失败: %v", addr, err)
		return nil
	}
	c.Log.Debug("[BACNET] %s 已发送 Who-Is（%d 字节），等待 I-Am", addr, len(req))

	// Who-Is 可能引来多台设备的 I-Am，在一个超时窗口内尽量收全
	instances := make([]uint32, 0, 4)
	responders := 0
	buf := make([]byte, 1500)
	for i := 0; i < 8; i++ {
		_ = conn.SetReadDeadline(deadline(c.Timeout()))
		n, rerr := conn.Read(buf)
		if rerr != nil || n < 4 {
			break
		}
		pkt := buf[:n]
		if pkt[0] != bacnetBVLCType {
			c.Log.Debug("[BACNET] %s 收到非 BACnet 首字节 0x%02X，忽略", addr, pkt[0])
			continue
		}
		switch pkt[1] {
		case bacnetBVLCBroadcast, bacnetBVLCUnicast, bacnetBVLCForward:
		default:
			c.Log.Debug("[BACNET] %s BVLC 功能 0x%02X 非设备应答，忽略", addr, pkt[1])
			continue
		}
		responders++
		if inst, ok := bacnetParseIAm(pkt); ok && !bacnetHasInstance(instances, inst) {
			instances = append(instances, inst)
		}
	}

	if responders == 0 {
		c.Miss("[BACNET] %s 无 Who-Is 应答（可能无设备 / 白名单 / 非 47808）", addr)
		return nil
	}

	data := map[string]any{
		"port":      port,
		"i_am_seen": len(instances) > 0,
	}
	detail := fmt.Sprintf("%s 有 BACnet/IP 设备在线（Who-Is 得到应答）", addr)
	if len(instances) > 0 {
		names := make([]string, 0, len(instances))
		for _, id := range instances {
			names = append(names, fmt.Sprintf("device-%d", id))
		}
		data["device_instance"] = int(instances[0])
		data["device_instances"] = bacnetInstancesToInts(instances)
		detail = fmt.Sprintf("%s BACnet/IP 设备实例号 %v；楼控侧 ReadProperty/WriteProperty 通常同样无认证，"+
			"可读取空调/门禁/照明点位状态，写入会直接作用于现场执行机构（本插件不做写操作）",
			addr, names)
	}
	c.Vuln(plugin.SeverityMedium, "BACnet/IP 设备暴露", detail, data)
	return nil
}

// bacnetBuildWhoIs 构造标准 Who-Is（8 字节），BVLC 长度域按真实总长计算。
func bacnetBuildWhoIs() []byte {
	npdu := []byte{bacnetNPDUVersion, bacnetNPDUExpectReply}  // NPDU：版本 + 控制位
	apdu := []byte{bacnetAPDUUnconfirmed, bacnetServiceWhoIs} // APDU：无确认请求 + Who-Is
	total := 4 + len(npdu) + len(apdu)                        // 4 = BVLC 头（含 2 字节长度域）

	frame := make([]byte, 0, total)
	frame = append(frame, bacnetBVLCType)                       // BVLC: 类型 0x81
	frame = append(frame, bacnetBVLCBroadcast)                  // BVLC: 功能 0x0A
	frame = binary.BigEndian.AppendUint16(frame, uint16(total)) // BVLC: 长度 = 整包字节数
	frame = append(frame, npdu...)
	frame = append(frame, apdu...)
	return frame
}

// bacnetParseIAm 从应答里解出 I-Am 的设备实例号。
// 布局：BVLL(4) + NPDU(2) + APDU(0x10 0x00 + objectID(4) + maxAPDU(1) + seg(1) + vendorID(2))
func bacnetParseIAm(pkt []byte) (uint32, bool) {
	if len(pkt) < 6 {
		return 0, false
	}
	end := len(pkt)
	// BVLC 长度域若可信就按它截断，避免把以太网填充字节当成 APDU
	if decl := int(binary.BigEndian.Uint16(pkt[2:4])); decl >= 6 && decl <= len(pkt) {
		end = decl
	}
	off := 4
	if off+2 > end || pkt[off] != bacnetNPDUVersion {
		return 0, false
	}
	control := pkt[off+1]
	off += 2
	if control&0x20 != 0 { // 网络层报文（Routing-Table 之类），不含 APDU
		return 0, false
	}
	// APDU 至少要有 类型(1) + 服务选择(1) + objectID(4) = 6 字节
	if off+6 > end {
		return 0, false
	}
	if pkt[off]>>4 != bacnetAPDUUnconfirmed>>4 { // 只要 Unconfirmed-Request
		return 0, false
	}
	if pkt[off]&0x0F != bacnetServiceIAm { // 只要 I-Am
		return 0, false
	}
	// APDU 布局：[0] 类型+标志 [1] 服务选择(I-Am=0x00) [2:6] object identifier
	objID := binary.BigEndian.Uint32(pkt[off+2 : off+6])
	if objID>>22 != bacnetObjTypeDevice {
		return 0, false
	}
	return objID & 0x3FFFFF, true // 低 22 bit = 实例号
}

func bacnetHasInstance(list []uint32, v uint32) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func bacnetInstancesToInts(list []uint32) []int {
	out := make([]int, 0, len(list))
	for _, v := range list {
		out = append(out, int(v))
	}
	return out
}

func init() { plugin.Register(bacnetPlugin{}) }
