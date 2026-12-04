package plugins

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"Lscan/internal/plugin"
)

// modbusPlugin Modbus TCP（502）未授权寄存器读取。
//
// 为什么要这个插件
//
//	Modbus 是工控/SCADA 里最普及的协议（PLC、RTU 网关、电表、变频器、机房 UPS、
//	楼宇 DDС 都会开 502）。协议规范里**没有认证层**：谁连上来就能读。厂商后来补的
//	"安全增强"（Schneider 的 Modbus Security、PLC 的 IP 白名单、串口层拨号）默认基本都不开，
//	因为老 HMI / SCADA 组态软件根本不支持。所以内网扫到 502，绝大多数情况下就是裸读。
//
// 真实风险
//
//  1. FC3 能读到保持寄存器，通常映射的是工艺参数：温度、压力、液位、频率给定、
//     产量计数、甚至配方号。攻击者不用控制设备，光靠定时轮询就能推断出产线节拍、
//     哪台泵在运行、什么时候换班——这是"工艺参数泄露"类的生产情报。
//  2. 部分 PLC 用寄存器映射整段 IO 状态（线圈镜像在 FC1/FC2、寄存器里也可能有），
//     读出 40001..40010 这类起始地址经常是设备状态字。
//  3. 更危险的是写：FC5（写单线圈）/FC6（写单寄存器）/FC15/FC16 在同样的无认证通道上。
//     把频率给定改成 50Hz、把阀门线圈置位、把急停位清零，都是几行报文的事。
//
// 为什么本插件只读、不实现 FC5/FC6
//
//	扫描器不该改变工控设备状态。写一个寄存器可能直接导致：
//	  物理设备动作（阀门开合、电机启停）→ 人身伤害；
//	  工艺中断（在制品报废、炉温失控）→ 巨额损失与停产事故；
//	  安全联锁被改写后无人察觉 → 事故责任无法界定。
//	所以这里只发一次只读的 FC3，且只读 10 个寄存器（不遍历地址空间、不扫全部 unit id），
//	把"能不能读"作为暴露证据就够了。写入能力的证明完全没有必要用真实报文完成。
//
// 判定方法
//
//	发 FC3 Read Holding Registers（start=0, quantity=10），看响应 PDU 首字节：
//	  0x03 —— 正常读回，说明未授权可读（High）；
//	  0x83 + 异常码 0x01 —— Illegal Function，端口上确实有 Modbus 服务但不是标准从站
//	                       （常见于串口网桥/网关只做转发），不算未授权读取命中；
//	  0x83 + 其它异常码 —— 服务在，但拒绝该请求（地址非法/从站忙/网关目标不可达）。
//
// 局限
//
//   - 只探 unit id 1。真实现场从站号往往是 1/2/3 或 255，网关后面可能挂多个；
//     本插件不做 unit id 遍历（遍历会成倍放大对 PLC 的请求量）。
//   - 只读起始地址 0、10 个寄存器。地址 0 非法但更高地址合法的设备会返回异常，
//     此时会漏报（这类设备换地址就能读，但插件不猜地址空间）。
//   - 502 上跑的不是 Modbus 时（比如某些厂商私有帧），读到的是垃圾/超时，不会误报。
type modbusPlugin struct{}

// Modbus 报文固定字段。MBAP 头 7 字节：事务号(2) + 协议号(2，恒 0) + 长度(2) + 单元号(1)。
const (
	modbusTxID       uint16 = 0x0001 // 事务标识，响应里原样回带，用来匹配请求
	modbusProtoID    uint16 = 0x0000 // 协议标识：0 = Modbus
	modbusUnitID     byte   = 0x01   // 从站地址（unit id）
	modbusFCReadHold byte   = 0x03   // 功能码 3：读保持寄存器
	modbusExcBit     byte   = 0x80   // 异常响应：功能码最高位置 1
	modbusStartAddr  uint16 = 0x0000 // 起始寄存器地址
	modbusReadQty    uint16 = 0x000A // 一次读 10 个（够看趋势，又不给设备压力）
	modbusMaxFrame          = 260    // RTU over TCP 单帧上限 260 字节
)

var (
	errModbusShort = errors.New("modbus: 响应长度不足")
	errModbusFrame = errors.New("modbus: 帧长度异常")
)

func (modbusPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "modbus",
		Kind:          plugin.KindVuln,
		Description:   "Modbus TCP 未授权寄存器读取（工控）",
		Ports:         []int{502},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"ics", "scada", "unauth"},
	}
}

func (modbusPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	c.Log.Debug("[MODBUS] %s 端口开放，尝试 FC3 读取 %d 个保持寄存器", c.Target.Addr(), modbusReadQty)

	conn, err := dial(c)
	if err != nil {
		c.Miss("[MODBUS] %s 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer conn.Close()

	if err := writeWithDeadline(conn, modbusBuildReadHolding(), c.Timeout()); err != nil {
		c.Miss("[MODBUS] %s 发送 FC3 失败: %v", c.Target.Addr(), err)
		return nil
	}

	frame, err := modbusReadFrame(conn, c.Timeout())
	if err != nil {
		c.Miss("[MODBUS] %s 读取响应失败（可能不是 Modbus 或需认证/白名单）: %v", c.Target.Addr(), err)
		return nil
	}
	if len(frame) < 9 {
		c.Miss("[MODBUS] %s 响应过短（%d 字节），非 Modbus 帧", c.Target.Addr(), len(frame))
		return nil
	}

	unitID := frame[6]
	pdu := frame[7:]

	switch pdu[0] {
	case modbusFCReadHold:
		if len(pdu) < 2 {
			c.Miss("[MODBUS] %s FC3 响应缺少字节数域", c.Target.Addr())
			return nil
		}
		regs, derr := modbusDecodeRegisters(pdu)
		if derr != nil {
			c.Miss("[MODBUS] %s FC3 响应解析失败: %v", c.Target.Addr(), derr)
			return nil
		}
		c.Vuln(plugin.SeverityHigh,
			"Modbus TCP 未授权访问",
			fmt.Sprintf("%s 无需认证即可读取保持寄存器：起始地址 %d，%d 个寄存器 = [%s]；"+
				"PLC 工艺参数（温度/压力/液位/产量等通常映射在保持寄存器）已对外可读，"+
				"同通道上 FC5/FC6 写操作通常同样无防护（本扫描器不执行写操作）",
				c.Target.Addr(), modbusStartAddr, len(regs), modbusFormatRegisters(regs)),
			map[string]any{
				"function":        int(modbusFCReadHold),
				"unit_id":         int(unitID),
				"start_address":   int(modbusStartAddr),
				"register_count":  len(regs),
				"registers":       regs,
				"write_supported": "unknown", // 未测试：扫描器不向工控设备写入
			})
		return nil

	case modbusFCReadHold | modbusExcBit:
		if len(pdu) < 2 {
			c.Miss("[MODBUS] %s 异常响应缺少异常码", c.Target.Addr())
			return nil
		}
		switch pdu[1] {
		case 0x01:
			c.Miss("[MODBUS] %s 异常码 0x01（Illegal Function）：502 上是 Modbus 服务但非标准从站，"+
				"不支持 FC3，不做未授权读取判定", c.Target.Addr())
		case 0x02:
			c.Miss("[MODBUS] %s 异常码 0x02（Illegal Data Address）：起始地址 %d 非法，换地址可读但插件不猜地址空间",
				c.Target.Addr(), modbusStartAddr)
		default:
			c.Miss("[MODBUS] %s 异常码 0x%02X：从站拒绝读取（可能地址非法/网关目标不可达/从站忙）",
				c.Target.Addr(), pdu[1])
		}
		return nil

	default:
		c.Miss("[MODBUS] %s 响应功能码 0x%02X 非预期（期望 0x03/0x83），可能是私有协议",
			c.Target.Addr(), pdu[0])
		return nil
	}
}

// modbusBuildReadHolding 构造 FC3 读保持寄存器请求。
// 报文：MBAP(7) + PDU(5)，tx=1 时即 00 01 00 00 00 06 01 03 00 00 00 0A。
func modbusBuildReadHolding() []byte {
	pdu := make([]byte, 0, 5)
	pdu = append(pdu, modbusFCReadHold)                       // 功能码 0x03
	pdu = binary.BigEndian.AppendUint16(pdu, modbusStartAddr) // 起始地址
	pdu = binary.BigEndian.AppendUint16(pdu, modbusReadQty)   // 寄存器数量

	frame := make([]byte, 0, 7+len(pdu))
	frame = binary.BigEndian.AppendUint16(frame, modbusTxID)    // MBAP: 事务标识
	frame = binary.BigEndian.AppendUint16(frame, modbusProtoID) // MBAP: 协议标识 = 0
	// MBAP: 长度域 = 后续字节数（unit id 1 字节 + PDU），不含前面这 6 字节
	frame = binary.BigEndian.AppendUint16(frame, uint16(1+len(pdu)))
	frame = append(frame, modbusUnitID) // MBAP: 单元标识
	return append(frame, pdu...)
}

// modbusReadFrame 按 MBAP 长度域读完整帧（TCP 是流，一次 Read 可能只有半帧）
func modbusReadFrame(conn net.Conn, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	_ = conn.SetReadDeadline(deadline(timeout))

	head := make([]byte, 6)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	// 长度域在 [4:6]，值 = 其后字节数，帧总长 = 6 + 该值
	total := 6 + int(binary.BigEndian.Uint16(head[4:6]))
	if total < 7 || total > modbusMaxFrame {
		return nil, fmt.Errorf("%w: 声明帧长 %d", errModbusFrame, total)
	}
	frame := make([]byte, total)
	copy(frame, head)
	if _, err := io.ReadFull(conn, frame[6:]); err != nil {
		return nil, err
	}
	return frame, nil
}

// modbusDecodeRegisters 从 FC3 响应 PDU 解出寄存器值（每寄存器 2 字节大端）。
// PDU: FC(1) + byteCount(1) + 数据(N)。
func modbusDecodeRegisters(pdu []byte) ([]int, error) {
	if len(pdu) < 2 {
		return nil, errModbusShort
	}
	byteCount := int(pdu[1])
	if byteCount%2 != 0 {
		return nil, fmt.Errorf("modbus: 字节数域 %d 不是偶数", byteCount)
	}
	if 2+byteCount > len(pdu) {
		return nil, fmt.Errorf("%w: 声明 %d 字节数据，实有 %d", errModbusShort, byteCount, len(pdu)-2)
	}
	regs := make([]int, 0, byteCount/2)
	for off := 2; off+2 <= 2+byteCount; off += 2 {
		regs = append(regs, int(binary.BigEndian.Uint16(pdu[off:off+2])))
	}
	return regs, nil
}

// modbusFormatRegisters 把寄存器值渲染成 0x00AF(175) 这样的可读串
func modbusFormatRegisters(regs []int) string {
	if len(regs) == 0 {
		return ""
	}
	out := ""
	for i, v := range regs {
		if i > 0 {
			out += ", "
		}
		out += fmt.Sprintf("0x%04X(%d)", v, v)
	}
	return out
}

func init() { plugin.Register(modbusPlugin{}) }
