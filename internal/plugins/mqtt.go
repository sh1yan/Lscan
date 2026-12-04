package plugins

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"Lscan/internal/plugin"
)

// mqttPlugin MQTT 匿名访问检测（1883 明文 / 8883 TLS）。
//
// 为什么要这个插件
//
//	MQTT 是物联网/工业物联网最常用的消息总线：传感器上报、网关转发、云平台下发指令
//	全走它。broker（Mosquitto/EMQX/HiveMQ/各类网关自带 broker）默认配置里
//	`allow_anonymous true` 是很常见的一档——尤其是开发期配置被直接带到生产、
//	以及设备厂商预置的"开箱即用"固件。
//
// 真实风险
//
//  1. 匿名 CONNECT 成功后就是一个合法客户端：# 通配符订阅能拿到全部主题——
//     温湿度/电表/水表数据、设备在线状态、GPS 轨迹，很多现场还把业务数据明文塞进 payload。
//  2. 更严重的是控制方向：命令主题往往形同 `/device/<id>/cmd`，匿名客户端能发布。
//     往门锁/继电器/水泵/充电桩的命令主题 pub 一条报文，就是远程控制物理设备。
//  3. broker 还会暴露 $SYS/#（broker 自身指标、订阅者清单、已连接 client id 列表），
//     等于免费拿到一份内网资产清单。
//
// 判定方法
//
//	发 MQTT 3.1.1 CONNECT，flags=0x02（clean session，且**不带** username/password），
//	client id 用固定值 "test"。读 CONNACK（固定头 0x20）：
//	  return code 0x00 —— 连接被接受，即匿名可用（High）；
//	  return code 0x04/0x05 —— 用户名/密码错误或未授权，说明需要认证（只报 Info）；
//	  return code 0x03 —— 服务不可用；其它/无响应 —— 不是 MQTT 或端口不对，只记 debug。
//
// 局限
//
//   - 只做 CONNECT，不订阅、不发布。确认"能匿名连上"已足以证明风险，
//     真正 subscribe '#' 会把对方 broker 的会话表/主题树拉一遍，属于越界采集。
//   - 只测一个固定 client id。个别 broker 配置了 client id 白名单（按设备序列号放行），
//     匿名但需特定 id 的情况会漏报。
//   - 8883 用 InsecureSkipVerify 跳过证书校验：目标是"能不能匿名连上"，
//     证书链是否可信由别的检查负责。
type mqttPlugin struct{}

// MQTT 3.1.1 CONNECT 报文常量
const (
	mqttConnectType    byte   = 0x10   // 固定头：报文类型 1 = CONNECT
	mqttConnackType    byte   = 0x20   // 固定头：报文类型 2 = CONNACK
	mqttProtoLevel     byte   = 0x04   // 协议级别 4 = MQTT 3.1.1
	mqttCleanSession   byte   = 0x02   // 连接标志：clean session，bit1；用户/密码位为 0 即匿名
	mqttKeepAlive      uint16 = 0x003C // 保活 60 秒
	mqttClientID              = "test"
	mqttReturnAccepted byte   = 0x00 // CONNACK 返回码：已接受
	mqttReturnBadCred  byte   = 0x04 // 返回码：用户名或密码错误
	mqttReturnNotAuth  byte   = 0x05 // 返回码：未授权
)

// 协议名 "MQTT"（可变头里带 2 字节长度前缀）
var mqttProtocolName = []byte{'M', 'Q', 'T', 'T'}

func (mqttPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "mqtt",
		Kind:          plugin.KindVuln,
		Description:   "MQTT 匿名访问检测（IoT 消息总线）",
		Ports:         []int{1883, 8883},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"iot", "mqtt", "unauth"},
	}
}

func (mqttPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	useTLS := c.Target.Port == 8883
	c.Log.Debug("[MQTT] %s 尝试匿名 CONNECT（tls=%v）", c.Target.Addr(), useTLS)

	raw, err := dial(c)
	if err != nil {
		c.Miss("[MQTT] %s 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer raw.Close()

	var conn net.Conn = raw
	if useTLS {
		tc := tls.Client(raw, &tls.Config{
			InsecureSkipVerify: true,          // 目的不是校验证书，而是看能否匿名连上
			ServerName:         c.Target.Host, // SNI：部分 broker 按域名分流
		})
		_ = tc.SetDeadline(deadline(c.Timeout()))
		if err := tc.Handshake(); err != nil {
			c.Miss("[MQTT] %s TLS 握手失败（可能不是 TLS 端口或有客户端证书要求）: %v", c.Target.Addr(), err)
			return nil
		}
		conn = tc
	}

	req := mqttBuildConnect(mqttClientID)
	if err := writeWithDeadline(conn, req, c.Timeout()); err != nil {
		c.Miss("[MQTT] %s 发送 CONNECT 失败: %v", c.Target.Addr(), err)
		return nil
	}

	resp, err := mqttReadConnack(conn, c.Timeout())
	if err != nil {
		c.Miss("[MQTT] %s 未收到 CONNACK: %v", c.Target.Addr(), err)
		return nil
	}
	if len(resp) < 4 || resp[0] != mqttConnackType {
		c.Miss("[MQTT] %s 响应非 CONNACK（首字节 0x%02X）", c.Target.Addr(), resp[0])
		return nil
	}
	// MQTT 固定头第 1 字节：高 4 位 = 报文类型，低 4 位 = 该类型的标志位。
	// CONNACK 的类型号是 2，所以首字节是 0x20（0x20>>4 == 2），低 4 位为 0。
	if resp[0]>>4 != mqttConnackType>>4 {
		c.Miss("[MQTT] %s 报文类型 %d 非 CONNACK", c.Target.Addr(), resp[0]>>4)
		return nil
	}

	rc := resp[3]
	switch rc {
	case mqttReturnAccepted:
		c.Vuln(plugin.SeverityHigh, fmt.Sprintf("MQTT 匿名访问（%s）", mqttScheme(useTLS)),
			fmt.Sprintf("%s 允许匿名连接（CONNACK 返回码 0x00）；"+
				"匿名客户端可订阅 # 通配符获取全部主题数据（传感器/设备状态），"+
				"并可向设备命令主题发布报文实现远程控制", c.Target.Addr()),
			map[string]any{
				"tls":         useTLS,
				"client_id":   mqttClientID,
				"return_code": int(rc),
				"anonymous":   true,
			})
	case mqttReturnBadCred, mqttReturnNotAuth:
		c.Success(fmt.Sprintf("MQTT 需要认证（%s）", mqttScheme(useTLS)),
			fmt.Sprintf("%s 拒绝匿名连接（CONNACK 返回码 0x%02X，需用户名/密码）", c.Target.Addr(), rc),
			map[string]any{
				"tls":         useTLS,
				"return_code": int(rc),
				"anonymous":   false,
			})
	default:
		c.Miss("[MQTT] %s CONNACK 返回码 0x%02X（非匿名/非认证类结果）", c.Target.Addr(), rc)
	}
	return nil
}

// mqttBuildConnect 构造 MQTT 3.1.1 CONNECT（匿名：不带用户名/密码）。
// 结构：固定头(0x10 + 剩余长度) + 可变头(协议名/级别/标志/保活) + 载荷(client id)
func mqttBuildConnect(clientID string) []byte {
	var body []byte
	// 可变头
	body = binary.BigEndian.AppendUint16(body, uint16(len(mqttProtocolName)))
	body = append(body, mqttProtocolName...)                  // 协议名 "MQTT"
	body = append(body, mqttProtoLevel)                       // 协议级别 4
	body = append(body, mqttCleanSession)                     // 连接标志：无用户/密码位 → 匿名
	body = binary.BigEndian.AppendUint16(body, mqttKeepAlive) // 保活
	// 载荷：只有 client id（带 2 字节长度前缀）；匿名所以不追加 user/pass 字段
	body = binary.BigEndian.AppendUint16(body, uint16(len(clientID)))
	body = append(body, clientID...)

	out := make([]byte, 0, 5+len(body))
	out = append(out, mqttConnectType)
	out = append(out, mqttRemainingLen(len(body))...)
	return append(out, body...)
}

// mqttRemainingLen 剩余长度变长编码：每字节低 7 位有效，最高位为"还有后续字节"
func mqttRemainingLen(n int) []byte {
	var out []byte
	for {
		b := byte(n % 128)
		n /= 128
		if n > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if n == 0 {
			return out
		}
	}
}

// mqttReadConnack 读固定头 + 剩余长度 + 报文体（最多 8 字节，CONNACK 只有 2 字节可变头）
func mqttReadConnack(conn net.Conn, timeout time.Duration) ([]byte, error) {
	head, err := readSome(conn, 2, timeout)
	if err != nil {
		return nil, err
	}
	if len(head) < 2 {
		return head, nil
	}
	// 剩余长度最多 4 字节变长编码；CONNACK 实际只有 2，这里按实际值再补读
	remain := int(head[1] & 0x7F)
	if remain == 0 {
		return head, nil
	}
	rest, err := readSome(conn, remain, timeout)
	if err != nil && len(rest) == 0 {
		return head, err
	}
	return append(head, rest...), nil
}

// mqttScheme 结果文案里标明明文/TLS
func mqttScheme(useTLS bool) string {
	if useTLS {
		return "8883/TLS"
	}
	return "1883"
}

func init() { plugin.Register(mqttPlugin{}) }
