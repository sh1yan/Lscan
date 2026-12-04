package plugins

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"Lscan/internal/plugin"
)

// Kafka 为什么必须单独判定：
//
// Kafka 在 0.10 之前根本没有鉴权概念，之后虽然有了 SASL/ACL，但内网部署为了"省事"
// 关掉 listener 认证的比例极高。匿名连上意味着能消费全部 topic——业务消息里常带着
// 订单号、手机号、甚至下游系统的凭据。
//
// 判定不靠 banner（Kafka 没有 banner），而是走二进制协议做一次"合法但最小"的调用：
//
//	ApiVersions (api_key=18, api_version=0) 是 0.10+ 的问候接口，
//	它的响应头带 int32 correlation_id 与 int16 error_code。
//	- 收到 correlation_id 匹配且 error_code==0 的响应 ⇒ 服务端把我们当成了合法客户端，
//	  即匿名可连（error_code 若是 35/29 之类，说明是版本或鉴权拒绝）。
//	- 每个 Kafka 请求都必须是 int32 长度前缀 + 请求头（api_key/api_version/correlation_id/
//	  client_id），漏掉长度前缀服务端会直接断链，这是最常见的踩坑点。
//
// 降级路径：老 broker（0.9 及更早）不认识 ApiVersions，会回 unsupported version 或断链。
// 此时发 Metadata (api_key=3, v0) —— 它在 0.9 就被支持。Metadata v0 的响应里没有鉴权
// 错误位，所以"有应答"只能证明它活着，不足以断言未授权，插件据此只报可达性。
type kafkaPlugin struct{}

const (
	kafkaAPIVersions = 18
	kafkaAPIMetadata = 3

	kafkaMaxResp = 16 << 20 // 单响应上限，防止对端用超大长度字段耗尽内存
)

func (kafkaPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "kafka",
		Kind:          plugin.KindVuln,
		Description:   "Kafka 未授权访问检测（ApiVersions/Metadata 匿名应答）",
		Ports:         []int{9092, 9093, 9094},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"middleware", "kafka", "unauth"},
	}
}

func (kafkaPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[KAFKA] %s 端口未开放", c.Target.Addr())
		return nil
	}
	timeout := c.Timeout()

	// 1) 首选 ApiVersions：这是唯一能拿到明确 error_code 的判定
	if data, err := kafkaProbeAPIVersions(c, timeout); err == nil {
		c.Log.Success("[KAFKA] %s 匿名 ApiVersions 成功", c.Target.Addr())
		c.Vuln(plugin.SeverityHigh, "Kafka 未授权访问",
			fmt.Sprintf("%s ApiVersions 请求匿名返回 error_code=0，可消费/生产全部 topic", c.Target.Addr()),
			data)
		return nil
	} else {
		c.Log.Debug("[KAFKA] %s ApiVersions 探测失败: %v", c.Target.Addr(), err)
	}

	// 2) 降级 Metadata：只证明协议可达，不下未授权结论
	if data, err := kafkaProbeMetadata(c, timeout); err == nil {
		c.Log.Info("[KAFKA] %s Metadata 有应答但无鉴权错误位，仅记录可达性", c.Target.Addr())
		c.Success("Kafka 端口可达（Metadata 有应答）",
			fmt.Sprintf("%s Metadata v0 请求有合法响应；v0 无鉴权错误位，是否未授权需人工确认", c.Target.Addr()),
			data)
		return nil
	} else {
		c.Log.Debug("[KAFKA] %s Metadata 探测失败: %v", c.Target.Addr(), err)
	}

	// 9093/9094 常见为 SASL_SSL/SSL 监听，明文帧必然读不到东西——不伪装成判定结果。
	if c.Target.Port == 9093 || c.Target.Port == 9094 {
		c.Success("Kafka 端口可达（可能为 SSL 监听）",
			fmt.Sprintf("%d 端口开放但明文协议无响应，TLS 握手未实现", c.Target.Port),
			map[string]any{"port": c.Target.Port, "tls_checked": false})
		return nil
	}
	c.Miss("[KAFKA] %s 未命中", c.Target.Addr())
	return nil
}

// kafkaProbeAPIVersions 发 ApiVersions v0 并校验 correlation_id / error_code。
func kafkaProbeAPIVersions(c *plugin.Context, timeout time.Duration) (map[string]any, error) {
	conn, err := dial(c)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	req := kafkaFrame(kafkaRequestHeader(kafkaAPIVersions, 0, 1))
	if err := writeWithDeadline(conn, req, timeout); err != nil {
		return nil, err
	}
	payload, err := kafkaReadResponse(conn, timeout)
	if err != nil {
		return nil, err
	}
	if len(payload) < 6 {
		return nil, fmt.Errorf("ApiVersions 响应过短: %d 字节", len(payload))
	}
	corr := int32(binary.BigEndian.Uint32(payload[0:4]))
	if corr != 1 {
		return nil, fmt.Errorf("correlation_id 不匹配: 期望 1，收到 %d", corr)
	}
	code := int16(binary.BigEndian.Uint16(payload[4:6]))
	if code != 0 {
		return nil, fmt.Errorf("ApiVersions 返回 error_code=%d（版本不支持或需要鉴权）", code)
	}

	data := map[string]any{
		"proto":          "kafka",
		"correlation_id": corr,
		"error_code":     code,
		"mode":           "unauthorized",
	}
	// 响应体紧跟 api_keys 数组（int32 数量）：数量本身就能证明"服务端完整应答了"
	if len(payload) >= 10 {
		if n := int32(binary.BigEndian.Uint32(payload[6:10])); n > 0 && n < 4096 {
			data["api_key_count"] = n
		}
	}
	return data, nil
}

// kafkaProbeMetadata 发 Metadata v0（topics=null 表示请求全部 topic）。
// 不解析 topic 明细：目的只是"是否有合法应答"，多余解析只会引入新的误判面。
func kafkaProbeMetadata(c *plugin.Context, timeout time.Duration) (map[string]any, error) {
	conn, err := dial(c)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, 0xFFFFFFFF) // int32 -1：topics 为 null，即全部
	req := kafkaFrame(append(kafkaRequestHeader(kafkaAPIMetadata, 0, 2), body...))
	if err := writeWithDeadline(conn, req, timeout); err != nil {
		return nil, err
	}
	payload, err := kafkaReadResponse(conn, timeout)
	if err != nil {
		return nil, err
	}
	if len(payload) < 4 {
		return nil, fmt.Errorf("Metadata 响应过短: %d 字节", len(payload))
	}
	corr := int32(binary.BigEndian.Uint32(payload[0:4]))
	if corr != 2 {
		return nil, fmt.Errorf("correlation_id 不匹配: 期望 2，收到 %d", corr)
	}

	data := map[string]any{
		"proto":                 "kafka",
		"correlation_id":        corr,
		"requires_manual_check": true,
	}
	// Metadata v0：紧接 brokers 数组（int32 数量）
	if len(payload) >= 8 {
		if n := int32(binary.BigEndian.Uint32(payload[4:8])); n >= 0 && n < 4096 {
			data["broker_count"] = n
		}
	}
	return data, nil
}

// kafkaRequestHeader 组 Kafka 请求头：api_key(2) + api_version(2) +
// correlation_id(4) + client_id 长度(2，空串)，共 10 字节。
//
// 注意 api_key 是 INT16 而不是 INT32：Kafka 的 RequestHeader 定义是
// api_key INT16 / api_version INT16 / correlation_id INT32 / client_id NULLABLE_STRING。
// 按 INT32 拼会整体错位 2 字节，broker 会把 api_key=0（Produce）+ 版本 18 当成非法请求
// 直接断链，探测必然失败——这是自己手搓 Kafka 客户端时最容易踩的坑。
func kafkaRequestHeader(apiKey, apiVersion int16, corrID int32) []byte {
	b := make([]byte, 10)
	binary.BigEndian.PutUint16(b[0:2], uint16(apiKey))
	binary.BigEndian.PutUint16(b[2:4], uint16(apiVersion))
	binary.BigEndian.PutUint32(b[4:8], uint32(corrID))
	binary.BigEndian.PutUint16(b[8:10], 0) // client_id 为空串
	return b
}

// kafkaFrame 给请求加 int32 长度前缀（只算 payload，不含前缀本身）。
func kafkaFrame(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

// kafkaReadResponse 读一个带长度前缀的响应体。
// 长度上限是必要的：Kafka broker 允许声明大帧，不设限就是一个 OOM 面。
func kafkaReadResponse(conn net.Conn, timeout time.Duration) ([]byte, error) {
	var hdr [4]byte
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	size := int32(binary.BigEndian.Uint32(hdr[:]))
	if size <= 0 || size > kafkaMaxResp {
		return nil, fmt.Errorf("响应长度异常: %d", size)
	}
	buf := make([]byte, size)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func init() { plugin.Register(kafkaPlugin{}) }
