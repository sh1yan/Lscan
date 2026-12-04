package plugins

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

// RabbitMQ 为什么按"未授权"而不是"弱口令"处理：
//
// 15672 的 /api/overview 只要匿名可读，攻击者拿到的就是 version、cluster_name、
// 节点名和监听地址——这是后续选择 CVE（例如 management 插件的模板注入）的指纹。
// 而一旦拿到管理凭据（默认 guest/guest 或 admin/admin），危害是能读走全部队列消息、
// 甚至 publish 到业务队列伪造下游指令；RabbitMQ 的消息体里经常直接躺着订单/凭据。
//
// AMQP 5672 的判定依据（这是本插件真正的技术点）：
//
//	AMQP 0-9-1 的认证结果由 "Connection.StartOk 之后服务端回什么方法帧" 体现：
//	  - 认证通过 → Connection.Tune (class 10, method 30)
//	  - 认证失败 → Connection.Close (class 10, method 50, reply-code 403)
//	因此不需要真正 Open channel，读到 Tune 就等价于"这组凭据可用"。
//	这比多数扫描器用的"端口开着就报未授权"可靠得多，也顺带把 5672 变成了可爆破面。
//
// 15672 走 HTTP 的部分全部做 nil 防御：响应体在 TLS 中断/代理回 502 时可能为空对象。
type rabbitmqPlugin struct{}

const (
	rabbitmqProtoHeader = "AMQP\x00\x00\x09\x01"

	rabbitmqFrameMethod = 1       // 帧类型：方法帧
	rabbitmqFrameEnd    = 0xCE    // 帧结束符
	rabbitmqClassConn   = 10      // Connection class
	rabbitmqMethStart   = 10      // Connection.Start
	rabbitmqMethStartOk = 11      // Connection.StartOk（客户端回显 SASL 凭据）
	rabbitmqMethSecure  = 20      // Connection.Secure（SASL challenge）
	rabbitmqMethTune    = 30      // Connection.Tune：认证已通过
	rabbitmqMethClose   = 50      // Connection.Close：认证被拒
	rabbitmqMaxFrame    = 1 << 20 // 单帧上限，防止恶意目标返回超大长度导致 OOM
	rabbitmqHdrLen      = 7       // 帧头长度：type(1)+channel(2)+size(4)
)

// rabbitmqDefaultUsers 默认账号。
//
// config 的 DefaultUsers 表由公共 dict.go 维护，本插件不允许改共享文件，
// 所以这里先查表、查不到再用社区默认值兜底：guest/guest 是出厂账号（仅限 localhost，
// 但很多内网部署改过 loopback 限制），admin/admin 是 management 插件演示配置。
func rabbitmqDefaultUsers() []string {
	if u := config.Users("rabbitmq"); len(u) > 0 {
		return u
	}
	return []string{"admin", "guest"}
}

func (rabbitmqPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "rabbitmq",
		Kind:          plugin.KindAuth,
		Description:   "RabbitMQ 管理台未授权与 AMQP 口令爆破",
		Ports:         []int{5672, 5671, 15672},
		DefaultUsers:  rabbitmqDefaultUsers(),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"middleware", "rabbitmq", "unauth"},
	}
}

func (rabbitmqPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[RABBITMQ] %s 端口未开放", c.Target.Addr())
		return nil
	}
	switch c.Target.Port {
	case 15672:
		return rabbitmqCheckManagement(c)
	case 5671:
		// 5671 是 AMQPS，明文握手无效；只确认端口在，认证探测交给 5672。
		c.Success("RabbitMQ AMQPS 端口可达",
			fmt.Sprintf("%d 端口开放（TLS 监听，未做握手认证探测）", c.Target.Port),
			map[string]any{"proto": "amqps", "tls_checked": false})
		return nil
	default:
		return rabbitmqCheckAMQP(c)
	}
}

// rabbitmqCheckManagement 先确认 /api/overview 匿名可读，再看能否枚举队列与用户。
// 两个请求都是幂等的 GET，不会在目标上留痕迹。
func rabbitmqCheckManagement(c *plugin.Context) error {
	base := "http://" + c.Target.Addr()
	overview := base + "/api/overview"

	res, err := c.HTTP.Get(c.Ctx, overview, netx.FetchOptions{Timeout: c.Timeout()})
	if err != nil {
		c.Miss("[RABBITMQ] %s /api/overview 请求失败: %v", c.Target.Addr(), err)
		return nil
	}
	if res == nil {
		c.Miss("[RABBITMQ] %s /api/overview 无响应", c.Target.Addr())
		return nil
	}
	body := string(res.Body)
	if res.Code != 200 || !strings.Contains(body, "rabbitmq_version") {
		// 401 是 management 插件正常开启认证的表现，不需要刷日志。
		c.Miss("[RABBITMQ] %s /api/overview 未命中 (HTTP %d)", c.Target.Addr(), res.Code)
		return nil
	}

	detail := fmt.Sprintf("%s 未认证即可读取 /api/overview（含版本与集群信息）", overview)
	data := map[string]any{
		"url":  overview,
		"code": res.Code,
		"body": truncate(body, 512),
		"mode": "unauthorized",
	}
	if v := rabbitmqVersionOf(body); v != "" {
		data["version"] = v
		detail += "，版本 " + v
	}

	// 匿名可枚举队列/用户，说明这个管理台是彻底裸奔的（默认 /api/overview 之外
	// 的接口本需要 monitor 权限）。
	if queues, ok := rabbitmqAnonymousGet(c, base+"/api/queues"); ok {
		detail += "；并可匿名枚举队列"
		data["queues_url"] = base + "/api/queues"
		data["queues"] = truncate(queues, 512)
	}
	if users, ok := rabbitmqAnonymousGet(c, base+"/api/users"); ok {
		detail += "、用户列表"
		data["users_url"] = base + "/api/users"
		data["users"] = truncate(users, 512)
	}

	c.Log.Success("[RABBITMQ] %s 管理台未授权访问", c.Target.Addr())
	c.Auth("RabbitMQ 管理台未授权访问", detail, data)
	return nil
}

// rabbitmqAnonymousGet 匿名 GET。返回 true 只代表 200 且有内容，
// 避免把 401 的空 body 当成"枚举成功"。
func rabbitmqAnonymousGet(c *plugin.Context, url string) (string, bool) {
	res, err := c.HTTP.Get(c.Ctx, url, netx.FetchOptions{Timeout: c.Timeout()})
	if err != nil || res == nil || res.Code != 200 || len(res.Body) == 0 {
		return "", false
	}
	return string(res.Body), true
}

// rabbitmqVersionOf 从 /api/overview 的 JSON 里抠版本号。
// 不走 encoding/json：这里只要一个展示用字段，整包反序列化反而会被异常 JSON 打断，
// 而畸形 JSON 恰恰是蜜罐/被改过的管理台的常见表现。
func rabbitmqVersionOf(body string) string {
	i := strings.Index(body, "rabbitmq_version")
	if i < 0 {
		return ""
	}
	rest := body[i:]
	if c := strings.Index(rest, ":"); c >= 0 {
		rest = rest[c+1:]
	}
	start := strings.Index(rest, "\"")
	if start < 0 {
		return ""
	}
	rest = rest[start+1:]
	end := strings.Index(rest, "\"")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

// rabbitmqCheckAMQP 5672 上做两件事：协议存在性识别 + 凭据验证。
// 先发协议头确认对方真是 AMQP（否则把任意 TCP 服务当 RabbitMQ 爆破会白跑字典）。
func rabbitmqCheckAMQP(c *plugin.Context) error {
	timeout := c.Timeout()
	conn, err := dial(c)
	if err != nil {
		c.Miss("[RABBITMQ] %s AMQP 连接失败: %v", c.Target.Addr(), err)
		return nil
	}

	if err := writeWithDeadline(conn, []byte(rabbitmqProtoHeader), timeout); err != nil {
		_ = conn.Close()
		c.Miss("[RABBITMQ] %s 发送协议头失败: %v", c.Target.Addr(), err)
		return nil
	}
	ftype, payload, err := rabbitmqReadFrame(conn, timeout)
	_ = conn.Close()
	if err != nil {
		c.Miss("[RABBITMQ] %s AMQP 协议握手失败（可能为 TLS 或非 AMQP 服务）: %v", c.Target.Addr(), err)
		return nil
	}
	if ftype != rabbitmqFrameMethod || len(payload) < 4 ||
		binary.BigEndian.Uint16(payload[0:2]) != rabbitmqClassConn ||
		binary.BigEndian.Uint16(payload[2:4]) != rabbitmqMethStart {
		c.Miss("[RABBITMQ] %s 首个帧不是 Connection.Start，放弃 AMQP 判定", c.Target.Addr())
		return nil
	}

	c.Log.Debug("[RABBITMQ] %s 确认 AMQP 0-9-1 服务，开始凭据验证", c.Target.Addr())
	res := runBrute(c, "RABBITMQ", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		ok, err := rabbitmqAuthProbe(ctx, c, cred.User, cred.Pass)
		if err != nil {
			if rabbitmqIsNetworkErr(err) {
				return false, nil, brute.Network(err)
			}
			return false, nil, err
		}
		if !ok {
			return false, nil, nil
		}
		return true, map[string]any{"user": cred.User, "pass": cred.Pass}, nil
	})

	if res.Hit {
		c.Log.Success("[RABBITMQ] %s AMQP 口令命中 %s/%s", c.Target.Addr(), res.Cred.User, res.Cred.Pass)
		c.Auth("RabbitMQ AMQP 口令命中",
			fmt.Sprintf("%s 使用 %s / %s 认证成功，可读写全部队列消息",
				c.Target.Addr(), res.Cred.User, res.Cred.Pass),
			map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass, "proto": "amqp"})
		return nil
	}
	c.Miss("[RABBITMQ] %s AMQP 凭据未命中", c.Target.Addr())
	return nil
}

// rabbitmqAuthProbe 用一组凭据走 AMQP 0-9-1 认证：
//
//	protocol header → Connection.Start → Connection.StartOk(PLAIN) → 读方法帧
//
// 读到 Tune 说明 SASL 认证过了（Tune 是"协商通道参数"，服务端只对通过认证的客户端发）；
// 读到 Close 说明被拒（reply-code 403）。这样得到的信号是协议级的，不是猜的。
func rabbitmqAuthProbe(ctx context.Context, c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := c.Dialer.DialCtx(ctx, c.Target.Addr(), timeout)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if err := writeWithDeadline(conn, []byte(rabbitmqProtoHeader), timeout); err != nil {
		return false, err
	}
	ftype, payload, err := rabbitmqReadFrame(conn, timeout)
	if err != nil {
		return false, err
	}
	if ftype != rabbitmqFrameMethod || len(payload) < 4 ||
		binary.BigEndian.Uint16(payload[0:2]) != rabbitmqClassConn ||
		binary.BigEndian.Uint16(payload[2:4]) != rabbitmqMethStart {
		return false, fmt.Errorf("非 AMQP Connection.Start 帧")
	}

	// StartOk 方法体必须是 class-id + method-id 开头，再接参数字段：
	// client-properties(table) / mechanism(shortstr) / response(longstr) / locale(shortstr)
	//
	// 少了这 4 个字节的 class/method 前缀，broker 会把它当未知方法帧直接断开，
	// 表现为"每组凭据都超时"——这是手写 AMQP 客户端最常见的错误。
	startOk := make([]byte, 0, 64)
	startOk = append(startOk, 0, rabbitmqClassConn, 0, rabbitmqMethStartOk)
	startOk = append(startOk, 0, 0, 0, 0) // 空 client-properties 表
	startOk = append(startOk, byte(len("PLAIN")))
	startOk = append(startOk, "PLAIN"...)
	sasl := "\x00" + user + "\x00" + pass
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(sasl)))
	startOk = append(startOk, l[:]...)
	startOk = append(startOk, sasl...)
	startOk = append(startOk, byte(len("en_US")))
	startOk = append(startOk, "en_US"...)

	if err := rabbitmqWriteFrame(conn, rabbitmqFrameMethod, 0, startOk, timeout); err != nil {
		return false, err
	}

	ftype, payload, err = rabbitmqReadFrame(conn, timeout)
	if err != nil {
		return false, err
	}
	if ftype != rabbitmqFrameMethod || len(payload) < 4 {
		return false, fmt.Errorf("非方法帧应答")
	}
	if binary.BigEndian.Uint16(payload[0:2]) != rabbitmqClassConn {
		return false, fmt.Errorf("非 Connection 类方法")
	}
	switch binary.BigEndian.Uint16(payload[2:4]) {
	case rabbitmqMethTune:
		return true, nil
	case rabbitmqMethClose, rabbitmqMethSecure:
		// Secure 表示服务端要求额外 SASL 步骤，视为这组凭据不可用。
		return false, nil
	}
	return false, fmt.Errorf("未知 Connection 方法 %d", binary.BigEndian.Uint16(payload[2:4]))
}

// rabbitmqWriteFrame 组一个标准 AMQP 帧：type|channel|size|payload|0xCE
func rabbitmqWriteFrame(conn net.Conn, ftype byte, channel uint16, payload []byte, timeout time.Duration) error {
	buf := make([]byte, rabbitmqHdrLen+len(payload)+1)
	buf[0] = ftype
	binary.BigEndian.PutUint16(buf[1:3], channel)
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(payload)))
	copy(buf[7:], payload)
	buf[len(buf)-1] = rabbitmqFrameEnd
	return writeWithDeadline(conn, buf, timeout)
}

// rabbitmqReadFrame 读一个完整 AMQP 帧，返回帧类型与方法体。
// 长度上限做硬约束：帧长由对端决定，不设限就是给了对方一个 OOM 原语。
func rabbitmqReadFrame(conn net.Conn, timeout time.Duration) (byte, []byte, error) {
	var hdr [rabbitmqHdrLen]byte
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(hdr[3:7])
	if size == 0 || size > rabbitmqMaxFrame {
		return 0, nil, fmt.Errorf("帧长度异常: %d", size)
	}
	payload := make([]byte, size)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, nil, err
	}
	var end [1]byte
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, end[:]); err != nil {
		return 0, nil, err
	}
	if end[0] != rabbitmqFrameEnd {
		return 0, nil, fmt.Errorf("帧结束符异常: 0x%02x", end[0])
	}
	return hdr[0], payload, nil
}

// rabbitmqIsNetworkErr 区分"网络层没拿到结论"和"协议应答异常"：
// 前者计入熔断（目标可能已下线），后者按认证失败处理。
func rabbitmqIsNetworkErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "refused")
}

func init() { plugin.Register(rabbitmqPlugin{}) }
