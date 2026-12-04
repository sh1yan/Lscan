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
	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

// Neo4j 为什么单独一个插件：
//
// Neo4j 3.x 的 HTTP API（/db/data/）默认没有任何认证，匿名就能跑 Cypher，
// 而图数据库里装的是"谁认识谁、谁能转账给谁"这类拓扑，一旦匿名可读等于把关系网整张导走。
// 4.x 之后 HTTP API 默认要求认证，但 7474 上的 Neo4j Browser 仍然对外，
// 且大量内网实例保留着 neo4j/neo4j 没改（首次登录只强制改密，容器里常被跳过）。
//
// 两条判定线：
//
//  1. HTTP（7474）：GET / 含 "neo4j" 只证明是 Neo4j 浏览器（登录页也 200，所以这一步
//     只用于识别服务）；真正的未授权判定必须看 /db/data/ —— 它返回 200 才是 API 裸奔，
//     401 说明认证在起作用。3.5 之后该路径被移除，404 属正常，不能当失败刷日志。
//
//  2. Bolt（7687）：握手 20 字节（magic 60 60 B0 17 + 4 个版本提议，每个 4 字节）。
//     服务端回 4 字节选定版本；随后客户端发 HELLO 消息。Bolt 的认证是 HELLO 的可选字段：
//     若服务端没启用认证，HELLO 不带凭据也会回 SUCCESS(0x70)；启用则回 FAILURE(0x7F)。
//     因此"不带凭据 HELLO 拿到 SUCCESS"就是未授权的直接证据，
//     再带 scheme/principal/credentials 试默认口令。
//
// 编排上的坑：一次 FAILURE 之后连接进入 FAILED 状态（必须 ACK_FAILURE 才能复用），
// 所以爆破每次都用新连接，不复用那条已被拒的 socket。
type neo4jPlugin struct{}

const (
	neo4jSigSuccess  = 0x70
	neo4jSigFailure  = 0x7F
	neo4jSigIgnored  = 0x7E
	neo4jSigHello    = 0x01
	neo4jMaxChunk    = 1 << 20
	neo4jHandshakeTO = 20 // Bolt 握手固定 20 字节
)

func (neo4jPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "neo4j",
		Kind:          plugin.KindAuth,
		Description:   "Neo4j HTTP API 未授权与 Bolt 默认口令检测",
		Ports:         []int{7474, 7687, 7473},
		DefaultUsers:  []string{"neo4j"},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database", "neo4j", "unauth"},
	}
}

func (neo4jPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[NEO4J] %s 端口未开放", c.Target.Addr())
		return nil
	}
	switch c.Target.Port {
	case 7474:
		return neo4jCheckHTTP(c)
	case 7687:
		return neo4jCheckBolt(c)
	default: // 7473：HTTPS
		c.Success("Neo4j HTTPS 端口可达",
			fmt.Sprintf("%d 开放；未做 TLS 握手，HTTP 判定由 7474 完成", c.Target.Port),
			map[string]any{"port": c.Target.Port, "tls_checked": false})
		return nil
	}
}

// neo4jCheckHTTP 先识别浏览器页面，再用 /db/data/ 的 200 判定 API 未授权。
func neo4jCheckHTTP(c *plugin.Context) error {
	base := "http://" + c.Target.Addr()

	res, err := c.HTTP.Get(c.Ctx, base+"/", netx.FetchOptions{Timeout: c.Timeout()})
	if err != nil {
		c.Miss("[NEO4J] %s 首页请求失败: %v", c.Target.Addr(), err)
		return nil
	}
	if res == nil {
		c.Miss("[NEO4J] %s 首页无响应", c.Target.Addr())
		return nil
	}
	body := strings.ToLower(string(res.Body))
	if res.Code != 200 || !strings.Contains(body, "neo4j") {
		c.Miss("[NEO4J] %s 首页未出现 neo4j 标识 (HTTP %d)", c.Target.Addr(), res.Code)
		return nil
	}
	c.Log.Info("[NEO4J] %s 识别为 Neo4j 服务 (HTTP %d)", c.Target.Addr(), res.Code)

	apiURL := base + "/db/data/"
	api, err := c.HTTP.Get(c.Ctx, apiURL, netx.FetchOptions{Timeout: c.Timeout()})
	if err != nil {
		c.Miss("[NEO4J] %s /db/data/ 请求失败: %v", c.Target.Addr(), err)
		return nil
	}
	if api == nil {
		c.Miss("[NEO4J] %s /db/data/ 无响应", c.Target.Addr())
		return nil
	}

	switch api.Code {
	case 200:
		c.Log.Success("[NEO4J] %s HTTP API 未授权可访问", c.Target.Addr())
		c.Auth("Neo4j HTTP API 未授权访问",
			fmt.Sprintf("%s 未带凭据即返回 200，可匿名执行 Cypher 遍历图数据", apiURL),
			map[string]any{
				"url":  apiURL,
				"code": api.Code,
				"body": truncate(string(api.Body), 512),
				"mode": "unauthorized",
			})
	case 401, 403:
		// 认证生效中，不是漏洞；但默认口令仍有价值，交给 Bolt 段去试（HTTP 段不重复爆破）。
		c.Log.Info("[NEO4J] %s HTTP API 需要认证 (HTTP %d)", c.Target.Addr(), api.Code)
		c.Success("Neo4j HTTP API 需要认证",
			fmt.Sprintf("%s 返回 HTTP %d", apiURL, api.Code),
			map[string]any{"url": apiURL, "code": api.Code})
	case 404:
		c.Log.Debug("[NEO4J] %s /db/data/ 不存在（4.x 已移除该端点）", c.Target.Addr())
		c.Success("Neo4j 服务识别",
			fmt.Sprintf("%s 为 Neo4j 但 /db/data/ 已移除（HTTP %d），HTTP 未授权不适用", base, api.Code),
			map[string]any{"url": base + "/", "code": res.Code})
	default:
		c.Miss("[NEO4J] %s /db/data/ 未命中 (HTTP %d)", c.Target.Addr(), api.Code)
	}
	return nil
}

// neo4jCheckBolt 走握手 + 无凭据 HELLO，再降级到默认口令爆破。
func neo4jCheckBolt(c *plugin.Context) error {
	timeout := c.Timeout()

	conn, err := dial(c)
	if err != nil {
		c.Miss("[NEO4J] %s Bolt 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	major, minor, err := neo4jBoltHandshake(conn, timeout)
	if err != nil {
		_ = conn.Close()
		c.Miss("[NEO4J] %s Bolt 握手失败（可能为 TLS 或非 Bolt 服务）: %v", c.Target.Addr(), err)
		return nil
	}
	c.Log.Info("[NEO4J] %s Bolt 握手成功，协商版本 %d.%d", c.Target.Addr(), major, minor)

	// 不带凭据的 HELLO：只有服务端完全关闭认证时才会 SUCCESS
	sig, err := neo4jBoltHello(conn, "", "", false, timeout)
	_ = conn.Close()
	if err != nil {
		c.Log.Debug("[NEO4J] %s 无凭据 HELLO 无响应: %v", c.Target.Addr(), err)
	} else if sig == neo4jSigSuccess {
		c.Log.Success("[NEO4J] %s Bolt 无凭据 HELLO 成功", c.Target.Addr())
		c.Vuln(plugin.SeverityHigh, "Neo4j Bolt 未授权访问",
			fmt.Sprintf("%s Bolt 未携带凭据即返回 SUCCESS，服务端未启用认证，可执行 Cypher", c.Target.Addr()),
			map[string]any{
				"proto":   "bolt",
				"version": fmt.Sprintf("%d.%d", major, minor),
				"mode":    "unauthorized",
			})
		return nil
	} else if sig != neo4jSigFailure && sig != neo4jSigIgnored {
		c.Log.Debug("[NEO4J] %s HELLO 返回未知签名 0x%02x，按需认证处理", c.Target.Addr(), sig)
	}

	// 到这里说明 Bolt 要求认证（或对无凭据 HELLO 的应答不可用），试默认口令。
	c.Log.Debug("[NEO4J] %s Bolt 需要认证，开始默认口令验证", c.Target.Addr())
	res := runBrute(c, "NEO4J", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		ok, err := neo4jBoltAuthProbe(ctx, c, cred.User, cred.Pass)
		if err != nil {
			if neo4jIsNetErr(err) {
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
		c.Log.Success("[NEO4J] %s Bolt 口令命中 %s/%s", c.Target.Addr(), res.Cred.User, res.Cred.Pass)
		c.Auth("Neo4j 默认口令",
			fmt.Sprintf("%s Bolt 使用 %s / %s 认证成功，可执行任意 Cypher", c.Target.Addr(), res.Cred.User, res.Cred.Pass),
			map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass, "proto": "bolt"})
		return nil
	}
	c.Miss("[NEO4J] %s Bolt 凭据未命中", c.Target.Addr())
	return nil
}

// neo4jBoltAuthProbe 用一组凭据做完整 Bolt 认证：握手 → HELLO(basic) → 看签名。
// 每次都用新连接，因为 Bolt 的 FAILURE 会让当前连接进入不可用状态。
func neo4jBoltAuthProbe(ctx context.Context, c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := c.Dialer.DialCtx(ctx, c.Target.Addr(), timeout)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if _, _, err := neo4jBoltHandshake(conn, timeout); err != nil {
		return false, err
	}
	sig, err := neo4jBoltHello(conn, user, pass, true, timeout)
	if err != nil {
		return false, err
	}
	return sig == neo4jSigSuccess, nil
}

// neo4jBoltHandshake 发 20 字节握手，返回协商出的主/次版本。
// 版本字节序是 [0x00, minor, major, 0x00]（例：4.4 = 00 00 04 04），
// 服务端回 4 字节 0x00000000 表示没有任何版本可选，按失败处理。
func neo4jBoltHandshake(conn net.Conn, timeout time.Duration) (byte, byte, error) {
	req := []byte{
		0x60, 0x60, 0xB0, 0x17, // magic
		0x00, 0x00, 0x04, 0x04, // 4.4
		0x00, 0x00, 0x00, 0x04, // 4.0
		0x00, 0x00, 0x00, 0x03, // 3.0
		0x00, 0x00, 0x00, 0x02, // 2.0
	}
	if len(req) != neo4jHandshakeTO {
		return 0, 0, fmt.Errorf("Bolt 握手报文长度错误: %d", len(req))
	}
	if err := writeWithDeadline(conn, req, timeout); err != nil {
		return 0, 0, err
	}
	var resp [4]byte
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return 0, 0, err
	}
	if resp[0] == 0 && resp[1] == 0 && resp[2] == 0 && resp[3] == 0 {
		return 0, 0, fmt.Errorf("服务端未接受任何 Bolt 版本")
	}
	return resp[3], resp[2], nil
}

// neo4jBoltHello 发 HELLO（或带认证字段的 HELLO），返回响应签名。
// withAuth=false 时只带 user_agent：用于探测"服务端是否根本没开认证"。
func neo4jBoltHello(conn net.Conn, user, pass string, withAuth bool, timeout time.Duration) (byte, error) {
	msg := neo4jHelloMessage(user, pass, withAuth)
	if err := writeWithDeadline(conn, msg, timeout); err != nil {
		return 0, err
	}
	payload, err := neo4jReadChunks(conn, timeout)
	if err != nil {
		return 0, err
	}
	if len(payload) == 0 {
		return 0, fmt.Errorf("Bolt 无响应体")
	}
	return payload[0], nil
}

// neo4jHelloMessage 手工拼 PackStream 的 HELLO 消息。
// 不引入 Bolt 驱动：只需要一个 HELLO，第三方库会带来连接池与版本适配的额外负担。
func neo4jHelloMessage(user, pass string, withAuth bool) []byte {
	fields := make([][2]string, 0, 4)
	fields = append(fields, [2]string{"user_agent", "Lscan/1.0"})
	if withAuth {
		fields = append(fields,
			[2]string{"scheme", "basic"},
			[2]string{"principal", user},
			[2]string{"credentials", pass})
	}
	// tiny map 头：0xA0 | 条目数（HELLO 的字段数固定小于 16）
	body := []byte{0xA0 | byte(len(fields))}
	for _, f := range fields {
		body = append(body, neo4jPackString(f[0])...)
		body = append(body, neo4jPackString(f[1])...)
	}
	// 消息体以签名开头，再按 chunk 封装（2 字节长度 + 数据，末尾 0 长度块）
	return neo4jChunk(append([]byte{neo4jSigHello}, body...))
}

// neo4jPackString 按 PackStream 规则编码字符串。
func neo4jPackString(s string) []byte {
	n := len(s)
	switch {
	case n < 16:
		return append([]byte{0x80 | byte(n)}, s...)
	case n < 256:
		return append([]byte{0xD0, byte(n)}, s...)
	case n < 65536:
		return append([]byte{0xD1, byte(n >> 8), byte(n)}, s...)
	default:
		b := []byte{0xD2, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return append(b, s...)
	}
}

// neo4jChunk 把消息封成 Bolt chunk 流：单个 chunk + 结束块。
func neo4jChunk(msg []byte) []byte {
	if len(msg) > 0xFFFF {
		msg = msg[:0xFFFF]
	}
	out := make([]byte, 2+len(msg)+2)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(msg)))
	copy(out[2:], msg)
	return out // 末尾 2 字节保持 0，即终止块
}

// neo4jReadChunks 读一个完整的 chunked 消息（遇到 0 长度块结束）。
func neo4jReadChunks(conn net.Conn, timeout time.Duration) ([]byte, error) {
	var out []byte
	for i := 0; i < 16; i++ {
		var hdr [2]byte
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return out, err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n == 0 {
			return out, nil
		}
		if len(out)+n > neo4jMaxChunk {
			return out, fmt.Errorf("Bolt 响应过大，已截断")
		}
		buf := make([]byte, n)
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return out, err
		}
		out = append(out, buf...)
	}
	return out, nil
}

// neo4jIsNetErr 区分网络层失败（计入熔断）与协议拒绝（正常失败）。
func neo4jIsNetErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "EOF") || strings.Contains(msg, "reset") ||
		strings.Contains(msg, "refused") || strings.Contains(msg, "broken pipe")
}

func init() { plugin.Register(neo4jPlugin{}) }
