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
	"Lscan/internal/plugin"
)

// Cassandra 为什么值得单独判定：
//
// CQL 原生协议有一个非常干净的认证探针——STARTUP 之后服务端只有两种合法应答：
// READY（0x02，表示"无需认证，可以开始查询"）或 AUTHENTICATE（0x03，表示"请先认证"）。
// 也就是说，能不能匿名查询不需要猜：READY 就是没认证，AUTHENTICATE 就是有认证。
// 这个信号比"端口开着"强得多，也不会把开了 PasswordAuthenticator 的集群误报成漏洞。
//
// 未授权的危害：默认的 system_auth / system.local 只能读元数据，但很多业务把用户表、
// 会话表直接放在默认 keyspace 里，匿名 SELECT 就能脱库；superuser 权限下还能 DROP。
//
// 协议要点（v4，本文件只实现 v4，因为 3.0/3.11/4.x 都接受它）：
//
//	frame = version(1) + flags(1) + stream(2) + opcode(1) + length(4) + body
//	STARTUP body = string map {"CQL_VERSION":"3.0.0"}
//	QUERY  body = long string + consistency(short) + flags(byte)
//	RESULT(kind=ROWS) 才有行数据，列描述里能看到 4.x 的 paging_state 可选段——
//	解析时按 flags 逐段跳过，比"扫描响应里的版本号字符串"可靠；扫描只是兜底。
//
// 9160 Thrift / 7000/7001 gossip 协议本插件不解析，只做可达性识别：
// 这两个端口的协议实现成本远高于收益，误报风险反而更大。
type cassandraPlugin struct{}

const (
	cassandraOpcodeError        = 0x00
	cassandraOpcodeStartup      = 0x01
	cassandraOpcodeReady        = 0x02
	cassandraOpcodeAuthenticate = 0x03
	cassandraOpcodeOptions      = 0x05
	cassandraOpcodeSupported    = 0x06
	cassandraOpcodeQuery        = 0x07
	cassandraOpcodeResult       = 0x08
	cassandraOpcodeAuthResp     = 0x0F

	cassandraProtoVersion = 0x04 // 请求帧版本；响应帧同值为 0x84（最高位是方向位）
	cassandraMaxFrame     = 8 << 20

	// ROWS 结果集里 metadata 的标志位
	cassandraFlagGlobalSpec = 0x0001
	cassandraFlagHasMore    = 0x0002
	cassandraFlagNoMeta     = 0x0004
)

// cassandraErrOverloaded 服务端明确在限流（error code 0x1001 overloaded）。
// 这类错误不该被当成"密码错"继续猛打：并发降低后同一目标往往就恢复正常。
var cassandraErrOverloaded = errors.New("cassandra: server overloaded")

func (cassandraPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "cassandra",
		Kind:          plugin.KindVuln,
		Description:   "Cassandra 未授权访问检测（CQL v4 STARTUP/QUERY）",
		Ports:         []int{9042, 9160, 7000, 7001},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database", "cassandra", "unauth"},
	}
}

func (cassandraPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[CASSANDRA] %s 端口未开放", c.Target.Addr())
		return nil
	}
	switch c.Target.Port {
	case 9042:
		return cassandraCheckNative(c)
	case 9160:
		c.Success("Cassandra Thrift RPC 端口可达",
			"9160 开放；Thrift 协议未解析，仅记录可达性",
			map[string]any{"port": 9160, "proto": "thrift", "parsed": false})
		return nil
	default: // 7000/7001：节点间 gossip / SSL 通道
		c.Success("Cassandra 集群内部端口可达",
			fmt.Sprintf("%d 开放；gossip/SSL 通道不做主动探测", c.Target.Port),
			map[string]any{"port": c.Target.Port, "proto": "internode", "parsed": false})
		return nil
	}
}

// cassandraCheckNative 走 OPTIONS → STARTUP → QUERY 三步。
// OPTIONS 的作用只是"确认对方真讲 CQL"，否则任意 TCP 服务都会被当成 Cassandra。
func cassandraCheckNative(c *plugin.Context) error {
	timeout := c.Timeout()
	conn, err := dial(c)
	if err != nil {
		c.Miss("[CASSANDRA] %s 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer func() { _ = conn.Close() }()

	if err := cassandraWriteFrame(conn, cassandraOpcodeOptions, 1, nil, timeout); err != nil {
		c.Miss("[CASSANDRA] %s 发送 OPTIONS 失败: %v", c.Target.Addr(), err)
		return nil
	}
	op, _, err := cassandraReadFrame(conn, timeout)
	if err != nil {
		c.Miss("[CASSANDRA] %s OPTIONS 无响应: %v", c.Target.Addr(), err)
		return nil
	}
	if op != cassandraOpcodeSupported {
		c.Miss("[CASSANDRA] %s 首个响应 opcode=0x%02x 非 SUPPORTED，判定为非 CQL 服务", c.Target.Addr(), op)
		return nil
	}

	if err := cassandraWriteFrame(conn, cassandraOpcodeStartup, 2, cassandraStartupBody(), timeout); err != nil {
		c.Miss("[CASSANDRA] %s 发送 STARTUP 失败: %v", c.Target.Addr(), err)
		return nil
	}
	op, body, err := cassandraReadFrame(conn, timeout)
	if err != nil {
		c.Miss("[CASSANDRA] %s STARTUP 无响应: %v", c.Target.Addr(), err)
		return nil
	}

	switch op {
	case cassandraOpcodeReady:
		// READY 是"服务端认为不需要认证"的唯一证据，直接继续发 QUERY 进一步坐实
		cassandraReportUnauthorized(c, conn, timeout)
	case cassandraOpcodeAuthenticate:
		class := cassandraShortStringAt(body, 0)
		c.Log.Info("[CASSANDRA] %s 要求认证（authenticator=%s）", c.Target.Addr(), truncate(class, 80))
		c.Success("Cassandra 需要认证",
			fmt.Sprintf("9042 STARTUP 返回 AUTHENTICATE（%s），未授权访问不成立", truncate(class, 80)),
			map[string]any{"proto": "cql", "authenticator": truncate(class, 128)})
		cassandraBrute(c)
	case cassandraOpcodeError:
		code, msg := cassandraParseError(body)
		c.Log.Debug("[CASSANDRA] %s STARTUP 返回错误 code=0x%04x: %s", c.Target.Addr(), code, truncate(msg, 120))
		c.Miss("[CASSANDRA] %s STARTUP 被拒（code=0x%04x）", c.Target.Addr(), code)
	default:
		c.Miss("[CASSANDRA] %s STARTUP 返回未知 opcode=0x%02x", c.Target.Addr(), op)
	}
	return nil
}

// cassandraReportUnauthorized 在 READY 之后执行一条只读查询，把 release_version 填进结果。
// 查询本身无副作用（system.local 是单行系统表），但它是"匿名能读数据"的直接证据。
func cassandraReportUnauthorized(c *plugin.Context, conn net.Conn, timeout time.Duration) {
	const query = "SELECT release_version FROM system.local"

	if err := cassandraWriteFrame(conn, cassandraOpcodeQuery, 3, cassandraQueryBody(query), timeout); err != nil {
		c.Log.Debug("[CASSANDRA] %s 发送 QUERY 失败: %v", c.Target.Addr(), err)
		c.Vuln(plugin.SeverityHigh, "Cassandra 未授权访问",
			"STARTUP 返回 READY（无需认证），但查询报文发送失败",
			map[string]any{"proto": "cql", "mode": "unauthorized", "query": query})
		return
	}
	op, body, err := cassandraReadFrame(conn, timeout)
	if err != nil {
		c.Log.Debug("[CASSANDRA] %s QUERY 无响应: %v", c.Target.Addr(), err)
		c.Vuln(plugin.SeverityHigh, "Cassandra 未授权访问",
			"STARTUP 返回 READY（无需认证），但 QUERY 无响应",
			map[string]any{"proto": "cql", "mode": "unauthorized", "query": query})
		return
	}

	data := map[string]any{"proto": "cql", "mode": "unauthorized", "query": query}
	detail := "STARTUP 未返回 AUTHENTICATE 即 READY，匿名执行 CQL 未被拒绝"

	switch op {
	case cassandraOpcodeError:
		code, msg := cassandraParseError(body)
		data["query_error_code"] = code
		data["query_error"] = truncate(msg, 256)
		detail += fmt.Sprintf("（查询返回错误 0x%04x: %s）", code, truncate(msg, 80))
	case cassandraOpcodeResult:
		if v, ok := cassandraParseReleaseVersion(body); ok {
			data["release_version"] = v
			detail += "，release_version=" + v
		} else if v := cassandraScanVersion(body); v != "" {
			// 结构化解析失败时兜底：只在 RESULT 帧里出现版本号样式的字符串
			data["release_version"] = v
			detail += "，疑似 release_version=" + v
		}
	default:
		data["opcode"] = op
		detail += fmt.Sprintf("（QUERY 返回 opcode=0x%02x）", op)
	}

	c.Log.Success("[CASSANDRA] %s 匿名 CQL 可用", c.Target.Addr())
	c.Vuln(plugin.SeverityHigh, "Cassandra 未授权访问", detail, data)
}

// cassandraBrute 在"AUTHENTICATE 已出现"之后做 PLAIN 认证爆破。
// 只做了 PLAIN（CQL v4 的 PasswordAuthenticator 默认方案），
// 其它 SASL 机制（Kerberos/LDAP）需要插件化的协商流程，这里明确不做。
func cassandraBrute(c *plugin.Context) {
	res := runBrute(c, "CASSANDRA", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		ok, err := cassandraAuthProbe(ctx, c, cred.User, cred.Pass)
		if err != nil {
			if errors.Is(err, cassandraErrOverloaded) {
				return false, nil, brute.Throttle(err)
			}
			if cassandraIsNetErr(err) {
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
		c.Log.Success("[CASSANDRA] %s 口令命中 %s/%s", c.Target.Addr(), res.Cred.User, res.Cred.Pass)
		c.Auth("Cassandra 口令命中",
			fmt.Sprintf("%s 使用 %s / %s 通过 CQL PLAIN 认证", c.Target.Addr(), res.Cred.User, res.Cred.Pass),
			map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass, "proto": "cql"})
		return
	}
	c.Miss("[CASSANDRA] %s 口令未命中", c.Target.Addr())
}

// cassandraAuthProbe 用一组凭据走 STARTUP → AUTH_RESPONSE(PLAIN) → READY。
//
// 若 STARTUP 直接返回 READY，说明目标压根没开认证：这种"任何凭据都能过"的状态
// 不能算口令命中（否则字典里第一个密码就会被报成正确口令），因此按错误处理。
func cassandraAuthProbe(ctx context.Context, c *plugin.Context, user, pass string) (bool, error) {
	timeout := c.Timeout()
	conn, err := c.Dialer.DialCtx(ctx, c.Target.Addr(), timeout)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	if err := cassandraWriteFrame(conn, cassandraOpcodeStartup, 1, cassandraStartupBody(), timeout); err != nil {
		return false, err
	}
	op, body, err := cassandraReadFrame(conn, timeout)
	if err != nil {
		return false, err
	}
	switch op {
	case cassandraOpcodeReady:
		return false, fmt.Errorf("目标未启用认证，凭据验证无意义")
	case cassandraOpcodeError:
		code, msg := cassandraParseError(body)
		if code == 0x1001 {
			return false, fmt.Errorf("%w: %s", cassandraErrOverloaded, truncate(msg, 80))
		}
		return false, fmt.Errorf("STARTUP 失败 code=0x%04x: %s", code, truncate(msg, 80))
	case cassandraOpcodeAuthenticate:
		// 正常路径：继续送 PLAIN token
	default:
		return false, fmt.Errorf("STARTUP 返回未知 opcode=0x%02x", op)
	}

	token := "\x00" + user + "\x00" + pass
	ab := make([]byte, 4+len(token))
	binary.BigEndian.PutUint32(ab[0:4], uint32(len(token)))
	copy(ab[4:], token)
	if err := cassandraWriteFrame(conn, cassandraOpcodeAuthResp, 2, ab, timeout); err != nil {
		return false, err
	}
	op, body, err = cassandraReadFrame(conn, timeout)
	if err != nil {
		return false, err
	}
	switch op {
	case cassandraOpcodeReady:
		return true, nil
	case cassandraOpcodeError:
		code, msg := cassandraParseError(body)
		if code == 0x1001 {
			return false, fmt.Errorf("%w: %s", cassandraErrOverloaded, truncate(msg, 80))
		}
		// 0x0100 bad_credentials 是正常失败，其余错误也只是"这组凭据不可用"
		c.Log.Debug("[CASSANDRA] 凭据 %s 认证失败 code=0x%04x: %s", user, code, truncate(msg, 60))
		return false, nil
	}
	return false, fmt.Errorf("AUTH_RESPONSE 返回未知 opcode=0x%02x", op)
}

// cassandraStartupBody 组 STARTUP 的 string map：{"CQL_VERSION":"3.0.0"}。
// 版本号取 3.0.0 而不是 4.x：所有 3.0+ 服务端都接受它，兼容性最好。
func cassandraStartupBody() []byte {
	b := make([]byte, 0, 32)
	b = append(b, 0x00, 0x01) // 1 个条目
	b = append(b, 0x00, byte(len("CQL_VERSION")))
	b = append(b, "CQL_VERSION"...)
	b = append(b, 0x00, byte(len("3.0.0")))
	b = append(b, "3.0.0"...)
	return b
}

// cassandraQueryBody 组 QUERY：long string + consistency(ONE) + flags(0)。
func cassandraQueryBody(query string) []byte {
	b := make([]byte, 4+len(query)+3)
	binary.BigEndian.PutUint32(b[0:4], uint32(len(query)))
	copy(b[4:], query)
	off := 4 + len(query)
	binary.BigEndian.PutUint16(b[off:off+2], 0x0001) // consistency = ONE
	b[off+2] = 0x00                                  // flags：无值、不分页
	return b
}

// cassandraWriteFrame 组并发送一个 CQL 请求帧。
func cassandraWriteFrame(conn net.Conn, opcode byte, stream int16, payload []byte, timeout time.Duration) error {
	buf := make([]byte, 9+len(payload))
	buf[0] = cassandraProtoVersion
	buf[1] = 0x00 // flags：无 compression/tracing
	binary.BigEndian.PutUint16(buf[2:4], uint16(stream))
	buf[4] = opcode
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[9:], payload)
	return writeWithDeadline(conn, buf, timeout)
}

// cassandraReadFrame 读一个 CQL 帧，返回 opcode 与 body。
// 长度来自对端，必须设上限，否则就是一个 OOM 原语。
func cassandraReadFrame(conn net.Conn, timeout time.Duration) (byte, []byte, error) {
	var hdr [9]byte
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	size := int32(binary.BigEndian.Uint32(hdr[5:9]))
	if size < 0 || size > cassandraMaxFrame {
		return 0, nil, fmt.Errorf("CQL 帧长度异常: %d", size)
	}
	body := make([]byte, size)
	if size > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		if _, err := io.ReadFull(conn, body); err != nil {
			return 0, nil, err
		}
	}
	return hdr[4], body, nil
}

// cassandraParseError 解析 ERROR body：[int] code + [string] message。
func cassandraParseError(body []byte) (int32, string) {
	if len(body) < 6 {
		return 0, ""
	}
	code := int32(binary.BigEndian.Uint32(body[0:4]))
	msg := cassandraShortStringAt(body, 4)
	return code, msg
}

// cassandraShortStringAt 读 [short string]（2 字节长度 + UTF-8），越界返回空串。
func cassandraShortStringAt(body []byte, off int) string {
	if off < 0 || off+2 > len(body) {
		return ""
	}
	n := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if n <= 0 || off+n > len(body) {
		return ""
	}
	return string(body[off : off+n])
}

// cassandraParseReleaseVersion 结构化解析 RESULT(ROWS) 取第一行第一列。
//
// 解析顺序必须严格按协议：kind → flags → column_count → [paging_state] →
// 列描述（含 4.x 的 global_tables_spec 合并）→ 行数据。任何一步越界都返回 false，
// 由调用方决定是否退化成字符串扫描，绝不 panic。
func cassandraParseReleaseVersion(body []byte) (string, bool) {
	if len(body) < 8 {
		return "", false
	}
	if binary.BigEndian.Uint32(body[0:4]) != 2 { // kind=2 才是 ROWS
		return "", false
	}
	off := 4
	flags := binary.BigEndian.Uint32(body[off : off+4])
	off += 4
	cols := int(binary.BigEndian.Uint32(body[off : off+4]))
	off += 4
	if cols <= 0 || cols > 4096 {
		return "", false
	}

	if flags&cassandraFlagHasMore != 0 {
		if off+4 > len(body) {
			return "", false
		}
		pn := int(int32(binary.BigEndian.Uint32(body[off : off+4])))
		off += 4
		if pn < 0 || off+pn > len(body) {
			return "", false
		}
		off += pn
	}
	if flags&cassandraFlagNoMeta != 0 {
		return "", false // 没有列描述，无法定位列
	}

	global := flags&cassandraFlagGlobalSpec != 0
	for i := 0; i < cols; i++ {
		if global && i == 0 || !global {
			// keyspace 名 + 表名（global 时只出现一次）
			for k := 0; k < 2; k++ {
				if _, next, ok := cassandraReadShortString(body, off); ok {
					off = next
				} else {
					return "", false
				}
			}
		}
		// 列名
		if _, next, ok := cassandraReadShortString(body, off); ok {
			off = next
		} else {
			return "", false
		}
		// 列类型（option）
		next, ok := cassandraSkipType(body, off)
		if !ok {
			return "", false
		}
		off = next
	}

	// 第一行第一列：release_version 是 varchar → [bytes]
	if off+4 > len(body) {
		return "", false
	}
	n := int(int32(binary.BigEndian.Uint32(body[off : off+4])))
	off += 4
	if n <= 0 || off+n > len(body) {
		return "", false
	}
	v := string(body[off : off+n])
	if !cassandraVersionLike(v) {
		return "", false
	}
	return v, true
}

// cassandraReadShortString 读 [short string]，返回值和新的偏移。
func cassandraReadShortString(body []byte, off int) (string, int, bool) {
	if off+2 > len(body) {
		return "", off, false
	}
	n := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if n <= 0 || off+n > len(body) {
		return "", off, false
	}
	return string(body[off : off+n]), off + n, true
}

// cassandraSkipType 跳过列类型描述：原生标量无附加字节，集合/自定义类型递归。
// UDT(0x0030) 结构复杂且 release_version 用不到，直接判失败，避免写出错误的偏移。
func cassandraSkipType(body []byte, off int) (int, bool) {
	if off+2 > len(body) {
		return off, false
	}
	id := binary.BigEndian.Uint16(body[off : off+2])
	off += 2
	switch id {
	case 0x0000: // custom: [string] class
		_, next, ok := cassandraReadShortString(body, off)
		return next, ok
	case 0x0020, 0x0022: // list / set：一个嵌套类型
		return cassandraSkipType(body, off)
	case 0x0021: // map：两个嵌套类型
		next, ok := cassandraSkipType(body, off)
		if !ok {
			return off, false
		}
		return cassandraSkipType(body, next)
	case 0x0030: // UDT
		return off, false
	}
	return off, true
}

// cassandraVersionLike 判断字符串是否形如 3.11.4 / 4.0.0（只由数字与点组成，含点）。
func cassandraVersionLike(s string) bool {
	if len(s) < 3 || len(s) > 32 {
		return false
	}
	dot := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] >= '0' && s[i] <= '9':
		case s[i] == '.':
			dot = true
		default:
			return false
		}
	}
	return dot
}

// cassandraScanVersion 兜底：在 RESULT 帧里找最长的"版本号样式"子串。
// 只在结构化解析失败时用，结果作为"疑似"写进 data，不给结论。
func cassandraScanVersion(body []byte) string {
	best := ""
	cur := make([]byte, 0, 16)
	flush := func() {
		if cassandraVersionLike(string(cur)) && len(cur) > len(best) {
			best = string(cur)
		}
		cur = cur[:0]
	}
	for _, b := range body {
		if (b >= '0' && b <= '9') || b == '.' {
			cur = append(cur, b)
			continue
		}
		flush()
	}
	flush()
	return best
}

// cassandraIsNetErr 网络层错误计入熔断，协议错误按普通失败处理。
func cassandraIsNetErr(err error) bool {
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

func init() { plugin.Register(cassandraPlugin{}) }
