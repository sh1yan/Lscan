package plugins

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/plugin"
)

// vncPlugin 检测 VNC「无密码访问」。
//
// 为什么需要这个插件：VNC 是运维图省事最常用的远程桌面，部署时把安全类型设成
// None（不认证）只为了内网看屏方便，一旦机器被映射到公网、或攻击者已经进入
// 相邻网段，就能不带任何凭据接管完整桌面会话。桌面里通常还挂着已登录的浏览器、
// 数据库客户端和保存的密码，所以"拿到 VNC 桌面"在很多场景下比拿到一个 shell
// 更值钱。本插件只做协议协商，不发送任何帧缓冲/键鼠事件，对目标无副作用。
//
// 判定关键点：RFB 握手时服务端会主动广播它支持的安全类型列表，列表中只要出现
// 1（None）就说明允许完全无凭据进入。这是唯一可信的判据——"能连上并收到版本串"
// 对任何 VNC 都成立，不能作为结论。
//
// 为什么不做口令爆破：VNC 认证（安全类型 2）走的是 CHALLENGE/RESPONSE——服务端
// 发 16 字节 challenge，客户端用用户口令的前 8 字节做 DES 加密回送。要爆破就得
// 自己实现 VNC 版 DES（位序反转的变种）并逐次完整握手，成本远高于收益；而且
// VNC 普遍没有账号锁定以外的限流，反复失败很容易把服务端连接数打满、影响真实
// 用户。本插件的定位是"未授权访问"这一类高危结论，认证型口令交给 runBrute 的
// 各服务插件更合适，因此这里只上报版本与安全类型，不做爆破。
type vncPlugin struct{}

func (vncPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "vnc",
		Kind:          plugin.KindVuln,
		Description:   "VNC 无密码访问检测",
		Ports:         []int{5900, 5901, 5902, 5903, 5904, 5905},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"remote", "unauth"},
	}
}

func (vncPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[VNC] %s 端口未开放", c.Target.Addr())
		return nil
	}

	version, secTypes, err := vncHandshake(c)
	if err != nil {
		// 协议异常不代表目标有问题，只说明它不是（或不是标准）VNC
		c.Miss("[VNC] %s 握手失败: %v", c.Target.Addr(), err)
		return nil
	}
	c.Log.Debug("[VNC] %s 版本 %s，安全类型 %v", c.Target.Addr(), version, secTypes)

	names := vncSecTypeNames(secTypes)

	// 核心判定：安全类型里出现 1（None）即为无密码访问
	if vncHasNone(secTypes) {
		c.Vuln(plugin.SeverityCritical, "VNC 无密码访问",
			fmt.Sprintf("%s 的 RFB 安全类型包含 None(0x01)，无需任何凭据即可连接并接管桌面", c.Target.Addr()),
			map[string]any{
				"version":        version,
				"security_type":  "None(0x01)",
				"security_types": names,
			})
		return nil
	}

	// 需要认证：仍然值得记录版本与支持的认证方式（老版本 VNC auth、VeNCrypt、
	// SASL 等，对应不同的攻击面），但严重程度只到信息级
	c.Success("VNC 服务（需认证）",
		fmt.Sprintf("%s RFB %s，认证方式：%s", c.Target.Addr(), version, strings.Join(names, "/")),
		map[string]any{
			"version":        version,
			"security_types": names,
		})
	return nil
}

// vncHandshake 完成版本协商并取回服务端支持的安全类型列表。
//
// 返回的 version 形如 "003.008"（去掉 RFB 前缀与换行），types 是安全类型编号。
func vncHandshake(c *plugin.Context) (string, []int, error) {
	conn, err := dial(c)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	timeout := c.Timeout()

	// 协议第一步：VNC 是服务端先开口，固定 12 字节版本串，如 "RFB 003.008\n"
	raw, err := vncReadN(conn, 12, timeout)
	if err != nil {
		return "", nil, fmt.Errorf("读版本串失败: %w", err)
	}
	banner := strings.TrimRight(string(raw), "\r\n")
	if !strings.HasPrefix(banner, "RFB ") {
		return "", nil, fmt.Errorf("非 RFB 响应: %q", truncate(string(raw), 24))
	}
	fields := strings.Fields(banner)
	if len(fields) < 2 {
		return "", nil, fmt.Errorf("版本串格式异常: %q", banner)
	}
	version := fields[1]
	major, minor, ok := vncParseVersion(version)
	if !ok {
		return "", nil, fmt.Errorf("版本号无法解析: %q", version)
	}

	// 协议第二步：客户端回送同一个版本串（服务端据此决定后续报文格式）
	if err := writeWithDeadline(conn, []byte(fields[0]+" "+version+"\n"), timeout); err != nil {
		return "", nil, fmt.Errorf("回送版本失败: %w", err)
	}

	// 协议第三步（分水岭）：3.3 与 3.7+ 的安全类型报文格式完全不同
	//   - 3.3 及更早：4 字节大端 uint32，一次给出"唯一"的安全类型
	//   - 3.7+（含 3.8、Apple 的 003.889、VeNCrypt 的 004.xxx）：1 字节数量 + N 个类型字节
	if major > 3 || (major == 3 && minor > 3) {
		cnt, err := vncReadN(conn, 1, timeout)
		if err != nil {
			return version, nil, fmt.Errorf("读安全类型数量失败: %w", err)
		}
		n := int(cnt[0])
		if n == 0 {
			// 数量为 0 表示服务端拒绝这次连接，后面跟"4 字节原因长度 + 原因"
			reason, _ := vncReadFailureReason(conn, timeout)
			return version, nil, fmt.Errorf("服务端拒绝连接: %s", reason)
		}
		if n > 32 {
			n = 32 // 协议上限远小于此；异常值直接截断，避免被巨量类型拖住
		}
		types, err := vncReadN(conn, n, timeout)
		if err != nil {
			return version, nil, fmt.Errorf("读安全类型列表失败: %w", err)
		}
		out := make([]int, 0, len(types))
		for _, b := range types {
			out = append(out, int(b))
		}
		return version, out, nil
	}

	// 3.3 分支：单个 uint32 安全类型，0 表示拒绝，1=None，2=VNC 认证
	four, err := vncReadN(conn, 4, timeout)
	if err != nil {
		return version, nil, fmt.Errorf("读 3.3 安全类型失败: %w", err)
	}
	st := int(binary.BigEndian.Uint32(four))
	if st == 0 {
		return version, nil, fmt.Errorf("服务端拒绝连接（安全类型 0）")
	}
	return version, []int{st}, nil
}

// vncReadN 精确读满 n 字节。
//
// 为什么不直接用 readAll：VNC 服务端握手后不会关闭连接，readAll 会一直等到
// 读超时才返回，每个目标白等一个超时。为什么不用 common.go 的 readSome：
// 那是一次 Read，可能只拿到半个版本串；common.go 不允许改动，因此这里自带
// 一个循环精确读取的小工具。
func vncReadN(conn net.Conn, n int, timeout time.Duration) ([]byte, error) {
	buf := make([]byte, 0, n)
	for len(buf) < n {
		chunk, err := readSome(conn, n-len(buf), timeout)
		if len(chunk) > 0 {
			buf = append(buf, chunk...)
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// vncReadFailureReason 读取"安全类型数量为 0"之后的原因字符串（4 字节长度 + 内容）
func vncReadFailureReason(conn net.Conn, timeout time.Duration) (string, error) {
	head, err := vncReadN(conn, 4, timeout)
	if err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint32(head))
	if n <= 0 || n > 4096 {
		return "", fmt.Errorf("原因长度异常: %d", n)
	}
	body, err := vncReadN(conn, n, timeout)
	if err != nil {
		return "", err
	}
	return truncate(string(body), 120), nil
}

// vncParseVersion 把 "003.008" 解析成 major/minor
func vncParseVersion(s string) (int, int, bool) {
	parts := strings.SplitN(s, ".", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// vncHasNone 安全类型列表里是否有 1（None）
func vncHasNone(types []int) bool {
	for _, t := range types {
		if t == 1 {
			return true
		}
	}
	return false
}

// vncSecTypeNames 安全类型编号转可读名称，未知编号原样保留
func vncSecTypeNames(types []int) []string {
	out := make([]string, 0, len(types))
	for _, t := range types {
		out = append(out, vncSecTypeName(t))
	}
	return out
}

func vncSecTypeName(t int) string {
	switch t {
	case 0:
		return "Invalid(0)"
	case 1:
		return "None(1)"
	case 2:
		return "VNC Auth(2)"
	case 5:
		return "RA2(5)"
	case 6:
		return "RA2ne(6)"
	case 16:
		return "Tight(16)"
	case 17:
		return "Ultra(17)"
	case 18:
		return "TLS(18)"
	case 19:
		return "VeNCrypt(19)"
	case 20:
		return "SASL(20)"
	case 21:
		return "MD5(21)"
	case 22:
		return "XVP(22)"
	case 30:
		return "Apple(30)"
	default:
		return fmt.Sprintf("Type(%d)", t)
	}
}

func init() { plugin.Register(vncPlugin{}) }
