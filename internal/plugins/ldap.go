package plugins

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/plugin"
)

// ldapPlugin 检测 LDAP 匿名绑定与 simple bind 弱口令。
//
// 为什么需要这个插件：域环境里 LDAP（389）几乎一定对外可达，而它的访问控制
// 常常只做了"能连就行"——匿名绑定开着的话，任何人都能用 base 搜索枚举整个
// 目录：用户名、邮箱、部门、组关系、甚至部分机器的描述字段里写着初始口令。
// 这等于免登录拿到了域内人员清单，是后续口令喷洒/社工的完美起点。而 LDAP
// 的 simple bind 又是明文口令，弱口令一旦命中就是域内一个真实账号。
//
// 判定关键点：
//  1. 匿名绑定：BindRequest 里 DN 与口令都为空，BindResponse 的 resultCode==0
//     即成功——这是协议层面的确定结论，不是"猜"。
//  2. 顺带读 RootDSE（base="" scope=0 的 namingContexts）：它直接告诉渗透人员
//     这台是哪个域/哪些后缀，比任何指纹都准，成本只有一次查询。
//
// 为什么手写 BER 而不用 github.com/go-ldap/ldap：本仓库 go.mod 里没有这个依赖，
// 为一个 Bind + 一次 Search 引入整个库并改动 go.mod 不划算（而且有同事在并行改
// 共享文件）。LDAP 报文是标准 BER，这里只用几百行覆盖需要的两种操作，
// 既可控也能走 c.Dialer（socks5/限速/ctx 取消全部生效）。
type ldapPlugin struct{}

// ldapDefaultUsers 默认账号。AD 里常见的是 administrator；OpenLDAP 的目录管理员
// 一般写成 cn=admin，这里两种形态都放进去（绑定名最终由 ldapBindDN 决定）。
var ldapDefaultUsers = []string{"admin", "administrator", "ldap", "root", "cn=admin", "manager"}

func (ldapPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "ldap",
		Kind:          plugin.KindAuth,
		Description:   "LDAP 匿名绑定 / 弱口令检测（含 RootDSE 域信息）",
		Ports:         []int{389},
		DefaultUsers:  ldapDefaultUsers,
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"ad", "directory", "unauth"},
	}
}

func (ldapPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[LDAP] %s 端口未开放", c.Target.Addr())
		return nil
	}

	// 第一步：匿名绑定 + RootDSE。成功即高危结论，不必再跑字典
	anon, contexts, err := ldapAnonymousProbe(c)
	if err != nil {
		c.Log.Debug("[LDAP] %s 匿名绑定失败: %v", c.Target.Addr(), err)
	}
	if anon {
		data := map[string]any{"mode": "anonymous"}
		if len(contexts) > 0 {
			data["naming_contexts"] = contexts
		}
		detail := fmt.Sprintf("%s 允许匿名绑定，可匿名搜索整个目录（用户/组/邮件等属性）", c.Target.Addr())
		if len(contexts) > 0 {
			detail += fmt.Sprintf("；namingContexts=%s", strings.Join(contexts, ","))
		}
		c.Auth("LDAP 匿名绑定", detail, data)
		return nil
	}

	// 第二步：匿名关闭时才走 simple bind 字典
	res := runBrute(c, "LDAP", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		ok, rc, diag, err := ldapSimpleBind(c, cred.User, cred.Pass)
		if err != nil {
			// 连接/超时/解析失败：这次尝试没有结论，交给引擎计入熔断
			return false, nil, brute.Network(err)
		}
		if ok {
			data := map[string]any{"user": cred.User, "pass": cred.Pass}
			if d := strings.TrimSpace(c.Domain()); d != "" {
				data["domain"] = d
				data["bind_dn"] = ldapBindDN(c, cred.User)
			}
			return true, data, nil
		}
		// resultCode 49 = invalidCredentials，是最正常的"密码不对"
		if rc != 49 {
			c.Log.Debug("[LDAP] %s 绑定 %s 返回 resultCode=%d %s", c.Target.Addr(), cred.User, rc, truncate(diag, 80))
		}
		return false, nil, nil
	})

	if res.Hit {
		c.Auth("LDAP 弱口令",
			fmt.Sprintf("%s 命中凭据 %s（可读取目录内容）", c.Target.Addr(), ldapBindDN(c, res.Cred.User)),
			res.Data)
	} else {
		c.Miss("[LDAP] %s 未命中（已尝试 %d 组）", c.Target.Addr(), res.Tried)
	}
	return nil
}

// ldapAnonymousProbe 尝试匿名绑定；成功后在同一个连接上读 RootDSE 的 namingContexts。
//
// 复用同一条连接是因为匿名会话本身就是"未授权"的证明，没必要再握手一次；
// 读 RootDSE 失败不影响匿名绑定的结论，只是少一条附加信息。
func ldapAnonymousProbe(c *plugin.Context) (bool, []string, error) {
	conn, err := dial(c)
	if err != nil {
		return false, nil, err
	}
	defer conn.Close()
	timeout := c.Timeout()

	// 协议第一步：BindRequest version=3，DN 与口令都为空 = 匿名
	if err := writeWithDeadline(conn, ldapBuildBindRequest(1, "", ""), timeout); err != nil {
		return false, nil, err
	}
	msg, err := ldapReadMessage(conn, 64*1024, timeout)
	if err != nil {
		return false, nil, fmt.Errorf("读 BindResponse 失败: %w", err)
	}
	rc, diag := ldapBindResult(msg)
	if rc != 0 {
		return false, nil, fmt.Errorf("resultCode=%d %s", rc, truncate(diag, 100))
	}

	// 协议第二步：在已建立的匿名会话上做一次 base 搜索读 RootDSE
	return true, ldapRootDSE(conn, timeout), nil
}

// ldapSimpleBind 用给定账号口令做一次 simple bind。返回是否成功、resultCode 与诊断信息。
func ldapSimpleBind(c *plugin.Context, user, pass string) (bool, int, string, error) {
	conn, err := dial(c)
	if err != nil {
		return false, -1, "", err
	}
	defer conn.Close()
	timeout := c.Timeout()

	if err := writeWithDeadline(conn, ldapBuildBindRequest(1, ldapBindDN(c, user), pass), timeout); err != nil {
		return false, -1, "", err
	}
	msg, err := ldapReadMessage(conn, 64*1024, timeout)
	if err != nil {
		return false, -1, "", fmt.Errorf("读 BindResponse 失败: %w", err)
	}
	rc, diag := ldapBindResult(msg)
	if rc < 0 {
		return false, -1, "", fmt.Errorf("BindResponse 解析失败")
	}
	return rc == 0, rc, diag, nil
}

// ldapBindDN 生成绑定名。
//
// 配了 -domain 时用 AD 的 UPN 形式（user@domain），而不是 DOMAIN\user：
// LDAP 的 simple bind 把绑定名当作 DN 原样提交，反斜杠在 BER 里没有任何特殊
// 含义但会污染日志与后续查询；AD 原生支持 UPN，语义与 DOMAIN\user 等价，
// 且对 OpenLDAP 以外的目录服务兼容性更好。没配域时按用户给的原样提交，
// 这样同样能命中 OpenLDAP 的 cn=admin,dc=... 这类完整 DN。
func ldapBindDN(c *plugin.Context, user string) string {
	user = strings.TrimSpace(user)
	if user == "" || strings.Contains(user, "=") || strings.Contains(user, "@") {
		return user
	}
	if d := strings.TrimSpace(c.Domain()); d != "" {
		return user + "@" + d
	}
	return user
}

// ldapRootDSE 读 RootDSE（base="", scope=0）的 namingContexts 属性。
//
// namingContexts 是这台目录服务承载的所有后缀，也就是"它是哪个域"的直接答案；
// AD 上通常是一个 DC=corp,DC=local 形式的后缀，OpenLDAP 上是 dc=example,dc=com。
func ldapRootDSE(conn net.Conn, timeout time.Duration) []string {
	if err := writeWithDeadline(conn, ldapBuildSearchRequest(2), timeout); err != nil {
		return nil
	}
	var out []string
	// 搜索结果可能是多条 Entry + 一条 Done，最多读 16 条防止对端异常时打转
	for i := 0; i < 16; i++ {
		msg, err := ldapReadMessage(conn, 1<<20, timeout)
		if err != nil {
			return out
		}
		out = append(out, ldapNamingContexts(msg)...)
		if ldapSearchDone(msg) {
			break
		}
	}
	return out
}

// ldapBuildBindRequest 构造 BindRequest：
//
//	LDAPMessage{ messageID, [APPLICATION 0] SEQUENCE { version INTEGER, name LDAPDN, [0] simple password } }
func ldapBuildBindRequest(msgID int, dn, password string) []byte {
	body := []byte{0x02, 0x01, 0x03} // version = 3
	body = append(body, ldapTLV(0x04, []byte(dn))...)
	body = append(body, ldapTLV(0x80, []byte(password))...)
	op := ldapTLV(0x60, body)
	return ldapTLV(0x30, append(ldapTLV(0x02, []byte{byte(msgID)}), op...))
}

// ldapBuildSearchRequest 构造 RootDSE 搜索：
//
//	SearchRequest{ base="", scope=base(0), derefAliases=never(0), sizeLimit=1,
//	               timeLimit=5, typesOnly=false, filter=(objectClass=*), attrs={namingContexts} }
//
// (objectClass=*) 的 present 过滤器是上下文标签 0x87，比写一个 equalityMatch
// 短得多，且对 RootDSE 这种没有 schema 的入口最稳妥。
func ldapBuildSearchRequest(msgID int) []byte {
	var body []byte
	body = append(body, ldapTLV(0x04, nil)...)                   // baseObject: ""
	body = append(body, ldapTLV(0x0a, []byte{0x00})...)          // scope: base
	body = append(body, ldapTLV(0x0a, []byte{0x00})...)          // derefAliases: never
	body = append(body, ldapTLV(0x02, []byte{0x01})...)          // sizeLimit: 1
	body = append(body, ldapTLV(0x02, []byte{0x05})...)          // timeLimit: 5s
	body = append(body, ldapTLV(0x01, []byte{0x00})...)          // typesOnly: false
	body = append(body, ldapTLV(0x87, []byte("objectClass"))...) // filter: (objectClass=*)
	body = append(body, ldapTLV(0x30, ldapTLV(0x04, []byte("namingContexts")))...)
	return ldapTLV(0x30, append(ldapTLV(0x02, []byte{byte(msgID)}), ldapTLV(0x63, body)...))
}

// ldapTLV 编码一个 BER TLV（单字节标签 + 短/长形式长度）
func ldapTLV(tag byte, body []byte) []byte {
	out := make([]byte, 0, len(body)+4)
	out = append(out, tag)
	n := len(body)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

// ldapParseTLV 解析一个 BER TLV，返回标签、内容与剩余字节
func ldapParseTLV(b []byte) (tag byte, val []byte, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	i := 1
	l := int(b[i])
	i++
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 3 || len(b) < i+n {
			return 0, nil, nil, false
		}
		l = 0
		for k := 0; k < n; k++ {
			l = l<<8 | int(b[i+k])
		}
		i += n
	}
	if l < 0 || len(b) < i+l {
		return 0, nil, nil, false
	}
	return tag, b[i : i+l], b[i+l:], true
}

// ldapItem 一个 BER 子元素
type ldapItem struct {
	Tag byte
	Val []byte
}

// ldapItems 把一段 BER 内容拆成子元素序列（不递归）
func ldapItems(buf []byte) []ldapItem {
	var out []ldapItem
	for len(buf) > 0 {
		tag, val, rest, ok := ldapParseTLV(buf)
		if !ok {
			break
		}
		out = append(out, ldapItem{Tag: tag, Val: val})
		buf = rest
	}
	return out
}

// ldapBindResult 从 BindResponse 里取 resultCode 与 diagnosticMessage。
// resultCode 是 ENUMERATED(0x0a)；matchedDN 与 diagnosticMessage 都是 OCTET STRING，
// 循环里保留最后一个即诊断信息（前者通常为空）。
func ldapBindResult(msg []byte) (int, string) {
	_, body, _, ok := ldapParseTLV(msg)
	if !ok {
		return -1, ""
	}
	for _, item := range ldapItems(body) {
		if item.Tag != 0x61 { // BindResponse
			continue
		}
		rc := -1
		diag := ""
		for _, sub := range ldapItems(item.Val) {
			switch sub.Tag {
			case 0x0a:
				if len(sub.Val) > 0 {
					rc = int(sub.Val[0])
				}
			case 0x04:
				diag = string(sub.Val)
			}
		}
		return rc, diag
	}
	return -1, ""
}

// ldapSearchDone 是否是 SearchResultDone（APPLICATION 5 = 0x65）
func ldapSearchDone(msg []byte) bool {
	_, body, _, ok := ldapParseTLV(msg)
	if !ok {
		return false
	}
	for _, item := range ldapItems(body) {
		if item.Tag == 0x65 {
			return true
		}
	}
	return false
}

// ldapNamingContexts 从 SearchResultEntry 里取 namingContexts 的值。
//
// 结构：Entry{ objectName, attributes SEQUENCE OF PartialAttribute }
// PartialAttribute{ type, vals SET OF OCTET STRING }
func ldapNamingContexts(msg []byte) []string {
	_, body, _, ok := ldapParseTLV(msg)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range ldapItems(body) {
		if item.Tag != 0x64 { // SearchResultEntry
			continue
		}
		for _, part := range ldapItems(item.Val) {
			if part.Tag != 0x30 { // attributes 序列
				continue
			}
			for _, pa := range ldapItems(part.Val) {
				if pa.Tag != 0x30 { // PartialAttribute
					continue
				}
				fields := ldapItems(pa.Val)
				if len(fields) < 2 || fields[0].Tag != 0x04 {
					continue
				}
				if !strings.EqualFold(strings.TrimSpace(string(fields[0].Val)), "namingContexts") {
					continue
				}
				for _, v := range ldapItems(fields[1].Val) { // SET OF values
					if v.Tag == 0x04 && len(v.Val) > 0 {
						out = append(out, truncate(string(v.Val), 200))
					}
				}
			}
		}
	}
	return out
}

// ldapReadMessage 按 BER 头读一条完整 LDAPMessage。
//
// LDAP 在 TCP 上不分帧，也没有分隔符，只能靠 BER 头里的长度字段界定一条消息；
// 用 readAll 读会一直等到对端关闭（LDAP 服务端不会关），因此必须精确读。
func ldapReadMessage(conn net.Conn, max int, timeout time.Duration) ([]byte, error) {
	hdr, err := ldapReadN(conn, 2, timeout)
	if err != nil {
		return nil, err
	}
	header := []byte{hdr[0], hdr[1]}
	l := int(hdr[1])
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 {
			return nil, fmt.Errorf("LDAP 长度字段非法")
		}
		lb, err := ldapReadN(conn, n, timeout)
		if err != nil {
			return nil, err
		}
		header = append(header, lb...)
		l = 0
		for _, b := range lb {
			l = l<<8 | int(b)
		}
	}
	if l <= 0 || l > max {
		return nil, fmt.Errorf("LDAP 报文长度异常: %d", l)
	}
	body, err := ldapReadN(conn, l, timeout)
	if err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

// ldapReadN 精确读满 n 字节（common.go 不允改动，这里自带循环读取）
func ldapReadN(conn net.Conn, n int, timeout time.Duration) ([]byte, error) {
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

func init() { plugin.Register(ldapPlugin{}) }
