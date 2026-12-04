package plugins

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"Lscan/internal/plugin"
)

// nfsPlugin 检测 NFS 导出目录未授权访问。
//
// 为什么需要这个插件：NFS 默认按客户端 IP 授权，配置文件里写个 "*" 或整段内网
// CIDR 就能让任何人挂载；更常见的是只写了个"看起来像限制"的通配符，结果把
// /、/home、数据库数据目录、K8s 的 etcd 数据全都导了出去。挂载后以 root
// （no_root_squash 时）或 nobody 身份直接读写文件，等于拿到了文件系统级的
// 读写权限，而且不需要任何口令。
//
// 判定关键点：NFS 基于 ONC RPC。判定服务是否存在用最轻的 NULL 调用（proc=0），
// 只要回复是 REPLY + MSG_ACCEPTED 就说明该程序在该端口上在线；真正的价值在于
// 再问一次 MOUNT 程序的 EXPORT（proc=5），它会直接把导出路径和允许的客户端
// 列表吐出来——这才是渗透人员真正需要的"能挂什么"。
//
// 全部报文用 encoding/binary 手工拼：引入第三方 RPC 库只为一个 40 字节的固定
// 头代价太大，而且会绕开 c.Dialer（socks5/限速/ctx 取消全部失效）。
type nfsPlugin struct{}

func (nfsPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "nfs",
		Kind:          plugin.KindVuln,
		Description:   "NFS Exports 未授权访问检测",
		Ports:         []int{2049},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"storage", "unauth", "rpc"},
	}
}

func (nfsPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[NFS] %s 端口未开放", c.Target.Addr())
		return nil
	}

	// 协议第一步：用 NULL 调用确认 NFS 程序在线。
	// 先试 v3（生产环境绝大多数），失败再试 v4；v4 只走 2049 且不再需要 MOUNT，
	// 所以版本结果会决定后面还要不要问 MOUNT。
	var detected uint32
	for _, vers := range []uint32{3, 4} {
		resp, err := nfsCall(c, c.Target.Addr(), 100003, vers, 0, nil)
		if err != nil {
			c.Log.Debug("[NFS] %s NFSv%d NULL 调用失败: %v", c.Target.Addr(), vers, err)
			continue
		}
		if !nfsAccepted(resp) {
			c.Log.Debug("[NFS] %s NFSv%d NULL 回复非 MSG_ACCEPTED", c.Target.Addr(), vers)
			continue
		}
		detected = vers
		break
	}
	if detected == 0 {
		c.Miss("[NFS] %s 未响应 NFS NULL 调用", c.Target.Addr())
		return nil
	}

	name := fmt.Sprintf("NFSv%d", detected)
	data := map[string]any{"version": detected}

	// 协议第二步：问 MOUNT 程序的 EXPORT，拿导出路径。
	// NFSv4 把导出信息并入了 NFS 协议本身，MOUNT(v3) 通常不再监听，解析不到就降级。
	var exports []string
	if detected == 3 {
		mountPort := nfsMountPort(c)
		data["mount_port"] = mountPort
		addr := net.JoinHostPort(c.Target.Host, strconv.Itoa(mountPort))
		if resp, err := nfsCall(c, addr, 100005, 3, 5, nil); err == nil {
			exports = nfsParseExports(resp)
		} else {
			c.Log.Debug("[NFS] %s MOUNT EXPORT 调用失败: %v", c.Target.Addr(), err)
		}
	}
	if len(exports) > 0 {
		data["exports"] = exports
		c.Vuln(plugin.SeverityHigh, "NFS Exports 未授权访问",
			fmt.Sprintf("%s %s 可被未授权访问，导出目录：%s", c.Target.Addr(), name, strings.Join(exports, ", ")),
			data)
		return nil
	}

	// 导出列表解析不出来时只报"服务可达"：这仍然说明 2049 对当前来源开放，
	// 但不能断言具体导出了什么，交给人工 showmount -e / rpcinfo 复核
	c.Vuln(plugin.SeverityHigh, "NFS 服务未授权访问",
		fmt.Sprintf("%s %s 对当前来源可访问（导出列表未解析出来，可用 showmount -e 复核）", c.Target.Addr(), name),
		data)
	return nil
}

// nfsCall 发一次 ONC RPC CALL（AUTH_NULL 凭据），返回原始回复。
//
// 报文头固定 40 字节：XID(4) + msg_type=0(4) + rpcvers=2(4) + prog(4) +
// vers(4) + proc(4) + cred{flavor=0,len=0}(8) + verf{flavor=0,len=0}(8)。
func nfsCall(c *plugin.Context, addr string, prog, vers, proc uint32, args []byte) ([]byte, error) {
	req := make([]byte, 40, 40+len(args))
	binary.BigEndian.PutUint32(req[0:4], nfsXID)
	binary.BigEndian.PutUint32(req[4:8], 0) // msg_type: CALL
	binary.BigEndian.PutUint32(req[8:12], 2)
	binary.BigEndian.PutUint32(req[12:16], prog)
	binary.BigEndian.PutUint32(req[16:20], vers)
	binary.BigEndian.PutUint32(req[20:24], proc)
	// cred: AUTH_NULL(0) + 长度 0
	binary.BigEndian.PutUint32(req[24:28], 0)
	binary.BigEndian.PutUint32(req[28:32], 0)
	// verf: AUTH_NULL(0) + 长度 0
	binary.BigEndian.PutUint32(req[32:36], 0)
	binary.BigEndian.PutUint32(req[36:40], 0)
	req = append(req, args...)

	// 每次调用都用新连接：RPC 无状态，复用一个连接只会让超时/半关闭状态互相污染
	conn, err := c.Dialer.DialCtx(c.Ctx, addr, c.Timeout())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := writeWithDeadline(conn, req, c.Timeout()); err != nil {
		return nil, err
	}
	// RPC 服务端不会主动关连接，readAll 会等到超时；拿到部分数据就算成功
	resp, err := readAll(conn, 8192, c.Timeout())
	if len(resp) == 0 && err != nil {
		return nil, err
	}
	return resp, nil
}

// nfsXID 固定事务 ID。RPC 只要求请求与回复匹配，这里单个连接一问一答，
// 用常量即可避免引入随机源。
const nfsXID uint32 = 0x4c534300

// nfsAccepted 判断 RPC 回复是否为 REPLY + MSG_ACCEPTED
func nfsAccepted(resp []byte) bool {
	if len(resp) < 12 {
		return false
	}
	return binary.BigEndian.Uint32(resp[4:8]) == 1 && // msg_type: REPLY
		binary.BigEndian.Uint32(resp[8:12]) == 0 // reply_stat: MSG_ACCEPTED
}

// nfsReplyOffset 跳过 RPC 回复头和 verifier，返回业务数据的起始偏移
func nfsReplyOffset(resp []byte) (int, bool) {
	if !nfsAccepted(resp) || len(resp) < 24 {
		return 0, false
	}
	verfLen := int(binary.BigEndian.Uint32(resp[16:20]))
	off := 20 + verfLen
	if off > len(resp) {
		return 0, false
	}
	return off, true
}

// nfsMountPort 通过 portmapper(111) 的 GETPORT 查 mountd 实际端口。
//
// 为什么必须查：mountd 是随机端口注册到 rpcbind 的，硬编码 20048 只在部分发行版
// 上成立。查不到就退回 20048（现代 nfs-utils 的默认值）。
func nfsMountPort(c *plugin.Context) int {
	args := make([]byte, 16)
	binary.BigEndian.PutUint32(args[0:4], 100005) // mountd
	binary.BigEndian.PutUint32(args[4:8], 3)      // v3
	binary.BigEndian.PutUint32(args[8:12], 6)     // IPPROTO_TCP
	binary.BigEndian.PutUint32(args[12:16], 0)    // 查到的端口

	resp, err := nfsCall(c, net.JoinHostPort(c.Target.Host, "111"), 100000, 2, 3, args)
	if err != nil {
		c.Log.Debug("[NFS] %s portmapper GETPORT 失败: %v", c.Target.Addr(), err)
		return 20048
	}
	off, ok := nfsReplyOffset(resp)
	if !ok || off+4 > len(resp) {
		return 20048
	}
	port := int(binary.BigEndian.Uint32(resp[off : off+4]))
	if port <= 0 || port > 65535 {
		return 20048
	}
	return port
}

// nfsParseExports 解析 MOUNT v3 EXPORT 回复里的导出列表。
//
// 结构：exports(bool) 之后跟着一串 { dirpath(string), groups(string) }，
// 以 follow=false 结束。string 是 4 字节长度 + 内容 + 4 字节对齐填充。
func nfsParseExports(resp []byte) []string {
	off, ok := nfsReplyOffset(resp)
	if !ok || off+4 > len(resp) {
		return nil
	}
	if binary.BigEndian.Uint32(resp[off:off+4]) == 0 {
		return nil // 服务端没有导出任何目录
	}
	off += 4

	var out []string
	for i := 0; i < 128 && off+4 <= len(resp); i++ {
		if binary.BigEndian.Uint32(resp[off:off+4]) == 0 {
			break
		}
		off += 4
		dir, next, ok := nfsReadString(resp, off)
		if !ok {
			break
		}
		off = next
		groups, next2, ok2 := nfsReadString(resp, off)
		if ok2 {
			off = next2
		}
		if groups != "" {
			dir += " (" + groups + ")"
		}
		out = append(out, truncate(dir, 200))
	}
	return out
}

// nfsReadString 读一个 XDR string，返回内容与下一个偏移（已跳过 4 字节对齐填充）
func nfsReadString(b []byte, off int) (string, int, bool) {
	if off+4 > len(b) {
		return "", off, false
	}
	n := int(binary.BigEndian.Uint32(b[off : off+4]))
	off += 4
	if n < 0 || n > 4096 || off+n > len(b) {
		return "", off, false
	}
	v := string(b[off : off+n])
	// XDR 要求 4 字节对齐
	off += (n + 3) &^ 3
	if off > len(b) {
		off = len(b)
	}
	return v, off, true
}

func init() { plugin.Register(nfsPlugin{}) }
