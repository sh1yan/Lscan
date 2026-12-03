package plugins

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"Lscan/pkg/gosnmp"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

// snmpPlugin SNMP 团体名（community）探测 + 系统信息读取（UDP 161）。
//
// 与老版本 systemapp.SnmpAttack 的差异：
//  1. 老版本直接用 gosnmp.Default 这个包级全局单例，只改 Target/Port/Community，
//     并发扫多个目标时字段互相覆盖（A 目标的 community 被 B 目标改掉），结果串台；
//     这里每次尝试都 new 一个独立 GoSNMP，Target/Port/Community/Timeout/Retries 全部显式赋值，
//     用完立即 Close；
//  2. 老版本用 lc.UserDict["smb"] 当团体名字典（复制粘贴 bug），这里用 config.Users("snmp")；
//  3. 团体名本身就是"账号"，不能和密码字典做笛卡尔积（否则 3 个团体名 × 60 个密码 = 180 次无意义探测），
//     所以这里不走 runBrute（它固定 users × passwords），而是直接把团体名当 users、
//     用单个空密码驱动同一个爆破引擎，保留并发/限速/命中即停；
//  4. 老版本 Get 失败也照样输出"爆破失败"，并在成功后又落一条失败日志；这里每个分支只有一个终态。
//
// 说明：gosnmp 内部自持 UDP socket（不提供注入 net.Conn 的入口），因此超时/重传在此显式设置，
// 全局速率仍由 c.Brute 的限速器约束。
type snmpPlugin struct{}

const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidSysContact  = "1.3.6.1.2.1.1.4.0"
	oidSysLocation = "1.3.6.1.2.1.1.6.0"
)

func (snmpPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "snmp",
		Kind:          plugin.KindAuth,
		Description:   "SNMP 团体名探测 + 系统信息读取",
		UDPPorts:      []int{161},
		DefaultUsers:  config.Users("snmp"),
		DefaultAttack: true,
		RequiresPort:  false,
		Tags:          []string{"legacy", "udp"},
	}
}

func (snmpPlugin) Run(c *plugin.Context) error {
	communities := c.Users()
	if len(communities) == 0 {
		c.Miss("[SNMP] %s 团体名字典为空", c.Target.Addr())
		return nil
	}
	port := c.Target.Port
	if port == 0 {
		port = 161
	}
	c.Log.Debug("[SNMP] %s 开始团体名探测（候选 %d 个）", c.Target.Addr(), len(communities))

	res := c.Brute.Run(c.Ctx, communities, []string{""}, brute.Options{
		Threads:  c.Threads(),
		Progress: bruteProgress(c, "SNMP"),
	}, func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return false, nil, err
		}
		return snmpProbe(c, port, cred.User)
	})
	if !res.Hit {
		c.Miss("[SNMP] %s 未发现可读团体名", c.Target.Addr())
		return nil
	}

	data := res.Data
	if data == nil {
		data = map[string]any{}
	}
	data["port"] = port
	community, _ := data["community"].(string)

	detail := fmt.Sprintf("团体名 %q 可读", community)
	for _, kv := range []struct{ key, label string }{
		{"sysdescr", "系统描述"},
		{"sysname", "系统名称"},
		{"syslocation", "位置"},
	} {
		if v, _ := data[kv.key].(string); v != "" {
			detail += fmt.Sprintf("，%s %s", kv.label, truncate(v, 80))
		}
	}
	c.Log.Success("[SNMP] %s 命中团体名 %q", c.Target.Addr(), community)
	c.Auth("SNMP 团体名可读", detail, data)
	return nil
}

func init() { plugin.Register(snmpPlugin{}) }

// snmpProbe 用单个团体名做一次 GET 探测
func snmpProbe(c *plugin.Context, port int, community string) (bool, map[string]any, error) {
	timeout := c.Timeout()
	switch {
	case timeout <= 0:
		timeout = 2 * time.Second
	case timeout > 3*time.Second:
		// UDP 无连接，重传叠加太久会把整本字典拖死
		timeout = 3 * time.Second
	}

	// gosnmp 已 vendor 到 pkg/gosnmp 并加了 DialFunc 钩子：
	// Connect() 内部不再自己 net.Dial，而是回调这里。
	// UDP 走 c.Dialer.DialUDP —— 配置了 socks5 时会自动使用 UDP ASSOCIATE，
	// 直连时就是普通 UDP socket，两者都受全局限速约束。
	g := &gosnmp.GoSNMP{
		Target:    c.Target.Host,
		Port:      uint16(port),
		Community: community,
		Version:   gosnmp.Version2c,
		Timeout:   timeout,
		Retries:   1,
		Transport: "udp",
		Context:   c.Ctx,
		Logger:    gosnmp.NewLogger(snmpQuietLogger{}),
		DialFunc: func(network, address string) (net.Conn, error) {
			if strings.HasPrefix(network, "tcp") {
				return c.Dialer.DialCtx(c.Ctx, address, timeout)
			}
			return c.Dialer.DialUDPCtx(c.Ctx, address, timeout)
		},
	}
	if err := g.Connect(); err != nil {
		return false, nil, err
	}
	defer func() {
		if g.Conn != nil {
			_ = g.Conn.Close()
		}
	}()

	pkt, err := g.Get([]string{oidSysDescr, oidSysName, oidSysContact, oidSysLocation})
	if err != nil {
		return false, nil, err
	}
	if pkt == nil || pkt.Error != gosnmp.NoError || len(pkt.Variables) == 0 {
		return false, nil, nil
	}

	desc := snmpString(pkt, oidSysDescr)
	name := snmpString(pkt, oidSysName)
	contact := snmpString(pkt, oidSysContact)
	location := snmpString(pkt, oidSysLocation)
	if desc == "" && name == "" && contact == "" && location == "" {
		return false, nil, nil
	}

	data := map[string]any{"community": community}
	if desc != "" {
		data["sysdescr"] = truncate(desc, 200)
	}
	if name != "" {
		data["sysname"] = truncate(name, 120)
	}
	if contact != "" {
		data["syscontact"] = truncate(contact, 120)
	}
	if location != "" {
		data["syslocation"] = truncate(location, 120)
	}
	return true, data, nil
}

// snmpQuietLogger 静默 gosnmp 的重试/调试输出（默认会打到 stdout）
type snmpQuietLogger struct{}

func (snmpQuietLogger) Print(v ...interface{})                 {}
func (snmpQuietLogger) Printf(format string, v ...interface{}) {}

// snmpString 从响应中取指定 OID 的字符串值
func snmpString(pkt *gosnmp.SnmpPacket, oid string) string {
	if pkt == nil {
		return ""
	}
	want := strings.TrimPrefix(oid, ".")
	for _, v := range pkt.Variables {
		// gosnmp 返回的 OID 带前导点（".1.3.6.1.2.1.1.1.0"），这里统一去掉再比较
		if !strings.HasPrefix(strings.TrimPrefix(v.Name, "."), want) {
			continue
		}
		switch val := v.Value.(type) {
		case string:
			return strings.TrimSpace(val)
		case []byte:
			return strings.TrimSpace(string(val))
		case nil:
			return ""
		default:
			s := strings.TrimSpace(fmt.Sprintf("%v", val))
			// 设备对不存在的 OID 会回 NoSuchObject/NoSuchInstance
			if strings.HasPrefix(s, "No Such") {
				return ""
			}
			return s
		}
	}
	return ""
}
