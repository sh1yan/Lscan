package plugins

import (
	"fmt"
	"strings"

	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

// ActiveMQ 为什么要单独一个插件：
//
// ActiveMQ 默认把三个入口同时暴露给内网——8161 管理台、61613 STOMP、61616 OpenWire，
// 而 5.x 系列出厂配置里这三者的认证往往是"关的"或者只剩 admin/admin。后果不是"读到版本号"
// 这么轻：能连上 broker 就能创建 destination、读走别的应用的业务消息，甚至通过
// STOMP 的 selector 把消息队列当数据库翻。
//
// 判定上踩过两个坑，所以这里不按"端口开=漏"写：
//  1. 8161 登录页本身也返回 200，只有 body 里出现 ActiveMQ 品牌串才算控制台存在；
//     而且未登录时 /admin/ 会 302 到登录页，因此 302 一律不算命中。
//  2. 61616 是二进制 OpenWire，没有文本 banner：服务端要等客户端先说话。
//     主动发坏帧后它回的错误帧里才带 "ActiveMQ" 字样，报文本身不带业务数据，
//     所以命中只用于"确认这是 ActiveMQ 且匿名可对话"，不代表能发消息。
type activemqPlugin struct{}

// activemqStompConnect 是最小合法 STOMP 1.2 CONNECT 帧。
// ActiveMQ 5.x 不带凭据时直接回 CONNECTED；6.x 改为回 ERROR（认证失败），
// 两种响应因此足以区分"未授权"与"需要认证"。
var activemqStompConnect = []byte("CONNECT\naccept-version:1.2\nhost:localhost\n\n\x00")

func (activemqPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "activemq",
		Kind:          plugin.KindVuln,
		Description:   "ActiveMQ 未授权访问检测（Web 控制台/STOMP/OpenWire）",
		Ports:         []int{8161, 61613, 61614, 61616},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"middleware", "unauth", "activemq"},
	}
}

func (activemqPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[ACTIVEMQ] %s 端口未开放", c.Target.Addr())
		return nil
	}
	switch c.Target.Port {
	case 8161:
		return activemqCheckWeb(c)
	case 61616:
		return activemqCheckOpenWire(c)
	default: // 61613 / 61614（以及被改到其它端口的 STOMP）
		return activemqCheckStomp(c)
	}
}

// activemqCheckWeb 判定 8161 控制台是否匿名可读，并顺带确认 fileserver 路径是否存在。
//
// CVE-2016-3088 只在 /fileserver/ 有写权限时成立，而"能不能写"必须真的 PUT 一个
// 文件才知道。本插件刻意不传文件：扫描器在别人机器上留 webshell 是副作用，
// 而且 PUT 成功也可能是只读挂载导致的假阳性。这里只把 /fileserver/upload/ 的
// 状态码记进结果，由人判断是否进一步验证。
func activemqCheckWeb(c *plugin.Context) error {
	base := "http://" + c.Target.Addr()
	url := base + "/admin/"

	// NoRedirect: true —— 未登录访问 /admin/ 时，带 jaas 的部署会 302 到登录页；
	// 如果跟随跳转，登录页同样是 200 且页面里照样有 "ActiveMQ" 字样，就会把
	// "要认证"误判成"未授权"。这里只认控制台本体直接返回的 200。
	res, err := c.HTTP.Get(c.Ctx, url, netx.FetchOptions{Timeout: c.Timeout(), NoRedirect: true})
	if err != nil {
		c.Miss("[ACTIVEMQ] %s 控制台请求失败: %v", c.Target.Addr(), err)
	} else if res == nil {
		c.Miss("[ACTIVEMQ] %s 控制台无响应", c.Target.Addr())
	} else {
		body := strings.ToLower(string(res.Body))
		switch {
		case res.Code == 200 && strings.Contains(body, "activemq"):
			c.Log.Success("[ACTIVEMQ] %s 控制台未授权可读", c.Target.Addr())
			c.Vuln(plugin.SeverityHigh, "ActiveMQ 控制台未授权访问",
				fmt.Sprintf("%s 返回 200 且页面包含 ActiveMQ 标识，未登录即可读取管理台；可尝试默认口令 admin/admin",
					url),
				map[string]any{
					"url":          url,
					"code":         res.Code,
					"default_cred": "admin/admin",
				})
		case res.Code >= 300 && res.Code < 400:
			// 控制台把未认证请求跳去登录页：说明认证在起作用，不算未授权。
			c.Log.Info("[ACTIVEMQ] %s 控制台跳转 %s（需认证）", c.Target.Addr(),
				truncate(res.Header.Get("Location"), 80))
			c.Success("ActiveMQ 控制台需要认证",
				fmt.Sprintf("%s 返回 HTTP %d 跳转到登录页 %s", url, res.Code,
					truncate(res.Header.Get("Location"), 80)),
				map[string]any{"url": url, "code": res.Code})
		case res.Code == 401 || res.Code == 403:
			c.Log.Info("[ACTIVEMQ] %s 控制台存在但需要认证 (HTTP %d)", c.Target.Addr(), res.Code)
			c.Success("ActiveMQ 控制台暴露（需认证）",
				fmt.Sprintf("%s 返回 HTTP %d", url, res.Code),
				map[string]any{"url": url, "code": res.Code})
		default:
			c.Miss("[ACTIVEMQ] %s /admin/ 未命中 (HTTP %d)", c.Target.Addr(), res.Code)
		}
	}

	activemqProbeFileserver(c, base)
	return nil
}

// activemqProbeFileserver 只做路径存在性探测：200/401/403 都记下来，
// 因为 401/403 说明 fileserver 组件在、只是要认证，对后续判断同样有价值。
func activemqProbeFileserver(c *plugin.Context, base string) {
	url := base + "/fileserver/upload/"
	res, err := c.HTTP.Get(c.Ctx, url, netx.FetchOptions{Timeout: c.Timeout()})
	if err != nil || res == nil {
		c.Log.Debug("[ACTIVEMQ] %s /fileserver/upload/ 探测失败: %v", c.Target.Addr(), err)
		return
	}
	if res.Code != 200 && res.Code != 401 && res.Code != 403 {
		c.Log.Debug("[ACTIVEMQ] %s /fileserver/upload/ 返回 %d，fileserver 不可用或已关闭",
			c.Target.Addr(), res.Code)
		return
	}
	// 有意不下"可打 CVE-2016-3088"的结论：状态码只证明路径存在。
	c.Log.Info("[ACTIVEMQ] %s /fileserver/upload/ 存在 (HTTP %d)，CVE-2016-3088 需人工验证写权限",
		c.Target.Addr(), res.Code)
	c.Success("ActiveMQ fileserver 路径暴露",
		fmt.Sprintf("%s 返回 HTTP %d；仅确认路径存在，是否可上传需人工验证", url, res.Code),
		map[string]any{"url": url, "code": res.Code, "cve": "CVE-2016-3088", "verified": false})
}

// activemqCheckOpenWire 对 61616 做 OpenWire 识别。
//
// OpenWire 没有文本 banner，且不同版本行为不一致：一部分部署连上就推 WireFormatInfo，
// 另一部分要等客户端发第一帧才回应。所以先空读一次，没结果再发一个长度前缀为 0 的
// 空帧触发错误帧。命中只要求报文里出现 "ActiveMQ" 或长度前缀合理的二进制帧，
// 后者单独降级为"端口可达"，避免把任意二进制服务误报成未授权。
func activemqCheckOpenWire(c *plugin.Context) error {
	timeout := c.Timeout()
	conn, err := dial(c)
	if err != nil {
		c.Miss("[ACTIVEMQ] %s OpenWire 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer func() { _ = conn.Close() }()

	resp, _ := readSome(conn, 512, timeout)
	if len(resp) == 0 {
		// 空帧：OpenWire 头是 4 字节长度前缀，全 0 会被 broker 判为非法帧并回错误帧
		if werr := writeWithDeadline(conn, []byte{0x00, 0x00, 0x00, 0x00}, timeout); werr != nil {
			c.Log.Debug("[ACTIVEMQ] %s OpenWire 写探测帧失败: %v", c.Target.Addr(), werr)
		}
		resp, _ = readSome(conn, 512, timeout)
	}
	if len(resp) == 0 {
		c.Miss("[ACTIVEMQ] %s OpenWire 无响应（可能为 SSL 监听或需认证）", c.Target.Addr())
		return nil
	}

	text := string(resp)
	if strings.Contains(text, "ActiveMQ") {
		c.Log.Success("[ACTIVEMQ] %s OpenWire 匿名会话返回 broker 标识", c.Target.Addr())
		c.Vuln(plugin.SeverityHigh, "ActiveMQ OpenWire 未授权访问",
			fmt.Sprintf("61616 OpenWire 端口匿名握手有响应，报文含 ActiveMQ 标识: %s", truncate(text, 120)),
			map[string]any{
				"proto":  "openwire",
				"banner": truncate(text, 512),
			})
		return nil
	}

	// 没有品牌串但有合理长度前缀：只说明"像 OpenWire"，不下未授权结论。
	c.Success("ActiveMQ OpenWire 端口可达",
		fmt.Sprintf("61616 有二进制响应但未含 ActiveMQ 标识: %s", truncate(text, 80)),
		map[string]any{"proto": "openwire", "resp_len": len(resp)})
	return nil
}

// activemqCheckStomp 用最小 CONNECT 帧判断 STOMP 是否匿名可用。
//
// 61613 是明文 STOMP，61614 是 STOMP over TLS：对 61614 发明文帧必然读不到东西，
// 所以那种情况只报告"端口可达"，不假装判定过认证。
func activemqCheckStomp(c *plugin.Context) error {
	timeout := c.Timeout()
	conn, err := dial(c)
	if err != nil {
		c.Miss("[ACTIVEMQ] %s STOMP 连接失败: %v", c.Target.Addr(), err)
		return nil
	}
	defer func() { _ = conn.Close() }()

	if err := writeWithDeadline(conn, activemqStompConnect, timeout); err != nil {
		c.Miss("[ACTIVEMQ] %s 发送 STOMP CONNECT 失败: %v", c.Target.Addr(), err)
		return nil
	}
	resp, _ := readSome(conn, 4096, timeout*2)
	text := string(resp)

	if strings.Contains(text, "CONNECTED") {
		c.Log.Success("[ACTIVEMQ] %s STOMP 匿名 CONNECT 成功", c.Target.Addr())
		c.Vuln(plugin.SeverityCritical, "ActiveMQ STOMP 未授权",
			fmt.Sprintf("%s STOMP 端口无需凭据即返回 CONNECTED，可收发队列消息", c.Target.Addr()),
			map[string]any{
				"proto":          "stomp",
				"response":       truncate(text, 256),
				"accept_version": "1.2",
			})
		return nil
	}
	if strings.Contains(text, "ERROR") {
		c.Log.Info("[ACTIVEMQ] %s STOMP 拒绝匿名连接（需认证）", c.Target.Addr())
		c.Success("ActiveMQ STOMP 需要认证",
			fmt.Sprintf("%s CONNECT 返回 ERROR: %s", c.Target.Addr(), truncate(text, 120)),
			map[string]any{"proto": "stomp", "response": truncate(text, 256)})
		return nil
	}
	if len(resp) == 0 {
		c.Miss("[ACTIVEMQ] %s STOMP 无响应（61614 为 TLS 监听，明文探测无效）", c.Target.Addr())
		if c.Target.Port == 61614 {
			c.Success("ActiveMQ STOMP(TLS) 端口可达",
				fmt.Sprintf("%d 端口已开放但未做 TLS 握手，未判定认证状态", c.Target.Port),
				map[string]any{"proto": "stomp-tls", "tls_checked": false})
		}
		return nil
	}
	c.Miss("[ACTIVEMQ] %s STOMP 响应无法识别: %s", c.Target.Addr(), truncate(text, 80))
	return nil
}

func init() { plugin.Register(activemqPlugin{}) }
