package plugin

import (
	"context"
	"net"
	"time"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/logging"
	"Lscan/internal/netx"
)

// Context 插件执行上下文。所有外部依赖都从这里取，插件之间不共享包级变量，
// 因此同一插件可以被 engine 并发调度到不同目标上而不会互相污染。
type Context struct {
	Ctx    context.Context
	Target Target
	Meta   Metadata
	Cfg    *config.Config
	Log    *logging.Logger
	Dialer *netx.Dialer
	HTTP   *netx.HTTPClient
	Brute  *brute.Engine

	emit func(Result)
}

// Emit 上报一条结果
func (c *Context) Emit(r Result) {
	if c.emit == nil {
		return
	}
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	if r.Plugin == "" {
		r.Plugin = c.Meta.Name
	}
	if r.Target == "" {
		r.Target = c.Target.Addr()
	}
	if r.Port == 0 {
		r.Port = c.Target.Port
	}
	c.emit(r)
}

// Success 上报服务/系统信息类结果
func (c *Context) Success(title, detail string, data map[string]any) {
	c.Emit(Result{
		Target:   c.Target.Addr(),
		Plugin:   c.Meta.Name,
		Kind:     KindDiscovery,
		Severity: SeverityInfo,
		Title:    title,
		Detail:   detail,
		Data:     data,
	})
}

// Auth 上报口令/未授权命中
func (c *Context) Auth(title, detail string, data map[string]any) {
	c.Emit(Result{
		Target:   c.Target.Addr(),
		Plugin:   c.Meta.Name,
		Kind:     KindAuth,
		Severity: SeverityHigh,
		Title:    title,
		Detail:   detail,
		Data:     data,
	})
}

// Vuln 上报漏洞命中
func (c *Context) Vuln(sev Severity, title, detail string, data map[string]any) {
	c.Emit(Result{
		Target:   c.Target.Addr(),
		Plugin:   c.Meta.Name,
		Kind:     KindVuln,
		Severity: sev,
		Title:    title,
		Detail:   detail,
		Data:     data,
	})
}

// Miss 记录"已检测、未命中"，仅在 debug 等级可见
func (c *Context) Miss(format string, args ...any) {
	c.Log.Debug(format, args...)
}

// Timeout 该插件应使用的连接超时
func (c *Context) Timeout() time.Duration {
	if c.Meta.Timeout > 0 {
		return c.Meta.Timeout
	}
	return c.Cfg.Timeout
}

// Users 账号字典：命令行 -user/-userf 优先，否则用插件元信息里的默认字典
func (c *Context) Users() []string {
	if len(c.Cfg.Users) > 0 {
		return c.Cfg.Users
	}
	return c.Meta.DefaultUsers
}

// 用户:密码对（-upf）。非空时爆破引擎只验证这些，不跑笛卡尔积。
func (c *Context) UserPassPairs() [][2]string {
	if c.Cfg == nil {
		return nil
	}
	out := make([][2]string, 0, len(c.Cfg.UserPassPairs))
	out = append(out, c.Cfg.UserPassPairs...)
	return out
}

// FixedCredentials 把 -upf 的对转成爆破引擎的 Credential 列表
func (c *Context) FixedCredentials() []brute.Credential {
	pairs := c.UserPassPairs()
	if len(pairs) == 0 {
		return nil
	}
	out := make([]brute.Credential, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, brute.Credential{User: p[0], Pass: p[1]})
	}
	return out
}

// Passwords 密码字典
func (c *Context) Passwords() []string { return c.Cfg.Passwords }

// PassTemplates 含 {user} 占位符的密码模板（按账号实时渲染）
func (c *Context) PassTemplates() []string { return c.Cfg.PassTemplates }

// Hashes NTLM hash 列表（pass-the-hash）。空表示未配置。
func (c *Context) Hashes() []string { return c.Cfg.Hashes }

// HasHashAuth 是否配置了 hash 认证
func (c *Context) HasHashAuth() bool { return len(c.Cfg.Hashes) > 0 }

// SSHKeyPath SSH 私钥文件路径（空表示未配置）
func (c *Context) SSHKeyPath() string { return c.Cfg.SSHKeyPath }

// Domain 认证域（SMB/LDAP 用）
func (c *Context) Domain() string { return c.Cfg.Domain }

// DialFunc 返回单参数拨号函数，供内部自持 socket 的第三方库注入
// （grdp / smb / gosnmp 之类的"打钩子"接口都接收这个签名）。
func (c *Context) DialFunc() func(addr string) (net.Conn, error) {
	// 带上插件 ctx：Ctrl-C / 单插件超时能中断正在建立的连接，
	// 而不是让拨号一直等到 -time。
	return func(addr string) (net.Conn, error) {
		return c.Dialer.DialCtx(c.Ctx, addr, c.Timeout())
	}
}

// Threads 爆破并发
func (c *Context) Threads() int {
	if c.Meta.Threads > 0 {
		return c.Meta.Threads
	}
	return c.Cfg.BruteThreads
}

// NewContext 由 engine 构造插件上下文
func NewContext(parent context.Context, target Target, cfg *config.Config, log *logging.Logger,
	dialer *netx.Dialer, httpc *netx.HTTPClient, engine *brute.Engine, emit func(Result)) *Context {
	return &Context{
		Ctx:    parent,
		Target: target,
		Cfg:    cfg,
		Log:    log,
		Dialer: dialer,
		HTTP:   httpc,
		Brute:  engine,
		emit:   emit,
	}
}

// Clone 返回绑定到指定插件与目标的副本（engine 内部使用）
func (c *Context) Clone(meta Metadata, t Target) *Context {
	cp := *c
	cp.Meta = meta
	cp.Target = t
	return &cp
}
