// Package plugin 定义 Lscan 的插件契约。
//
// 插件化的核心是三个结构：
//
//	Metadata —— 声明"我是什么、我关心哪些端口、默认账号是什么"
//	Plugin   —— 声明"怎么执行"
//	Context  —— 引擎交给插件的运行时依赖（拨号器/HTTP/爆破引擎/日志/结果上报）
//
// 一个最小插件：
//
//	type hello struct{}
//
//	func (hello) Meta() plugin.Metadata {
//	    return plugin.Metadata{Name: "hello", Ports: []int{8080}, Kind: plugin.KindDiscovery, DefaultInfo: true}
//	}
//
//	func (hello) Run(c *plugin.Context) error {
//	    c.Success("hello", "存活", map[string]any{"host": c.Target.Host})
//	    c.Miss("hello: %s 未命中", c.Target.Addr())
//	    return nil
//	}
//
//	func init() { plugin.Register(hello{}) }
package plugin

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Kind 插件类别，决定引擎在哪些阶段调度它
type Kind string

const (
	// KindSurvival 主机存活探测
	KindSurvival Kind = "survival"
	// KindPortscan 端口扫描
	KindPortscan Kind = "portscan"
	// KindDiscovery 服务/系统信息识别（NetBIOS、find-net、web 指纹）
	KindDiscovery Kind = "discovery"
	// KindAuth 口令类（爆破/未授权访问）
	KindAuth Kind = "auth"
	// KindVuln 漏洞检测
	KindVuln Kind = "vuln"
)

// Severity 结果严重级别
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Metadata 插件元信息
type Metadata struct {
	// Name 唯一标识，同时作为 -m / -nm 的取值
	Name string
	// Aliases 兼容别名（老版本的模块名都保留）
	Aliases []string
	// Description 一句话描述
	Description string
	// Kind 插件类别
	Kind Kind
	// Ports 关联的 TCP 端口，引擎据此做 端口→插件 分发（无需再维护映射表）
	Ports []int
	// UDPPorts 关联 UDP 端口
	UDPPorts []int
	// Tags 便于筛选，如 ["windows", "smb", "rce"]
	Tags []string
	// DefaultInfo 信息收集模式是否默认执行
	DefaultInfo bool
	// DefaultAttack 扫描探测模式是否默认执行
	DefaultAttack bool
	// DefaultUsers 该服务的默认账号字典（可用 -user 覆盖）
	DefaultUsers []string
	// Threads 建议并发（0 表示使用全局 -t）
	Threads int
	// Timeout 建议超时（0 表示使用全局 -time）
	Timeout time.Duration
	// RequiresPort 需要具体端口（大多数服务插件为 true；web 指纹为 false）
	RequiresPort bool
	// Dangerous 会主动投放载荷的插件（默认不在 -satt 中自动执行）
	Dangerous bool
}

// AliasesOf 返回 Name + Aliases
func (m Metadata) AliasesOf() []string {
	out := make([]string, 0, len(m.Aliases)+1)
	out = append(out, m.Name)
	out = append(out, m.Aliases...)
	return out
}

// Matches 名称是否匹配该插件（大小写不敏感）
func (m Metadata) Matches(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, a := range m.AliasesOf() {
		if strings.ToLower(a) == name {
			return true
		}
	}
	return false
}

// Target 单个扫描目标。Host+Port 为主，URL 等附加信息走 Extra。
type Target struct {
	Host  string
	Port  int
	URL   string
	Extra map[string]string
}

// Addr 返回 host:port
func (t Target) Addr() string {
	if t.Port == 0 {
		return t.Host
	}
	return fmt.Sprintf("%s:%d", t.Host, t.Port)
}

func (t Target) String() string { return t.Addr() }

// Get 读取附加字段
func (t Target) Get(key string) string {
	if t.Extra == nil {
		return ""
	}
	return t.Extra[key]
}

// Plugin 插件接口。实现方只需保证 Run 可被并发调用（同一插件会并发处理多个目标）。
type Plugin interface {
	Meta() Metadata
	Run(*Context) error
}

// Result 统一结果模型。所有插件都通过它上报，输出格式与持久化由 output 包负责。
type Result struct {
	Target   string         `json:"target"`
	Port     int            `json:"port,omitempty"`
	Plugin   string         `json:"plugin"`
	Kind     Kind           `json:"kind"`
	Severity Severity       `json:"severity"`
	Title    string         `json:"title"`
	Detail   string         `json:"detail,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	Time     time.Time      `json:"time"`
}

// Key 用于结果去重。
//
// 每个字段都用 %q 转义后再拼：直接 %s|%s 拼的话，字段里带 "|" 就会撞 key ——
// 例如 Title="a|b"、Detail="c" 与 Title="a"、Detail="b|c" 会被判成同一条命中，
// 其中一条被静默丢弃。%q 会把 | 和引号一起转义，拼接结果才是一一对应的。
//
// 末尾还要带上 Data["url"]：URL 模式下 Target 只有 host:port，
// http://host/app-a 与 http://host/app-b 的 Target/Plugin/Title/Detail 完全一样，
// 少这一项它们会算成同一条命中——同一台机器上的第二个应用永远不出现在结果里。
func (r Result) Key() string {
	url := ""
	if r.Data != nil {
		if s, ok := r.Data["url"].(string); ok {
			url = s
		}
	}
	return fmt.Sprintf("%q|%d|%q|%q|%q|%q", r.Target, r.Port, r.Plugin, r.Title, r.Detail, url)
}

// 未使用但保留给插件作者的类型别名，避免重复定义
type (
	// RunFunc 允许用函数快速实现插件
	RunFunc func(*Context) error
)

// 保证并发注册安全
var registerMu sync.RWMutex

// guard 用于在测试中重置注册表
func resetForTest() {
	registerMu.Lock()
	defer registerMu.Unlock()
	registry = make(map[string]Plugin)
	ordered = nil
}

// ctxKey 供插件在 Context 中挂载自定义值
type ctxKey string

// WithValue 在插件上下文中挂载值
func WithValue(ctx context.Context, key string, val any) context.Context {
	return context.WithValue(ctx, ctxKey(key), val)
}
