# 插件开发指南

Lscan 的插件分两种形态，按"要不要写 Go 代码"划分：

| 形态 | 适用场景 | 成本 |
|---|---|---|
| **内置插件**（Go） | 需要协议交互、状态机、结果细节 | 一个文件，约 50 行起 |
| **外部工具插件**（YAML） | 已有 CLI 工具（nuclei/httpx/自研脚本），只想纳入统一调度与结果 | 一份 YAML，10 行起 |

---

## 一、内置插件

### 1. 最小可运行插件

新建 `internal/plugins/hello.go`：

```go
package plugins

import (
	"Lscan/internal/plugin"
)

type helloPlugin struct{}

func (helloPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "hello",
		Kind:          plugin.KindDiscovery,
		Description:   "示例：把 8080 当作 web 服务打印一行",
		Ports:         []int{8080},
		DefaultInfo:   true,
		RequiresPort:  true,
	}
}

func (helloPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	c.Success("Hello", "来自 "+c.Target.Addr(), map[string]any{"host": c.Target.Host})
	return nil
}

func init() { plugin.Register(helloPlugin{}) }
```

不需要改任何其他文件：`-modules` 会立刻列出它，`-m hello` 可以直接跑，端口扫描发现 8080 时全量流程也会自动带上它。

### 2. 元信息怎么填

| 字段 | 必填 | 说明 |
|---|---|---|
| `Name` | ✅ | 小写唯一名，也是 `-m`/`-nm` 的取值 |
| `Aliases` | | 老模块名/简称，保证脚本兼容（例：`find-net` 的别名 `findnet`） |
| `Kind` | ✅ | `auth` 走 `-t` 并发阀门；`vuln` 走 `-wt/4`；`discovery` 走 `-wt` |
| `Ports` | 服务类 | 引擎据此自动分发；不填则应设置 `RequiresPort: false` 并自行发现端口（参考 webtitle） |
| `UDPPorts` | | 目前用于说明与 `-m` 模式下的默认端口 |
| `DefaultInfo` | | 信息收集模式（默认）是否执行 |
| `DefaultAttack` | | `-satt` 是否执行 |
| `Dangerous` | | 高危动作（投放载荷）设为 true，默认集合永不包含 |
| `DefaultUsers` | 口令类 | 用 `config.Users("ssh")` 取默认账号表 |
| `Threads` / `Timeout` | | 覆盖全局 `-t` / `-time` |
| `Tags` | | 便于检索，例如 `windows,smb,rce` |

### 3. 口令类插件模板

所有口令插件都应该走统一爆破引擎：并发 + 命中即停 + 全局限速 + 节流进度。

```go
func (myPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	res := runBrute(c, "MYSVC", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		ok, err := myAuth(ctx, c, cred.User, cred.Pass)
		return ok, nil, err
	})
	if res.Hit {
		c.Auth("MySvc 弱口令", res.Cred.User+" / "+res.Cred.Pass, map[string]any{
			"user": res.Cred.User, "pass": res.Cred.Pass,
		})
		return nil
	}
	c.Miss("[MYSVC] %s 未命中", c.Target.Addr())
	return nil
}
```

规则：

1. 每次认证尝试都必须从 `ctx` 派生超时，不允许裸 `Dial` 无超时；
2. 连接一律走 `c.Dialer`（TCP 用 `Dial`，UDP 用 `DialUDP`，HTTP 用 `c.HTTP`）；
   加密/协议库若自持 socket，见下面的「给第三方库打拨号钩子」；
3. **命中/未命中只能有一个终态**——不要出现“失败了还打成功”这种双终态。

### 3.1 给第三方库打拨号钩子

有些协议库自己 `net.Dial`，代理与限速会直接失效。处理方式统一为：
**把库 vendor 到 `pkg/`，加一个 `DialFunc` 字段，在它拨号的地方优先调用**。

已有先例：

| 库 | 钩子 |
|---|---|
| `pkg/smb`（vendor 自 stacktitan/smb） | `Options.DialFunc func(addr string) (net.Conn, error)` |
| `pkg/gosnmp`（vendor 自 gosnmp） | `GoSNMP.DialFunc func(network, address string) (net.Conn, error)` |
| `pkg/grdp`（基于 icodeface/grdp 分支，GPL-3.0，见 `pkg/grdp/LICENSE`） | `LoginWithDialerContext(ctx, target, domain, user, pass, dial)` |

插件侧只需要：

```go
opt := smbsess.Options{
    Host: c.Target.Host, Port: c.Target.Port, User: cred.User, Password: cred.Pass,
    DialFunc: c.DialFunc(),               // TCP：走 socks5 / 限速 / -time
}
```

```go
g := &gosnmp.GoSNMP{
    Target: c.Target.Host, Port: uint16(port), Community: community,
    Version: gosnmp.Version2c, Transport: "udp", Timeout: c.Timeout(),
    DialFunc: func(network, address string) (net.Conn, error) {
        return c.Dialer.DialUDP(address, c.Timeout()) // UDP：socks5 时自动 UDP ASSOCIATE
    },
}
```

`c.DialFunc()` 返回单参拨号器；`c.Dialer.DialUDP` 在配置了 socks5 时按 RFC 1928 §7 走
UDP ASSOCIATE（`internal/netx/socks5_udp.go`），未配置时就是普通 UDP socket。

新增库的检查清单：① 是否自建连接；② 是否受调用方超时/取消控制；③ 是否在 `Close` 上泄漏。
三条都满足才算"接得干净"。

### 4. HTTP 类插件

```go
res, err := c.HTTP.Get(c.Ctx, "http://"+c.Target.Addr()+"/version", netx.FetchOptions{
	Timeout:    c.Cfg.WebTimeout,
	NoRedirect: true,
})
if err == nil && res.Code == 200 && bytes.Contains(res.Body, []byte("ApiVersion")) {
	c.Vuln(plugin.SeverityHigh, "某某未授权访问", res.URL, nil)
}
```

`c.HTTP` 已内置：跳过证书校验、gzip、socks5/http 代理、连接池复用、4MB 响应上限。

### 5. 结果模型

```go
type Result struct {
	Target   string         // 默认填 c.Target.Addr()
	Port     int
	Plugin   string         // 默认填当前插件 Name
	Kind     Kind           // discovery / auth / vuln
	Severity Severity       // info / low / medium / high / critical
	Title    string         // 一句话结论
	Detail   string         // 补充说明（用户/密码、版本、URL…）
	Data     map[string]any // 结构化字段，JSONL 里完整保留
}
```

便捷方法：`c.Success(title, detail, data)`、`c.Auth(...)`（high）、`c.Vuln(sev, ...)`。
`c.Miss(...)` 只写 debug 日志，不会污染结果文件。

### 6. 测试

- `isOpen` 之外的协议逻辑尽量抽成纯函数，便于单测；
- 本地起一个最小假服务（HTTP / Socket 均可）跑通「命中 / 未命中」两条路径；
- `go test ./internal/plugins/ -run TestYourPlugin -v` 是插件级回归入口。

---

## 二、外部工具插件（YAML）

### 1. 最小示例

`plugins/example-curl.yaml`：

```yaml
name: curl-head
kind: discovery
ports: [80, 443, 8080]
output: lines
severity: info
command:
  - sh
  - -c
  - "curl -sS -m 5 -o /dev/null -w '%{http_code} %{size_download}B' '{{url}}'"
```

`Lscan -h 10.0.0.1 -p 8080 -m curl-head` 即可执行；每行输出变成一条 `info` 结果。

### 2. 字段说明

| 字段 | 说明 |
|---|---|
| `name` | 插件名，`-m` 用它 |
| `kind` | `discovery` / `auth` / `vuln`（决定并发阀门） |
| `ports` | 关心的端口；引擎在端口扫描后自动分发 |
| `default_info` / `default_attack` | 是否进入默认集合（建议 false，用 `-m` 显式调用） |
| `dangerous` | true 时永不进入默认集合 |
| `command` | 命令 + 参数模板，元素级替换占位符 |
| `timeout` | 单目标超时秒数，默认 120 |
| `input` | `args`（默认）或 `json`（把目标 JSON 写到 stdin） |
| `output` | `jsonl`（默认）或 `lines` |
| `severity` | `lines` 模式统一等级，`jsonl` 模式作为缺省值 |

占位符：`{{host}}` `{{port}}` `{{target}}` `{{url}}`。

### 3. JSONL 字段映射

外部工具输出 JSONL 时，按下列顺序取值（支持 `a.b` 嵌套路径）：

| Result 字段 | 候选键 |
|---|---|
| Target | `target`, `host`, `url`, `matched-at` |
| Severity | `severity`, `level`, `info.severity` |
| Title | `title`, `info.name`, `name`, `matcher` |
| Detail | `detail`, `description`, `info.description`, `matched-at`, `error` |

`Plugin` 固定为清单里的 `name`，原始 JSON 完整保留在 `Data` 中，方便下游按工具自有字段再处理。

### 4. 接入既有工具的推荐姿势

```yaml
# nuclei：JSONL 直接对齐
command: ["nuclei", "-u", "{{url}}", "-silent", "-json", "-no-color"]
output: jsonl
```

```yaml
# naabu/httpx 这类纯文本工具：lines 模式
command: ["httpx", "-u", "{{url}}", "-title", "-status-code", "-silent"]
output: lines
```

```yaml
# 自研脚本：走 stdin JSON 协议，脚本内自己决定扫描逻辑
input: json
command: ["./my-scanner", "--stdin-json"]
output: jsonl
```

外部命令非 0 退出、超时都不会中断扫描（只在 debug 里记录 stderr），保证"包装别人的工具"不会拖垮主流程。

---

## 三、替换与覆盖

- **同名覆盖**：`plugin.Register` 遇到同名插件会替换实现并保留注册顺序。
  外部插件与内置插件同名时，后注册的生效（外部插件在插件解析后加载）。
  如果只是想在调试时验证新实现，直接改内置文件更直观；需要长期分叉时用同名 YAML 覆盖。
- **排除**：`-nm ssh,rdp` 从当前集合里剔除插件。
- **只跑某几个**：`-m ssh,redis,nuclei`。
- **清单**：`-modules` 打印名称/类别/端口/默认集合/描述。

## 四、引擎阶段 vs 插件

`survival`（存活探测）和 `portscan`（端口扫描）是**引擎阶段**，不是插件，但同样可以用 `-m` 单独触发：

```bash
Lscan -h 10.0.0.0/24 -m survival
Lscan -h 10.0.0.0/24 -p 1-65535 -m portscan
```

原因是它们需要"主机集合/端口集合"作为输入，而插件契约是"单个目标"。

## 五、编码约定

1. 不引入包级可变状态（并发调度会串数据）；
2. 所有阻塞调用传 `ctx`（`c.Ctx` / 派生超时）；
3. 输出走 `c.Log` 与 `c.Emit`，不要 `fmt.Println`；
4. 结果 Detail 里出现凭据时，使用 `data` 字段承载结构化值，文本保持简短；
5. 新插件必须带中文 `Description`，方便 `-modules` 阅读；
6. 引入新协议库前，先确认它允许注入 `net.Conn` / `DialFunc`；不允许就按 3.1 节 vendor 后打钩子，
   不要退化成"先 `isOpen` 探活、再让库直连"——那样代理和限速就是假的。