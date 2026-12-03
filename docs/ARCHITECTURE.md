# Lscan 架构说明

> 本文描述整体设计。目标只有一个：**新增/替换一个扫描能力时，不需要改引擎**。

## 1. 分层

```
cmd/lscan/main.go                 入口：解析参数 → 构造引擎 → 运行（含信号处理）
        │
        ▼
internal/config                   参数与配置（纯数据，无全局状态）
internal/target                   把 -h/-hf/-u/-uf 解析成目标集合
        │
        ▼
internal/engine                   调度核心：流水线 + 并发阀门 + 统计
   ├── stages.go                  存活探测 / 端口扫描 / URL 直连 / 单插件模式
   ├── dispatch.go                端口 → 插件分发、服务指纹路由、panic 隔离、超时控制
   ├── poc_stage.go               PoC 模板加载 + Web 目标收集 + PoC 阶段
   ├── oob_auto.go                自动反连（-oob-auto）的监听/退让/地址推导
   ├── assets.go                  -assets 资产清单汇总（开放端口 + 插件发现的 host:port）
        │
        ├──────────────► internal/plugins      内置插件（每个文件一个插件，init 自注册）
        │                internal/plugin        插件契约：Metadata / Plugin / Context / Registry
        │                internal/plugin/external  外部工具插件（YAML 描述 CLI 工具）
        │                internal/pocplugin      PoC 插件（把模板引擎接进插件体系）
        │
        ▼
internal/netx                     网络原语：Dialer(socks5/限速/超时)、HTTP(含原始报文证据)、
                                  端口扫描（三态/自适应超时/链路档位/断点续扫）、存活探测
internal/brute                    口令爆破引擎：并发 + 命中即停 + 全局限速 + 节流进度
internal/fingerprint              服务 banner 指纹（被动 banner + TLS/HTTP + 主动探针）
internal/oob                      反连（OOB）本地 mock 收集器 + 客户端，供盲打类模板验证
internal/pocengine                PoC 执行：变量渲染 / 请求 / 表达式 / 提取器 / 爆破 / 证据
                                  respcache.go：-poc-cache 的同目标 GET 短 TTL 复用
internal/report                   HTML / 汇总 JSON / SARIF（sarif.go）/ 资产 CSV（assets.go）报告
internal/logging                  并发安全日志（buffered，文件只开一次）
internal/output                   结果去重 / 文本渲染 / JSONL 落盘 / 结果快照
        │
        ▼
pkg/                              协议与数据资产（可独立复用；含 3 个打过 dial hook 的第三方库）
   ├── expr                       表达式引擎（xray v2 DSL 兼容子集，零依赖）
   ├── poc                        模板模型 / YAML 加载 / 校验 / 筛选
   ├── mmh3                       favicon murmur3 哈希（与 shodan 对齐）
   ├── webtech                    Web 技术指纹库（内置 1.6 万条 embed + 外部替换 + AC 字面量预筛
   │                              + 正则惰性编译缓存：regexcache.go，上限 4096 条）
   ├── grdp                       RDP 协议实现（基于 icodeface/grdp 分支，已加 DialFunc + ctx 取消）
   ├── smb                        SMB 协议实现（vendor 自 stacktitan/smb，已加 Options.DialFunc）
   ├── gosnmp                     SNMP 实现（vendor 自 gosnmp，已加 GoSNMP.DialFunc）
   ├── portdb                     端口 → 服务名映射
   ├── webdict                    Web 指纹规则（正则编译缓存）
   └── exploit                    MS17-010 检测/利用、SMBGhost 检测
```

## 2. 数据流

```
参数 → target.Set{Hosts, Ports, URLs}
   ↓
[存活探测]  ICMP(unprivileged → raw) → 不通则 TCP 兜底
   ↓  存活主机
[端口扫描]  hosts × ports 原子游标 + worker pool（无大缓冲 channel）
            三态判定：open / closed(RST) / filtered(超时) / unknown(其它错误)
            自适应超时：每主机 RTT EWMA → 首探 clamp(4×RTT, 1s, -time)，重试逐次升级
            链路档位：lan/metro/wan 预算 → 反推速率与并发；-rate 时叠加 AIMD 拥塞控制
            断点续扫：-resume JSONL（签名 = 目标集×端口集 sha256，至少一次语义）
            逐主机端口覆盖：-hf 的 host:port 只收窄该主机（scanPlan 前缀和 + 二分定位），
            未绑定主机仍扫全局 Ports；显式 -p 时取并集（engine.hostPortOverrides）
   ↓  map[host][]port（+ PortScanResult 计数/每主机画像）
[反连]      默认（-oob-auto）在 0.0.0.0:9999 起 mock 收集器，端口占用时 9999→9995 退让，
            地址按目标出口 IP 推导（engine.detectOOBAdvertiseHost）；-oob-server 可指内网收集器
            每条「模板×目标」一个 token → 渲染 {{oob.URL}} → 命中记录 → oobCheck() / 收尾滞后校验
   ↓
[分发]      端口 → 插件（由 Metadata.Ports 自动建表）
            无归属端口 → webtitle（web 标题 + 内置 1.6 万条技术指纹 + 同源 JS/CSS 指纹）
   ↓
[插件执行]  Context{Target, Cfg, Log, Dialer, HTTP, Brute} → c.Emit(Result)
   ↓
[结果]      去重 → 控制台着色 → 文本报告 → JSONL
```

端口扫描内核（三态 / 自适应超时 / 档位 / 续扫）的选择理由见 [PORT_SCAN_KERNEL.md](PORT_SCAN_KERNEL.md)；
反连（OOB）的部署拓扑与 hit API 见 [OOB.md](OOB.md)。

## 3. 插件契约

```go
type Plugin interface {
    Meta() Metadata
    Run(*Context) error
}
```

`Metadata` 决定引擎怎么调度这个插件：

| 字段 | 作用 |
|---|---|
| `Name` / `Aliases` | `-m` / `-nm` 的取值，别名保证老模块名继续可用 |
| `Kind` | 决定并发阀门：auth 用 `-t`，vuln 用 `-wt/4`，discovery 用 `-wt` |
| `Ports` / `UDPPorts` | 引擎据此自动建立 `端口 → 插件` 分发表（不再手写映射表） |
| `DefaultInfo` | 是否在信息收集模式（默认模式）执行 |
| `DefaultAttack` | 是否在 `-satt` 中执行 |
| `Dangerous` | 默认集合永不包含，只能 `-m` 显式触发（如 ms17010exp） |
| `DefaultUsers` | 该服务的默认账号字典（可被 `-user` 覆盖） |
| `Threads` / `Timeout` | 覆盖全局 `-t` / `-time` |
| `RequiresPort` | 是否需要具体端口（false 表示自己负责端口发现，例如 webtitle） |

`Context` 是插件唯一的外部依赖来源：不共享包级变量，因此同一插件可以被并发调度到不同目标上。

## 3.1 PoC 执行模型

```
poc.LoadPath(dir)                       # 启动时一次：解析 + 校验 + 去重 + 筛选
   ├── 解析失败 / javascript / gopoc / 反连不可用时的 OOB / 未实现函数 → 跳过并记录原因
   │   （反连是否可用以「扫描侧真的拿到客户端」为准：-oob-auto 自动模式或 -oob-server 探活成功）
   └── 按 severity 排序，进程内表达式编译缓存
        │
target(URL) × poc → pocengine.RunPoc
   ├── 变量表：target/host/port/randstr/response/request + set/payloads
   ├── rules 顺序执行
   │     ├── brute → 组合（pitchfork / 笛卡尔积）→ 每次渲染请求
   │     ├── http / raw / tcp / udp → netx（代理/限速/超时统一）
   │     ├── expression(s) → pkg/expr 求值（失败=未命中，记 debug）
   │     ├── output/extractors → 变量表 + 结果字段
   │     └── stop_if_* → 立即定值
   ├── 模板级短路：纯 && → 首个未命中即停；纯 || → 首个命中即停
   └── Outcome{Hit, Severity, Rule, Extracted, Evidences, Errors}
```

模板级表达式在规则全部执行后统一求值（`r0()` 读取的是规则最终命中状态）；
`stop_if_match` 命中时立即执行模板级提取器并返回，不再发后续请求。

## 3.2 服务指纹与分发

```
开放端口 → portMap 有专属插件？ → 是：直接分发
                         └ 否：fingerprint.Probe（≤2s）
                                ├── ssh/ftp/mysql/... → plugin.Lookup(服务名) → 分发
                                ├── http/https → webtitle → PoC 阶段
                                └── 未知 → 回落到 webtitle
```

指纹只做“识别”，不做未授权判定；`Confidence` 区分「仅端口推断」与「banner/握手确认」，
结果作为 `plugin=fingerprint` 的 info 结果输出，便于人工复核。

## 3.3 Web 技术指纹

`webtitle` 的结果 = 内置 `webdict` 手写规则（241 条正文/响应头特征 + 30 条哈希特征，零配置）+ 技术指纹库。
指纹库默认就用内嵌的 1.6 万条（afrog `rules.yaml` + wappalyzer 目录，见 `pkg/webtech/data/`），
`-fprules` 是**替换**内置库（wappalyzer 格式），`-nofp` 是整体关闭：

```
规则: {id,name,category,softmatch,match[{source,header,key,pattern,version}]}
素材: header(小写 map) / body / title / favicon(mmh3) / cookies / meta / url / scriptSrc / scripts / css
匹配: 每条规则首个命中即产出 Technology{Name,Version,Confidence,Evidence}
预筛: 从正则抽“必现字面量”（≥3 字符）建 Aho-Corasick 自动机；抽不出字面量的规则进 always 集合
```

技术指纹还会喂给 PoC 的 `requires` 门控：目标画像明确不含所需技术栈时跳过模板；
一个技术也没识别出来（或 `-nofp` 关闭了内置库）时保守放行，避免漏扫。

`literalHint` 的取舍是「宁可少预筛，不可漏报」：遇到 `\d`、`\w` 这类字符类就停止抽取；
`\b`/`\A` 这类零宽断言则跳过继续抽。`softmatch: true` 的规则统一压到 probable。

**正则不再预编译**：16,425 条规则 / 20,539 个匹配式如果装配时全部 `regexp.Compile`，
活堆要多 40 MB，而一次匹配真正命中的候选（AC 预筛之后）通常只有几十条。
现在加载期只做语法校验，第一次匹配时按 pattern 编译并进 4,096 条上限的环形缓存
（`pkg/webtech/regexcache.go`）；装配后活堆从 ~55 MB 降到 ~15 MB。

**结果缓存**（`internal/plugins/webtitle_techcache.go`）：favicon 按 origin 缓存 10 分钟，
技术指纹按「origin + header/title/body/favicon/资源摘要」缓存。同一站点多 URL 扫描
（`-u host/a.html,host/b.html`）不再重复跑 1.6 万条规则；缓存 key 刻意不含 URL 路径，
代价是 91 条 `source: url` 匹配式（占 0.4%）在缓存命中时以首次计算为准。

## 4. 并发模型

| 阶段 | 并发控制 | 说明 |
|---|---|---|
| 存活探测 | `-tps`（上限内建收敛） | 单 ICMP 连接 + 单读协程 + seq 分发，TCP 兜底按目标并发 |
| 端口扫描 | `-tps`（上限 8192） | 原子游标遍历 hosts×ports，worker 直接拨号，无 channel 缓冲 |
| 插件分发 | 按 `Kind` 分三类阀门 | auth = `-t` 个目标并发（每目标内部再并发 `-t` 条尝试） |
| PoC 阶段 | 目标粒度 `vulnSem` + 单目标 `-poct` | 模板之间无共享状态；表达式编译结果全局缓存 |
| 口令爆破 | `brute.Engine` | 命中即 `cancel()` 剩余尝试，避免触发账户锁定 |
| 全局限速 | `-rate` | 令牌桶，所有 Dial/HTTP 共享；`-rate 0` 关闭 |

## 5. 性能设计

端口扫描、指纹匹配、日志与结果落盘的成本都做了约束，手段是「去掉不必要的分配与重复工作」：

- **端口扫描 O(1) 额外内存**：hosts × ports 用原子游标 + worker pool 遍历，不给每个探测预分配 channel 槽位，
  `/24` 全端口（约 1677 万探测）不会因缓冲爆炸而 OOM；RTT EWMA、每主机画像、断点状态都是固定大小结构。
- **指纹匹配两段式**：AC 字面量预筛 → 候选正则；body 只转一次字符串，正则首次命中时才编译并进环形缓存。
  `pkg/webdict` 的 241 条手写规则约 388 µs/次（`go test ./pkg/webdict -bench .`，Apple M2 Pro，数字随机器浮动）；
  内置 1.6 万条的 `pkg/webtech` 库单页成本在 0.1~340 ms 量级（见 README「Web 技术指纹」）。
- **日志**：`bufio.Writer` 2 秒批量 flush，文件只开一次，不逐行 `Open/Write/Close`。
- **GC**：不注册周期性 `runtime.GC()` / `debug.FreeOSMemory()`，避免周期性 STW 抖动。
- **结果落盘**：去重表与文件 IO 用两把锁，临界区里不做 IO（`BenchmarkEmitParallel` 约 218 ns/op）。

## 6. 统一连接层：一个 Dialer 管所有协议

目标：`-socks5` / `-rate` / `-time` 对**每个插件**都生效，不存在“部分插件绕过代理/限速”的例外。

```
                    ┌──────────── internal/netx.Dialer ────────────┐
plugin.Context ───► │ Dial / DialContext    : TCP（直连或 SOCKS5 CONNECT）
                    │ DialUDP               : UDP（直连或 SOCKS5 UDP ASSOCIATE）
                    │ TLSProbe / Probe      : 存活、协议识别
                    │ Limiter（令牌桶）      : 全局 -rate
                    └──────────────────────────────────────────────┘
```

三类第三方库的自持 socket 问题，用「协议库收编到 pkg/ + 注入拨号钩子」解决：

| 库 | 原问题 | 处理方式 |
|---|---|---|
| `stacktitan/smb` | `NewSession` 内部 `net.Dial`，无法注入 | vendor 到 `pkg/smb`，`Options` 增加 `DialFunc`，`NewSession` 优先调用 |
| `grdp`（基于 icodeface/grdp 分支） | `loginForSSL/RDP` 里写死 `net.DialTimeout(3s)`，且半开连接会永久阻塞 | 增加 `DialFunc` + `LoginWithDialerContext`：注入拨号，并在 ctx 到期时强制关闭连接 |
| `gosnmp` | `Connect()` 内部 `net.Dialer.DialContext`；`Conn` 预注入也跑不通（`rxBuf` 只在 Connect 里初始化） | vendor 到 `pkg/gosnmp`，`netConnect` 优先走 `GoSNMP.DialFunc` |

UDP 的难点是 SOCKS5 只定义了 CONNECT，`golang.org/x/net/proxy` 不支持 UDP。`internal/netx/socks5_udp.go` 按 RFC 1928 §7 实现了 UDP ASSOCIATE：TCP 控制连接协商认证 → 取中继地址 → 本地 UDP socket 收发时加/剥 10 字节 SOCKS5 UDP 头，最终包装成 `net.Conn` 交给 gosnmp。于是 SNMP 在 `-socks5` 下也是真·走代理，而不是悄悄直连。

验证手段：

- `internal/netx/socks5_udp_test.go`：假 SOCKS5 服务端 + UDP 中继，覆盖无认证、用户名密码、分片丢弃、限速；
- `pkg/smb/smb/session_test.go`、`pkg/grdp/grdp_test.go`：断言 DialFunc 被调用、地址正确；grdp 还验证了「半开连接 + ctx 到期必须返回」；
- `internal/plugins/snmp_test.go`：本地 SNMP v2c 应答器，验证注入连接上真的能完成请求/响应并解析出 sysDescr；
- `internal/plugin/external` 的单测：用最小 HTTP 假服务跑通「命中 / 未命中」两条路径。

## 7. 与上游工具的取舍

移植的是“扫描内核”：PoC 模板语义、表达式 DSL、多协议请求、服务指纹、报告与证据化。
放弃的是产品化外围：集群派发、通知、AI 辅助、在线更新；反连改为离线可部署的本地 mock 收集器（见 [OOB.md](OOB.md)）。
Web 控制台只有一套界面（`internal/console` + `internal/ledger`）：视觉沿用深色扫描控制台，
页面与接口按 Lscan 自己的数据模型重画，不套用任何外部前端的 REST 契约，也不含多租户/会员门控；
台账只做"任务 / 命中身份 / 出现记录 / 资产 / 项目 / 计划"六类表（资产 = 开放端口清单，与漏洞身份分开记；项目用于归档任务，计划用于按节奏重扫），见 [WEB_CONSOLE.md](WEB_CONSOLE.md)。
取舍理由只有一条——Lscan 是**离线内网扫描器**：任何需要联外网的能力都不进默认路径，
相关模板在加载期就被标记跳过并给出原因，而不是运行时静默失败。

## 8. 可扩展点

1. **内置插件**：`internal/plugins/xxx.go`，实现 `Plugin` + `init` 注册，无需改引擎（见 `docs/PLUGIN_GUIDE.md`）。
2. **外部工具插件**：`plugins/*.yaml` 描述任意 CLI 工具，JSONL/纯文本输出自动归一（见 `plugins/example-nuclei.yaml`）。
3. **协议库**：`pkg/` 下的实现可独立复用（例如把 `pkg/exploit` 用于其他工具）。
4. **输出**：`output.Sink` 记录结果快照，`internal/report` 负责 HTML/JSON；新增 SARIF/CSV 只需加一个渲染器。
5. **表达式函数**：`pkg/expr/funcs.go` 里的 `builtins` 表，新增函数即全部模板可用。
6. **服务指纹**：`internal/fingerprint/rules.go` 的探针与识别规则，新增协议只加一条规则。