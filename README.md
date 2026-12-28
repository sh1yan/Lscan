# Lscan

**面向内网的资产扫描与打点工具**：主机存活 → 端口 → 服务指纹 → 口令 / 未授权 / 漏洞验证，一条命令跑完；
结果落到文本、JSONL、自包含 HTML、汇总 JSON，并自动记入本地 SQLite 台账；内置一套可离线使用的 Web 控制台。

`v2.3.5` · Go 1.20+ · MIT · 无外部服务依赖（不联外网；反连用自建收集器，不依赖公网 DNSLog）

---

## 目录

- [为什么是 Lscan](#为什么是-lscan)
- [界面](#界面)
- [快速开始](#快速开始)
- [工作流程导图](#工作流程导图)
- [命令行参数](#命令行参数)
- [参数校验与退出码](#参数校验与退出码)
- [端口扫描内核](#端口扫描内核三态--自适应--断点续扫)
- [插件清单](#插件清单)
- [能力扩展说明（新增 21 个插件）](docs/CAPABILITY_EXPANSION.md)
- [PoC 模板引擎](#poc-模板引擎)
- [服务指纹：让非标准端口也能被正确调度](#服务指纹让非标准端口也能被正确调度)
- [反连（OOB）：盲打验证，离线可用](#反连oob盲打验证离线可用)
- [报告](#报告)
- [Web 控制台与本地台账](#web-控制台与本地台账)
- [接入外部工具（不写 Go）](#接入外部工具不写-go)
- [目录结构与实现要点](#目录结构与实现要点)
- [开发](#开发)
- [使用边界](#使用边界)
- [已知限制](#已知限制)
- [版本与更新](#版本与更新)
- [致谢与许可](#致谢与许可)

---

## 为什么是 Lscan

内网打点最耗时间的不是“扫”，而是在一堆工具之间倒数据：端口工具出一份、指纹工具出一份、PoC 工具再出一份，
最后还要人工把命中整理进表格。Lscan 把这几个阶段收进同一个进程：

| 能力 | 说明 |
|---|---|
| **一条命令全链路** | 存活 → 端口 → banner 指纹 → 口令 / 未授权 / 漏洞，阶段间共享超时、限速、代理与日志 |
| **插件化调度** | 端口→插件映射由插件元信息自动生成，新增能力不需要改引擎；外部 CLI 工具用一份 YAML 就能接入 |
| **PoC 模板引擎** | `pocs/**/*.yaml` 描述「请求 + 判定 + 提取」，语法对齐 xray v2 常用子集，现成语料可直接复用 |
| **服务指纹路由** | 2222 的 SSH、3307 的 MySQL、8081 的 Web 也能被识别并分发到对应插件 |
| **端口三态 + 自适应** | open / closed / filtered 分明，按主机 RTT 折算超时、按链路档位定预算，断点可续扫 |
| **内置 Web 指纹库** | 随二进制带 1.6 万条技术指纹（afrog + wappalyzer），含 favicon mmh3 与同源 JS/CSS 指纹 |
| **本地反连（OOB）** | `-satt` 默认自动起 mock 收集器（`0.0.0.0:9999`，地址按目标推导），89 条反连模板（SSRF/盲 RCE/Log4j2/JNDI；45 条用本地收集器直接验证，44 条仅 DNS 反连）开箱即用；也可 `-oob-server` 指内网收集器 |
| **多形态报告** | 文本、JSONL、单文件 HTML、汇总 JSON，四份产物同源 |
| **本地台账 + 控制台** | 命中自动入库（SQLite），按「目标+端口+插件+标题」去重、四态流转、跨任务累计；自带离线 Web UI |
| **目标范围可控** | `-eh/-ehf/-ep` 排除主机与端口（大网段避让自己所在段）；`-ao/-nobr/-ntp` 三个"只做一半"的开关 |
| **三类凭据认证** | 口令字典 / `-upf` 已知 user:pass / `-hash` NTLM pass-the-hash / `-sshkey` 私钥登录 |
| **nuclei / afrog 直接吃入** | 模板按结构自动识别；社区模板不需要先转换 |
| **可解释、可复现** | 不加载的模板会给出原因；不做“跑了但永远不命中”的静默丢弃 |

设计取向很明确：**离线、轻量、单机、可审计**。不做多租户、不做会员体系、不做被动代理扫描，也不引入
JS 运行时；反连只做「自己可控的本地/内网 mock 收集器」（默认 `-oob-auto` 自动起，也可用
`-oob-listen` / `-oob-server` 手工指定），不接 ceye、dnslog.cn 这类公网平台——内网断网环境里
它们本来也不可达。

## 界面

Web 控制台（`-web`）只有一套界面，页面全部对应 Lscan 自己的数据模型：

> 下列截图取自本地自建测试环境，其中的主机、地址与命中结果均为靶场测试数据，不对应任何真实资产。

![登录](docs/images/web-login.png)
![概览](docs/images/web-overview.png)
![新建扫描](docs/images/web-scan.png)
![任务列表](docs/images/web-tasks.png)
![项目](docs/images/web-projects.png)
![计划扫描](docs/images/web-schedules.png)
![资产发现](docs/images/web-assets.png)
![命中报告](docs/images/web-reports.png)
![漏洞台账](docs/images/web-ledger-drawer.png)
![漏洞库](docs/images/web-pocs.png)
![设置](docs/images/web-settings.png)

## 快速开始

### 环境

- Go **1.20+**（`go.mod` 声明 1.20；`x/crypto v0.31.0` 起要求 1.20）
- **CGO**：台账 / 控制台的 SQLite 驱动是 `mattn/go-sqlite3`，构建需要 C 编译器（`CGO_ENABLED=1`，默认即为 1）。
  `CGO_ENABLED=0` 的静态构建照样能编译运行，只是没有 SQLite 驱动：台账与 `-web` 不可用
  （启动会提示「当前构建未启用 sqlite 驱动」），扫描主流程（存活 / 端口 / 插件 / PoC / 报告）不受影响。
- 无需联网：模板与指纹规则全部从本地目录读取

### 构建

```bash
git clone https://github.com/sh1yan/Lscan.git lscan && cd lscan
go build -ldflags "-s -w" -o lscan ./cmd/lscan
```

交叉编译（在 macOS / Linux 上出 Windows 版本）：

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "-s -w" -o lscan.exe ./cmd/lscan
```

交叉编译时 Go 会自动关掉 CGO（除非你配了目标平台的 C 工具链），因此这类产物**没有台账**：
纯扫描、出报告可用，`-db` / `-web` 不可用。需要带控制台的 Windows 版，请在装有 mingw 的
环境里用 `CGO_ENABLED=1` 构建。

### 跑起来

```bash
# 信息收集（默认模式：存活 / 端口 / 服务信息 / Web 指纹）
./lscan -h 192.168.1.0/24

# 信息收集 + 口令 / 未授权 / 漏洞验证（含 89 条反连模板，其中 45 条由本地收集器直接验证）
./lscan -h 192.168.1.0/24 -satt

# 只跑指定插件
./lscan -h 192.168.1.0/24 -m ssh,redis,webtitle

# 直接给 URL，只跑 Web 相关
./lscan -u http://192.168.1.5:8080 -m webtitle,poc -np

# 子目录部署的业务系统：URL 里的路径会成为 PoC 的基路径
# （模板 path: /admin → http://192.168.1.5:8080/app/v1/admin）
./lscan -u http://192.168.1.5:8080/app/v1/ -m poc -np

# 全端口 + JSONL 结果 + 排除 ssh
./lscan -h 10.0.0.0/24 -p 1-65535 -tps 2000 -nm ssh -json out.jsonl

# 只跑 PoC，只挑高危，出一份离线 HTML 报告
./lscan -u http://192.168.1.5:8080 -m poc -poc ./pocs -pocsev critical,high -np -html report.html

# Web 控制台 + 本地台账（密码打印在终端）
./lscan -web

# 版本号 / 资产清单 / SARIF（CI 用）
./lscan -version
./lscan -h 10.0.0.0/24 -p 80,443,3306 -assets assets.csv
./lscan -h 10.0.0.0/24 -satt -sarif lscan.sarif
```

`-h` 是「目标」参数，帮助信息用下面两种方式看：

```bash
./lscan                 # 不带参数：打印横幅 + 完整用法
./lscan -help           # 同上
./lscan -modules        # 列出全部已注册插件
```

也支持位置参数写法（等价于 `-h`），flag 写在目标前或后都可以：

```bash
./lscan 192.168.1.0/24 -satt
./lscan -satt 192.168.1.0/24   # 与上一行等价
```

`-pocdir`（默认 `./pocs`）和 `-plugdir`（默认 `./plugins`）都是**相对当前目录**的路径：
在仓库外面跑会加载不到模板与外部插件。`-poc` 优先于 `-pocdir`，指向单个文件或某个子目录都行。
默认 `./pocs` 不存在、而本次又需要 PoC 时，启动日志会给一条 Warning 说明「本次不会跑任何模板」，
不再静默跳过。

## 工作流程导图

三张图对应三种用法：**整体全流程**（所有运行形态共用同一套阶段）、**默认信息收集模式**（`-h` 只给目标）、
**`-satt` 全量扫描探测模式**。图里的阶段名与启动日志打印的阶段名一致，排查时可以直接对着日志看走到哪一步。

### 1. 整体全流程

```mermaid
flowchart TD
    A["lscan 参数"] --> B["config.Parse：参数校验<br/>取值非法 → exit 2"]
    B --> C["target.Build：目标集合展开<br/>超过 4,194,304 台 → exit 1"]
    C --> D{"运行形态"}

    D -->|"-web"| W["Web 控制台<br/>单页界面 + /api/* + 本地台账"]

    D -->|"-u / -uf"| U0["URL 直连：跳过存活与端口扫描"]
    U0 --> U1["webtitle：标题 / 状态码 / 技术指纹"]

    D -->|"-m 单插件"| M0["单插件流水线<br/>存活 → 端口 → 仅指定插件"]

    D -->|"默认 -ifms / -satt"| F0["初始化<br/>台账任务 + 内置指纹库 + 自动反连（仅 -satt）"]
    F0 --> F1["① 存活探测<br/>ICMP，失败回退 TCP（-np 跳过）"]
    F1 --> F2["② 端口扫描<br/>三态 / 自适应超时 / 链路档位 / -resume 续扫"]
    F2 --> F3["③ 插件分发<br/>端口 → 插件；陌生端口先做服务指纹"]
    F3 --> F4["④ PoC 阶段<br/>仅在启用 poc 时执行"]

    U1 --> G{"启用 poc？"}
    G -->|是| F4
    G -->|否| R

    M0 --> R["收尾：统计 + 关闭反连收集器"]
    F4 --> R
    R --> O["报告与台账<br/>文本 / JSONL / HTML / 汇总 JSON / SARIF / 资产 CSV<br/>findings + occurrences + assets 入库"]
    O --> Z["退出码：0 正常结束 / 1 扫描期异常 / 2 开扫前就失败 / 3 被中止（结果不完整）"]
```

### 2. 默认信息收集模式（`-h` 只给目标，等价 `-ifms`）

只做「资产看得见」的部分：存活、端口、Web 标识与主机身份。不发口令、不验证漏洞、不起反连收集器。

```mermaid
flowchart TD
    A["lscan -h 10.0.0.0/24<br/>默认信息收集模式"] --> B["① 存活探测<br/>ICMP，失败回退 TCP"]
    B -->|"无存活主机"| B1["提示可用 -np 跳过"] --> Z["正常结束"]
    B --> C["② 端口扫描<br/>默认端口表 / -p / -pf / -apon"]
    C --> D["③ 插件分发<br/>只含信息收集类插件"]
    D --> E{"端口有专属插件？"}
    E -->|"139"| F["netbios<br/>计算机名 / 域 / 系统版本"]
    E -->|"135"| G["find-net<br/>DCOM 主机名与域"]
    E -->|"其它开放端口"| H["webtitle<br/>标题 / 状态码 / 技术指纹 / favicon"]
    F --> I["结果输出"]
    G --> I
    H --> I
    I --> J["文本 + JSONL + 台账<br/>端口开放即记为资产"]
    J --> K["本模式不做：口令爆破 / 未授权访问 / 漏洞验证<br/>反连收集器 / 陌生端口的服务指纹主动探测"]
```

### 3. 全量扫描探测模式（`-satt`）

在信息收集的基础上加上「打点」：口令与未授权、漏洞验证、PoC 模板，以及默认开启的本地反连收集器。

```mermaid
flowchart TD
    A["lscan -h 10.0.0.0/24 -satt"] --> B["初始化<br/>自动反连收集器 0.0.0.0:9999<br/>端口占用时 9999→9995 退让；地址按目标出口 IP 推导"]
    B --> C["① 存活探测 → ② 端口扫描<br/>与默认模式同一内核"]
    C --> D["③ 插件分发"]
    D --> E{"端口类型"}
    E -->|"服务端口：21 22 445 3389 1433 3306 5432 1521 6379 27017 11211 9200 161"| F["口令与未授权插件<br/>ftp ssh smb rdp mssql mysql postgres oracle<br/>redis mongodb memcached elastic snmp"]
    E -->|"漏洞特征端口：445 1099 2375 6443 10250 2379 2181"| G["漏洞验证插件<br/>ms17010 smbghost rmi docker k8s zookeeper"]
    E -->|"无专属插件"| H["服务指纹 Probe（≤2s，单主机上限 32 个端口）<br/>被动 banner + 主动探针 + TLS/HTTP"]
    H -->|"识别为已知服务"| F
    H -->|"识别为 Web 或无法识别"| I["webtitle"]
    F --> J["④ PoC 阶段<br/>1,698 个模板 / 默认加载 1,654 条<br/>89 条依赖反连"]
    G --> J
    I --> J
    J --> K["模板内 oobCheck + 收尾滞后校验（-oob-wait）<br/>命中记录请求 / 响应 / 来源地址"]
    K --> L["收尾：关闭收集器 → 汇总 → 报告 → 台账"]
```

`-satt` 的反连能力可以关（`-oob-auto=false`，89 条盲打模板会在加载阶段跳过并给出原因），
也可以换成内网独立收集器（`-oob-server`），细节见 [docs/OOB.md](docs/OOB.md)。

## 命令行参数

### 目标与范围

| 参数 | 说明 |
|---|---|
| `-h, -host` | 目标：`1.2.3.4` / `1.2.3.1-255` / `1.2.3.0/24` / `a.com`，逗号分隔。写成 `host:port` 时扫「默认端口表 + 该端口」；只扫单个端口请用 `-p` |
| `-hf` | 目标文件（每行一个 IP / CIDR / `host:port`，`#` 开头为注释；`host:port` 只对该主机生效，见下） |
| `-p` / `-pf` | 端口列表 / 端口文件：`22` `1-65535` `22,80,3306`（两者只能给一个，同时给直接报错；`-apon` 与二者互斥） |
| `-u` / `-uf` | 直接给 URL（跳过主机与端口阶段，只跑 Web / PoC）。**带路径的 URL 会成为 PoC 的基路径**：`http://h/app/v1/index.php` → 模板 `path: /admin` 请求 `http://h/app/v1/admin`；同 origin 的不同路径是**不同目标**；要打站点根就把模板 path 写成 `^/admin`（见 [POC_GUIDE](docs/POC_GUIDE.md)「path 的解析规则」） |
| `-m` / `-nm` | 只运行 / 排除指定插件（逗号分隔，支持别名）。`-m portscan`/`survival` 是引擎阶段；`-m fingerprint` 只跑服务指纹（自动带端口阶段），`-nm fingerprint` 等价 `-nosp` |
| `-ifms` / `-satt` | 信息收集模式（默认）/ 全量扫描探测模式 |
| `-apon` | 全端口扫描（与 `-p`/`-pf` 互斥：同时给会直接报错） |
| `-np` | 跳过存活探测 |
| **`-eh` / `-ehf`** | **排除主机**：`-eh 10.0.0.1,10.0.1.0/24` / 文件（每行一个，支持 `#` 注释） |
| **`-ep`** | **排除端口**：`-ep 22,8000-8010`（对 `-p`/`-pf`/`-apon`/默认端口表/`-hf` 的 `host:port` 一律生效） |

#### `-hf` 里的 `host:port` 是逐主机约束

目标文件里带端口的行只作用于那一台主机，不会把端口扩散到整个网段：

```text
# hosts.txt
10.0.0.5:8080      # 只扫 10.0.0.5 的 8080
10.0.0.6           # 普通主机，扫 -p / 默认端口表
10.0.0.7-9         # 同上，展开成 10.0.0.7 / .8 / .9
```

```bash
./lscan -hf hosts.txt              # 10.0.0.5 只扫 8080；其余扫默认端口表
./lscan -hf hosts.txt -p 22,443    # 显式给 -p 时取并集：10.0.0.5 扫 22,443,8080
```

显式 `-p` / `-pf` / `-apon` 会和绑定端口取并集，避免"写了 `-p` 却只扫一个端口"的意外；
没给 `-p` 时，绑定主机只扫它自己声明的端口。

#### 目标规模上限

单条目标表达式展开后超过 **4,194,304 台**（`1<<22`，约 330 MB 内存）会直接报错，不进入扫描：

```text
[ERROR] 扫描异常: 目标段 "10.0.0.0/8" 展开后有 16777216 台主机，超过单次上限 4194304；
        请拆成更小的段或用 -hf 分文件扫
```

`/8`、`/4`、`/0` 这类写法本来也扫不完，早失败比跑到一半 OOM 好查。大网段请拆段或用 `-hf` 分批。

### 并发、超时与限速

| 参数 | 说明 |
|---|---|
| `-tps` | 端口扫描并发（默认 1000，内建上限 8192） |
| `-t` | 单目标口令爆破并发（默认 8） |
| `-wt` / `-wto` | Web 并发（默认 200）/ Web 超时（默认 3s） |
| `-time` | TCP 超时（支持 `2s`、`500ms`，纯数字按秒） |
| `-retry` | 超时端口重试次数（默认 1；只重试超时，RST 不重试） |
| `-rate` | 全局每秒请求上限（0 = 不限速） |
| `-no-adaptive` | 关闭「按主机 RTT 折算」的自适应连接超时（默认开） |
| `-link-profile` | 链路档位 `auto` / `lan` / `metro` / `wan`：决定全端口扫描的预算与速率上限 |
| `-resume` | 断点文件：存在则跳过已完成主机续扫，运行中持续写进度（签名覆盖目标+端口集，且要求目标顺序一致，改动后需换文件） |
| `-states` | 逐条上报 `closed` / `filtered` 端口判定（默认只给汇总计数；开关打开后 Info 级可见） |
| **`-gt`** | **全局超时**：`-gt 3600` 或 `-gt 1h`。到点中止扫描并**写完已有报告**（与单插件的 `-vuln-budget` 是两层预算） |
| **`-nsp`** | 关闭子网预筛（默认对 >1024 个目标按 /24 抽样跳过空段） |
| **`-iface`** | 绑定本地出口 IP（多网卡 / 多 VPN 时必须，日志会回显实际绑定的地址；非本机地址直接报错） |

### 阶段开关（只做一半的扫描）

| 参数 | 说明 |
|---|---|
| **`-ao`** | 仅存活探测：摸底场景只关心"哪些机器活着"，端口与插件一律不跑 |
| **`-nobr`** | 禁用**全部口令类插件**（按插件类别过滤，不是按名字列表——新增插件不会漏）。只做信息收集与未授权/漏洞检测 |
| **`-ntp`** | 存活探测禁用 TCP 补充探测（只信 ICMP） |

```bash
./lscan -h 10.0.0.0/16 -ao -gt 600                    # 只摸底
./lscan -h 10.0.0.0/16 -satt -nobr                    # 只测绘，不打任何认证
./lscan -h 10.0.0.0/16 -eh 10.0.5.0/24 -ep 25,9100    # 跳过办公段与打印机端口
```

### 凭据

| 参数 | 说明 |
|---|---|
| `-user` / `-userf` / `-pwd` / `-pwdf` | 自定义账号 / 密码字典 |
| **`-upf`** | **用户:密码对文件**（每行 `user:pass`）。给了它**就不再跑笛卡尔积**——已知有效凭据直连验证，快两个数量级且不触发锁定 |
| **`-hashf` / `-hash`** | **NTLM hash**（SMB/WMI pass-the-hash）。接受 32 位 hex、`LM:NT`（自动取 NT 段）、`0x` 前缀三种写法 |
| **`-sshkey`** | SSH 私钥文件（密钥登录；启动时解析，非法/加密私钥直接报错） |
| **`-domain`** | 认证域（SMB / LDAP） |

密码字典里写 `{user}123`、`{user}@2019` 会按**每个账号**派生成 `<user>123` 的变体
（渲染在爆破引擎里按各插件自己的账号列表做，不是用全局账号表预展开）。

### 参数校验与退出码

参数错误在**开扫之前**就停下来，不做静默修正——「我调了参数怎么没变化」比报错更难排查。
校验只针对用户**显式写过**的参数，默认值永远合法，不会因为默认值把一次正常扫描拦下来。

| 输入 | 之前 | 现在（exit 2，不进入扫描） |
|---|---|---|
| `-p 100-1` | 静默当成 1-100 扫 | `参数错误: 端口区间左右颠倒: "100-1"（应为 1-100）` |
| `-p 0` / `-p 70000` | 扫到一半才报错 | `参数错误: 端口 0 越界（合法范围 1-65535）` |
| `-p 80,,443` | 静默忽略空项 | `参数错误: 端口表达式 "80,,443" 里有空的项（检查多余的逗号）` |
| `-t 0` / `-tps 0` / `-wt -3` | 静默回落默认值 | `参数错误: -t 爆破并发必须 ≥ 1（当前 0）` |
| `-rate -1` | 静默变成不限速 | `参数错误: -rate 每秒请求上限不能为负（当前 -1；0 表示不限速）` |
| `-time 0` / `-wto 0` | 回落 2s / 3s | `参数错误: -time 超时必须大于 0（当前 0s）` |
| `-time abc` / `-time=` | 静默当默认值 | `参数错误: -time 无法解析时长 "abc"…`；多个时长同时写错时按声明顺序全部列出 |
| `-p 80 -pf ports.txt` | 静默按 `-p` 执行 | `参数错误: -p 与 -pf 不能同时使用：请二选一` |
| `-o x -db x` / `-o x -resume x` | 两个写者互相覆盖，exit 0 | `参数错误: -o 与 -db 不能指向同一个文件（x）：两个写者会互相覆盖` |
| `-eh 999.0.0.1` | 打完横幅才报「扫描异常」，exit 1 | `参数错误: 排除项 "999.0.0.1" 不是合法 IP（每段取值应为 0-255）`，exit 2 |

退出码：

| 码 | 含义 |
|---|---|
| `0` | 扫描正常结束（含"零命中"——有没有命中看报告，不代表失败）；`-help` / 不带参数也返回 0 |
| `1` | 扫描期异常：目标解析/展开失败（如超过 419 万台）、断点文件不匹配或损坏 |
| `2` | 开扫前就失败：参数取值非法、`-m` 里有未知插件、`-poc` 路径不可用、报告文件打不开；同时打印用法 |
| `3` | 被中止，**结果不完整**：`-gt` 到点、Ctrl-C、控制台停止任务。已完成的命中/资产照常落盘，报告照常生成，日志末行是「扫描中止（结果不完整）」，不是「扫描完成」 |

```bash
./lscan -p 100-1 -h 10.0.0.0/24          # exit 2，参数错误
./lscan -h 10.0.0.0/8 -np                # exit 1，目标段超过单次展开上限
./lscan -resume bad.resume -h 10.0.0.5   # 若 bad.resume 已损坏/签名不匹配：exit 1
./lscan -h 10.0.0.0/16 -np -gt 30s        # 到点中止：exit 3（部分结果已落盘，别当全量报告）
```

写错参数后脚本会立刻失败，不会把"零结果"当成"扫干净了"。

### 端口扫描内核（三态 / 自适应 / 断点续扫）

端口扫描这一层按下面的语义工作（实现细节见
[docs/PORT_SCAN_KERNEL.md](docs/PORT_SCAN_KERNEL.md)）：

| 结论 | 判定 | 含义 |
|---|---|---|
| `open` | 三次握手完成 | 端口开放 |
| `closed` | 收到 RST（`connection refused`） | 主机在线、端口确定关闭——这是最强的存活信号，**不重试** |
| `filtered` | 超时（无响应） | 被防火墙丢弃或链路太慢；两者不可区分，**绝不算 closed** |
| `unknown` | 其它错误（no route / fd 耗尽…） | 不计入该主机的丢包统计，避免污染判断 |

- **自适应超时**：每主机维护 RTT 的 EWMA（只吃非超时样本，否则丢包会自抬预算、越扫越慢），
  首次探测的超时 = `clamp(4×RTT, 1s, -time)`；重试用满 `-time` 并逐次升级（1.5×、2×…）。
  某台主机连续 5 次超时说明它在策略性丢包，直接关掉它的重试（重试只会把成本翻三倍）。
  `-no-adaptive` 可退回"每个探测都用满 `-time`"的旧行为。
- **链路档位**（`-link-profile`）：`auto` 按目标是否私网选 `lan`/`wan`，也可显式指定 `metro`。
  档位给出「单主机全端口的时间预算」与速率上下界，再由端口数反推速率与并发：

  | 档位 | 预算 | 速率区间 |
  |---|---|---|
  | `lan` | 120 s | 300–4000 /s |
  | `metro` | 180 s | 200–2500 /s |
  | `wan` | 300 s | 120–800 /s |

  用户显式给的 `-tps` / `-rate` 始终是天花板。
- **拥塞控制**：设了 `-rate` 时启用轻量 AIMD——只以「收到 RST 的主机 RTT 相对基线抬升」为信号
  （**不**看 filtered 比例：全过滤目标丢包率恒 100%，拿它当拥塞信号会把速率永久压死），
  抬升 3 倍乘性降速、恢复后加性升速，变化写日志（30 s 一次）。
- **断点续扫**（`-resume resume.lscan`）：

  ```bash
  ./lscan -h 10.0.0.0/24 -p 1-65535 -resume scan.lscan     # 第一次
  # Ctrl-C 或异常退出后，原命令再跑一次即可续扫
  ./lscan -h 10.0.0.0/24 -p 1-65535 -resume scan.lscan
  ```

  进度文件是 JSONL（header + 完成主机 + 开放端口 + 已扫游标），签名是「目标集 × 端口集」的
  sha256：目标或端口变了会**报错**而不是静默复用（否则会把上一批目标的结果混进来）。
  报错信息会同时给出「断点记录的探测数」和「本次计划的探测数」——签名是哈希，
  只有这两个数能让人一眼判断是改了目标还是改了端口。
  续扫成功时日志带上断点文件的创建时间，便于判断这份进度是不是几天前的陈旧数据。
  改完目标/端口要换 `-resume` 路径或删掉旧文件，不存在「部分复用」的中间态。
  **目标的顺序也属于签名**：游标是按位置记录的，同一批目标换个顺序（如 `a,b` 与 `b,a`）
  会报「目标顺序与本次不同」——按原顺序重跑或换文件即可，不会出现"跳过了错误主机"的静默漏扫。
  文件里是完整内网目标集 + 开放端口，等价于资产清单（`.gitignore` 已排除 `*.resume`，
  别贴进工单或提交仓库）。
  语义是「至少一次」——connect 扫描幂等，重启会重扫游标之后的尾部。内存只随主机数增长，
  `/24` 全端口（1677 万探测）也不会把内存吃穿。

### 输出

| 参数 | 说明 |
|---|---|
| `-o` | 文本报告（默认 `outcome.txt`，每次运行覆盖；与 `-json` 不能同路径） |
| `-json` | JSONL 结果，每行一条 `Result`（`Data` 为嵌套结构） |
| **`-ndjson`** | **扁平 NDJSON 打到 stdout**，供 agent / `jq` 管道消费（`type`/`target`/`port`/`severity`/`username` 在第一层）。开启后横幅/日志/人类可读行全部走 stderr，stdout 只有 JSON |
| **`-flush`** | 每 N 条结果 flush 落盘（**默认 1 = 每条**；`0` = 只在结束时）。默认值保证 `kill -9` / OOM 时不丢已产生的结果 |
| `-html` | 自包含 HTML 报告（单文件、无外链、离线可开、可打印 PDF） |
| `-json-summary` | 汇总 JSON（`meta` + `summary` + `results`） |
| `-sarif` | SARIF 2.1.0 报告（GitHub Code Scanning / DefectDojo 等平台可直接读） |
| `-assets` | 资产清单 CSV（`host,port,service,title,tech,url`），CLI 单次扫描就能出 |
| `-logl` / `-q` / `-no-color` | 日志等级 0-5（默认 3）/ 静默只输出命中 / 关闭颜色。**ERROR 不受这两者影响，始终输出**（否则失败时只剩一个退出码，没有任何原因） |

### 网络

| 参数 | 说明 |
|---|---|
| `-socks5` / `-proxy` | SOCKS5 / HTTP 代理，**全流量生效**（含 SMB、RDP、SNMP、PoC tcp/udp） |
| **`-ua`** | 自定义 User-Agent |
| **`-cookie`** | 全局 Cookie：带登录态的 PoC（后台弱口令、越权、未授权接口）靠它才能跑 |
| **`-max-redirect`** | HTTP 最大重定向次数（默认 10；`0` = 完全不跟随；`N` = 最多跟 **N 跳**，`webtitle` 与 PoC 同一口径） |
| `-nosp` | 关闭服务 banner 指纹（非标准端口的服务识别） |
| `-nofp` | 关闭内置 Web 技术指纹库（默认启用，约 1.6 万条） |
| `-fprules` | 外部 Web 技术指纹规则（wappalyzer 格式 YAML），**替换**内置库；文件不可用时 WARN 并关闭技术指纹 |
| `-fpassets` | 抓几个同源 JS/CSS 做内容指纹（默认 10，0 关闭） |

### PoC 模板

| 参数 | 说明 |
|---|---|
| `-poc` | PoC 文件或目录（独占，优先于 `-pocdir`） |
| `-pocdir` | 模板目录（默认 `./pocs`） |
| `-pocsev` / `-poctag` / `-pockw` | 按级别 / 标签 / 关键字（id、name、tags）筛选；`-pocsev` 只接受 `critical,high,medium,low,info`，写错直接报错 |
| `-pocmax` / `-poct` | 最多加载多少条模板 / 单目标内 PoC 并发（默认 8） |
| `-poc-cache` | 同一目标内对相同 GET 请求做 5s 复用（默认关，省约 170 次重复请求/目标；缓存 key 含 `follow_redirects`，不同重定向策略不会串用） |
| `-vuln-budget` | 单目标漏洞类插件（含 PoC）执行预算（默认 10m）。打穿即中止并在收尾日志里告警「可能漏扫」，而不是静默砍掉 |

模板格式**按结构自动识别**，不看后缀：

| 格式 | 识别依据 |
|---|---|
| Lscan / xray v2 | 有 `rules` 段 |
| afrog | 与 xray 结构接近，走同一条路径 |
| **nuclei** | 有 `http` / `requests` 段且没有 `rules` 段，由 `pkg/poc/nuclei.go` 适配（`word`/`regex`/`status`/`size`/`binary`/`dsl` matcher → Lscan 表达式，`matchers-condition` → `&&`/`\|\|`） |

nuclei 模板可直接吃，不需要先转换：

```bash
./lscan -u https://target -m poc -poc ~/nuclei-templates/http/cves/ -pocsev critical,high
```

表达不出来的 matcher（如 `xpath`）会让**整条规则跳过并报错**，不生成"永远为假"或
"请求成功即命中"的规则——半吊子转换比不加载有害得多。

表达式引擎新增加解密原语（`aesCBC` / `aesGCM` / `aesCBCDecrypt` / `shiroKey`），
这让 Shiro key 爆破、Weblogic T3、JWT 伪造这类"先构造加密载荷再判定"的模板第一次能写出来：

```bash
./lscan -u http://target -m poc -poc pocs/vulnerability/shiro-key.yaml -np
```

### Redis 利用链

默认**只检测未授权**，只有显式给了载荷参数才动手：

| 参数 | 说明 |
|---|---|
| `-redis-file` | 本地公钥文件 → 写目标 `~/.ssh/authorized_keys` |
| `-redis-shell` | 写 webshell 的绝对路径（如 `/var/www/html/s.php`） |
| `-redis-write-path` | 任意文件写入的目标路径 |
| `-redis-write-content` / `-redis-write-file` | 写入内容 / 从本地文件读 |
| `-noredis` | 显式关闭利用，只报未授权 |

每条动作**单独上报**（"写公钥成功但写 webshell 失败"必须能看出来）。未实现主从复制 RCE——
它需要扫描器自起伪造 master，且失败会在目标留下 `SLAVEOF` 配置。

### 反连（OOB）

| 参数 | 说明 |
|---|---|
| `-oob-auto` | 扫描探测模式（`-satt` / `-m poc`）下自动起本地收集器（**默认开**，`false` 关闭） |
| `-oob-listen` | 在本进程起 mock 反连收集器，如 `0.0.0.0:9999`（自动模式实际用的就是它，默认 `0.0.0.0:9999`） |
| `-oob-server` | 扫描侧使用的收集器地址，如 `http://10.0.0.5:9999`（给了它就不再起本地监听） |
| `-oob-advertise` | 写进模板的反连主机/域名（空 = 按本次目标探测本机出口 IP） |
| `-oob-wait` | 模板断言落空后，等待反连命中的时间（默认 3s，0 关闭滞后校验） |
| `-oob-dns-suffix` | 反连域名后缀（如 `oob.example.com`）。**只依赖 `{{oob.DNS}}` 的模板**（本地 mock 是 HTTP，验不回来）在没有它时会在加载阶段被跳过并给出原因；配置后 `{{oob.DNS}}` 渲染为 `<token>.<后缀>`，交给自建权威 DNS 收集器核对 |


### 本地台账与控制台

| 参数 | 说明 |
|---|---|
| `-db` | 台账 SQLite 文件（默认 `lscan.db`） |
| `-no-save-db` | 本次扫描不写台账（报告文件照常） |
| `-web` | 启动 Web 控制台（不扫描） |
| `-web-addr` / `-web-pass` | 监听地址（默认 `127.0.0.1:8899`）/ 访问密码（空 = 每次随机生成并打印） |

### 其它

| 参数 | 说明 |
|---|---|
| `-plugdir` | 外部工具插件目录（默认 `./plugins`） |
| `-modules` | 列出插件（不加载模板与指纹库，内存约 5 MB） |
| `-version` | 打印版本号并退出 |
| `-sc` | MS17-010 shellcode（`bind` / `add` / `guest` / `file:path` / hex），仅配合 `-m ms17010exp` |

## 插件清单

> 相对 v2.3.0 公开版本新增 21 个插件（未授权类 6 + 中间件 5 + 明文协议 4 + 工控基础协议 6），
> 新增参数的完整说明见 [docs/CAPABILITY_EXPANSION.md](docs/CAPABILITY_EXPANSION.md)。

### 信息收集（默认模式执行）

| 插件 | 端口 | 说明 |
|---|---|---|
| `webtitle` | 任意 | Web 标题 / 状态码 / 响应长度 / 技术指纹（内置 1.6 万条规则 + favicon mmh3 + 同源资源指纹） |
| `netbios` | 139（+137/udp） | NetBIOS 计算机名 / 域 / 系统版本 |
| `find-net` | 135 | DCOM 探测主机名与域 |
| `dns` / `dnstcp` | 53/udp · 53/tcp | DNS 版本（CHAOS version.bind）+ 开放递归检测 |
| `bacnet` | 47808/udp | BACnet/IP 楼宇自控设备识别 |
| `survival` / `portscan` | — | 引擎阶段：存活探测（ICMP，失败回退 TCP）/ 端口扫描 |

### 口令与未授权（`-satt` 执行）

| 插件 | 端口 | 说明 |
|---|---|---|
| `ssh` | 22 | 版本识别 + 口令爆破（支持 `-sshkey` 私钥登录） |
| `ftp` | 21 | 口令爆破 + 登录后目录列举 |
| `smb` | 445 | SMB 口令爆破（支持 `-hash` pass-the-hash） |
| `rdp` | 3389 | RDP 口令爆破 |
| `mysql` `mssql` `postgres` `oracle` | 3306 / 1433 / 5432 / 1521 | 数据库口令爆破 |
| `redis` | 6379 | 未授权 → 口令爆破 → **写公钥/webshell/任意文件**（需显式参数） |
| `mongodb` | 27017 | 匿名访问 → 口令爆破 |
| `memcached` | 11211 | 未授权访问 |
| `elastic` | 9200 | 未授权 → 口令爆破 |
| `snmp` | 161/udp | 团体名探测 + 系统信息读取 |
| `telnet` | 23/2323 | 弱口令 + **无认证直接给 shell** |
| `smtp` | 25/465/587 | 开放中继 + VRFY 用户枚举 + 弱口令 |
| `pop3` / `imap` | 110/995 · 143/993 | 用户枚举 + 弱口令（IMAP 含 `PREAUTH` 免认证） |
| `ldap` | 389 | **匿名绑定** + RootDSE 域信息 + 弱口令 |
| `rabbitmq` | 5672/15672 | 管理台未授权 + AMQP 协议级口令校验 |
| `neo4j` | 7474/7687 | HTTP API 未授权 + Bolt 默认口令 |

### 漏洞验证（`-satt` 执行）

| 插件 | 端口 | 说明 |
|---|---|---|
| `poc` | Web | YAML 模板驱动的 Web 漏洞验证（xray v2 兼容，**自动识别 nuclei / afrog 格式**） |
| `ms17010` | 445 | MS17-010 永恒之蓝检测（含 DOUBLEPULSAR 判定） |
| `smbghost` | 445 | CVE-2020-0796 检测 |
| `rmi` | 1099 | RMI Registry 反序列化风险 |
| `docker` | 2375 | Docker Remote API 未授权 |
| `k8s` | 6443 / 10250 / 2379 | K8s API Server / kubelet / etcd 未授权 |
| `zookeeper` | 2181 | 未授权访问（四字命令） |
| **`vnc`** | 5900-5905 | **无密码 VNC**（命中即等于桌面可控） |
| **`jdwp`** | 5005/8000/8787 | **JDWP 调试口**（命中即等于 Java 进程 RCE） |
| **`rsync`** | 873 | 未授权模块列举 |
| **`nfs`** | 2049 | Exports 未授权（RPC NULL + MOUNT EXPORT） |
| **`ipmi`** | 623/udp | CVE-2013-4786 RAKP hash 泄露 |
| **`activemq`** | 8161/61613 | 控制台未授权 / STOMP 未授权 / CVE-2016-3088 路径 |
| **`kafka`** | 9092-9094 | 未授权 topic 列举（ApiVersions 匿名应答） |
| **`cassandra`** | 9042 | 未授权 CQL（STARTUP→READY，可读 release_version） |
| **`modbus`** | 502 | 工控未授权寄存器读取 |
| **`mqtt`** | 1883/8883 | 匿名访问 |
| **`tftp`** | 69/udp | 未授权文件读取（网络设备配置泄露） |

### 仅在显式指定时执行

| 插件 | 说明 |
|---|---|
| `ms17010exp` | MS17-010 载荷投放，需配合 `-sc`，**永不进入默认集合** |

### 外部工具插件（示例）

| 插件 | 说明 |
|---|---|
| `curl-head` | 演示「命令 + 参数模板 + 纯文本输出」的最小接入方式 |
| `nuclei` | 演示 JSONL 输出归一（外部工具结果并入同一套 `Result`） |

## PoC 模板引擎

一份模板 = **请求 + 判定 + 提取**：

```yaml
id: git-config-disclosure

info:
  name: Git 配置泄露（.git/config）
  author: lscan
  severity: high
  tags: disclosure,git

rules:
  r0:
    request:
      method: GET
      path: /.git/config
    expression: response.status == 200 && response.body.bcontains(b"repositoryformatversion")
    extractors:
      - name: remote
        type: regex
        part: body
        regex: 'url\s*=\s*(\S+)'
        group: 1

expression: r0()
```

### 能力范围

- **协议**：HTTP / raw 原始报文 / TCP / UDP / TLS，支持多步 `steps` 交互；
- **变量**：`set` / `payloads`、`{{...}}` 表达式渲染、规则间变量传递；
- **判定**：CEL 风格表达式（`response.status == 200 && response.body.bcontains(b"...")`）、命名组正则、`versionCompare`；
- **爆破**：`brute` 的 `pitchfork` / 笛卡尔积 + `commit` 策略 + 单规则请求上限（默认 3000）；
- **提取**：`regex` / `kval` / `json` / `literal` / `cel`，兼容旧式 `output`；
- **控制流**：`stop_if_match` / `stop_if_mismatch`，`r0() || r1()` 短路优化；`stop_if_match` 只停止后续规则，最终判定仍以模板级 `expression` 为准；
- **404 误报防护**：404 响应上的正文 / 响应头匹配默认不作为漏洞证据；只有显式筛选状态码（如 `response.status == 404`、`status != 200`、`status >= 400`）或 OOB 实际回连才算命中，详见[本次更新](#404-误报防护本次更新)；
- **目标基路径**：`path` 是拼在「目标基路径」后面的——`-u http://h/app/` 的基路径是 `/app/`，`path: /admin` 请求 `/app/admin`；`^/admin` 才从站点根开始（规则表见 [POC_GUIDE](docs/POC_GUIDE.md)）；
- **门控**：`info.requires` + `-fprules` 技术指纹，明确不匹配的技术栈直接跳过，不发请求；
- **证据**：命中时保留请求 / 响应文本（最多 5 条），进 JSONL 与报告；优先级为 **OOB 回连记录 → 最终判定规则 → 其余较近命中**，`true` 前置门不写证据，OOB 命中时报告展示 `oob hit: ...` 而不是目标可能为 404/500 的过程响应。

完整语法、函数表与兼容边界见 **[docs/POC_GUIDE.md](docs/POC_GUIDE.md)**。

### 404 误报防护（本次更新）

内网里常见“统一 404 页 / SPA 回退页 / 反向代理错误页”：HTTP 状态码明明是 `404`，正文却带着首页脚本、框架报错、接口字段，甚至原样回显请求。存量模板里有不少规则只写了正文特征、没有约束状态码，旧引擎会把这类 404 误判成攻击成功。

现在引擎把 **404 响应本身视为不可信证据**，必须在判定式里有独立、明确的依据：

| 响应为 404 时的情况 | 是否命中 | 说明 |
|---|---|---|
| `response.status == 200 && ...` | 否 | 表达式本身为假，与以前一致 |
| 只有 `response.body.bcontains(...)`、`raw_header`、`response.headers[...]` 等正文 / 响应头特征 | **否** | 404 上的内容匹配不构成漏洞证据，不写证据、不应用提取器副作用 |
| `response.status != 0`、`status >= 200`、`status < 600` 等宽松条件 | **否** | 对正常成功响应同样成立，不属于显式接受 404 |
| 显式写出 `status == 404`、`status in [404, ...]`，或 `status != 200`、`status >= 400`、`!(status == 200)` 等真正筛选状态码的条件 | 是 | 模板明确把 404 / 非 200 当作信号，保留原有检测能力 |
| `oobCheck(...)` 且收集器确实收到**该规则**的回连 | 是 | 回连是与 HTTP 状态码无关的独立证据 |
| `expression: true` 的常量规则 | 仅作中性前置门 | 可继续参与多步模板的 `&&` 链，但单独在 404 上不报命中，也不作为命中证据 |
| 无表达式但 `stop_if_match: true` | 否 | “有响应即命中”的写法不再把 404 当成功；200 / 403 等仍按原语义 |

同一口径覆盖 `rules.*.expression`、`rules.*.expressions`（OR 列表）、`brute` 的每个组合、模板级直接对 `response` 求值的表达式，以及自动转换后的 Nuclei / afrog 模板：

- `r0() || r1()`：前一条在 404 上被忽略后继续尝试后面的规则，后一条有真实证据时照常命中；
- `r0() && r1()`：只要关键证据来自不可信的 404 正文匹配，整条模板不命中；
- 非 404（200 / 201 / 302 / 401 / 403 / 500 等）的判定逻辑完全不变；
- 404 门禁只重算表达式，不额外发网络请求；被忽略的 `brute` 组合会继续尝试后续组合。

**证据展示同步修正**：多步模板最多保留 5 条证据，优先带外回连，其次最终判定规则，再补其余较近命中。`CVE-2021-3129` 这类“前置步骤回 404、最终规则回 500 + 命令回显”的模板，报告会展示 `r5` 的 500 证据；OOB 规则的命中在 JSONL / 报告里展示 `oob hit: ...`，而不是 `r0` 那条 404 / 500 的 HTTP 过程响应。

**参数不变**：本次没有新增或修改命令行开关。`-m poc`、`-m webpoc` 以及 `-satt` 的 PoC 阶段自动生效；`-poc` / `-pocdir` / `-pockw` / `-pocsev` / `-pocmax` / `-poct` / `-poc-cache`、OOB 与报告参数用法均不变（全量 `-poc ./pocs` 仍加载 1,609 条可离线模板，另外 89 条 OOB 按反连配置加载或跳过）。

**回归与实测**：

- 旧二进制用内置 `nsq-admin-panel-unauth` 打统一 404 页，报 `high` 且证据为 `HTTP/1.0 404 Not Found`；修复后同一输入命中 0。全部 1,609 条离线可加载模板打统一 404 页：实际 2,401 次请求，命中 0；
- 正常 200 命中、显式 `status == 404` 的 Jumpserver 模板、OOB 回连命中、CVE-2021-3129 的“404 前置步骤 + 真实 500 最终证据”仍全部正常命中；
- 新增 `internal/pocengine/notfound_test.go`（18 组场景）与 OOB 证据选择回归；`go test ./...`、`go vet ./...`、`go test -race` 覆盖相关包均通过。

写模板时仍建议显式写出状态码条件；确实需要把 404 当作漏洞信号时请写成 `response.status == 404 && ...`。完整口径与示例见 [docs/POC_GUIDE.md](docs/POC_GUIDE.md) 第 8.1 节。

### 内置语料

`pocs/` 按「漏洞类型 / 编号体系」分目录，手写示例与导入语料同目录共存，`-poc ./pocs` 一次加载全部：

| 目录 | 内容 |
|---|---|
| `pocs/CVE/` | 446 条 CVE 模板，按年份分子目录（`CVE/2016/CVE-2016-3088.yaml`） |
| `pocs/vulnerability/` | 887 条厂商 / 中间件 / 框架漏洞（RCE、SQLi、上传、反序列化…） |
| `pocs/fingerprinting/` | 131 条指纹与探测模板（WAF、CDN、中间件、服务探活） |
| `pocs/default-pwd/` | 91 条默认口令模板 |
| `pocs/CNVD/` | 51 条 CNVD 编号漏洞 |
| `pocs/unauthorized/` | 36 条导入 + 5 条手写未授权访问（Actuator、Swagger、Nacos、Redis、Memcached…） |
| `pocs/disclosure/` | 34 条导入 + 3 条手写信息泄露（`.git/config`、`.env`、Druid…） |
| `pocs/unverified/` | 11 条本地维护、上游未标注 `verified` 的模板，单独隔离，自行决定是否启用 |
| `pocs/template.yaml`、`pocs/tcp-demo.yaml` | 带注释的模板写法样例（HTTP / TCP） |
| `pocs/IMPORT.md` | 导入清单：复制了什么、跳过了什么、为什么 |

合计 **1,698 个模板文件**（1,677 条从上游导入 + 21 条本地维护），其中 **89 条依赖反连（OOB）**：
45 条能由本地收集器直接验证，44 条只依赖 `{{oob.DNS}}`（没有 `-oob-dns-suffix` 时验不回来，加载期跳过并记原因）。

实际加载口径随反连配置变化：

| 场景 | 加载 | 跳过 |
|---|---|---|
| 默认（`-oob-auto` 开，`-satt` / `-m poc`） | **1,654 条** | 44 条（只依赖 DNS 反连） |
| `-oob-auto=false` | 1,609 条 | 89 条（依赖反连平台） |
| 配了 `-oob-dns-suffix` | 1,698 条 | — |

> 这些模板**默认全部加载，不做风险过滤**（唯一例外是上表那 44 条 DNS 反连模板）。其中约 50 条 RCE 类模板的请求会写文件或执行命令
> （上游模板为了证明漏洞真实存在就是这么写的，例如上传一个随后 `unlink(__FILE__)` 的 php 文件）。
> 靶场/授权环境可以直接跑；生产环境请用 `-pocsev` / `-poctag` / `-pockw` / `-poc` 自己收窄。

导入标准与引擎加载标准完全一致（校验、去重、能力探测），所以不会出现“文件在、模板永远不命中”。

```bash
# 全量加载（启动日志会打印条数与跳过原因）
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs -np

# 只跑 CVE 类里的高危
./lscan -h 10.0.0.0/24 -p 80,443,8080 -m poc -poc pocs/CVE -pocsev critical,high -np

# 按标签 / 关键字挑
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs -poctag cve -np
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs -pockw thinkphp -np
```

内置语料共 **1,698 个模板文件（默认加载 1,654 条）、4,213 条表达式**，其中 2 条上游模板引号写错（`panel-detect`），
加载期编译失败、运行期该规则判失败不命中；`go test ./pkg/poc -run TestCompileCorpus -v` 可核对
（测试按「含反连模板」口径加载）。

### 更新语料

导入是幂等的可复现动作，不是手工复制：

```bash
# afrog 的模板库需要自己克隆到同级目录（本仓库不随附）：
git clone --depth 1 https://github.com/zan8in/afrog.git ../afrog

# 只复制「引擎确实能执行」的模板，并生成清单
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs

# 只看计划，不落盘
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -dry-run
```

两种导入口径，差别就是那 89 条依赖反连的模板要不要：

```bash
# 当前仓库用的口径（保留反连模板）
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -allow-oob
# 离线口径（跳过反连模板）
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs
```

跳过原因会写进清单：依赖 `gopoc` Go 脚本、依赖 javascript 规则（本工具不内置 JS 运行时）。
按离线口径导入时，89 条依赖反连的模板也会被跳过并记明原因——不是"跑了永远不命中"。

明细见 [`pocs/IMPORT.md`](pocs/IMPORT.md)。
导入保留源目录内的相对路径：源语料里的 `CVE/`、`vulnerability/` 等分类目录会原样并入 `pocs/`，与 `pocs/IMPORT.md` 里的条目一一对应。

### 兼容边界

**支持**：HTTP / raw / tcp / udp / ssl、`set` / `payloads`、`rules`、`expression(s)`、`output` / `extractors`、
`brute`、`stop_if_*`、命名组正则、绝大多数 DSL 函数（md5 / base64 / substr / randomInt / versionCompare …）。

**明确不支持（加载期跳过并给出原因）**：

| 能力 | 原因 |
|---|---|
| `type: javascript` | 需要 JS 运行时，内网扫描器不引入 |
| `transport: go` / `gopoc` | 依赖上游 Go 脚本体系 |
| `oobCheck` / `{{oob.*}}` | 默认跳过（无反连收集器）；加 `-oob-server`（或 `-oob-listen`）后可用，见 [docs/OOB.md](docs/OOB.md)。变量含 `oob.URL` / `oob.HTTP` / `oob.Host` / `oob.DNS`；只用 `oob.DNS` 的模板需要额外给 `-oob-dns-suffix` |
| `ysoserial` / `aesCBC` / `pkcs7Pad` 等 | 依赖反序列化 payload 生成库，超出“验证”范围 |

## 服务指纹：让非标准端口也能被正确调度

端口→插件的分发由 `Metadata.Ports` 自动生成，但内网里“服务跑在非标准端口”是常态。
`-satt` 下，对**没有专属插件的开放端口**会先做一次轻量 banner 指纹（默认 ≤2s）：

- **被动 banner**：SSH / FTP / SMTP / POP3 / IMAP / Telnet / MySQL / MSSQL / VNC / RTSP；
- **主动探测**（并发、先命中者胜）：Redis、Memcached、MongoDB、Docker、ZooKeeper、SOCKS5、SMB、RDP、LDAP、PostgreSQL、MQTT、AMQP；
- **TLS + HTTP**：HTTPS 识别，解析 `Server` / `X-Powered-By` 得到产品与版本；
- **端口兜底**：已知服务端口但无 banner 时，输出“仅端口推断”的低置信度结果，不猜未知端口。

结果里附带 `favicon`（mmh3）与 `server`，便于把“同一套系统铺了几十台”归并成一组。

### Web 技术指纹（内置 1.6 万条 + 同源资源）

默认就带着规则库，不需要准备任何外部文件：

```bash
# 开箱即用：只跑指纹识别
./lscan -u http://10.0.0.5:8080 -m webtitle -np
# → tech=Nginx/1.24.0,PHP/8.1.2,ThinkPHP/6.0.3,Vue.js/3.4.21
```

- **数据**：`pkg/webtech/data/` 内嵌两份规则（afrog 手工整理的 `rules.yaml` 10,529 条 +
  wappalyzer 目录 5,965 条），合并去重后约 **16,425 条规则 / 21,318 条匹配式**，数据 2.74 MiB、直接进二进制（go:embed 不压缩）；
  首次解析约 0.2 s（M2 Pro 量级，正则改为按需编译后只剩解析与建预筛索引），
  只发生在需要 Web 指纹的扫描启动阶段（日志会打印条数与耗时）。
- **匹配**：`header`（可按响应头名）、`body`/`html`、`title`、`favicon`（有符号十进制 mmh3，
  与 shodan 对齐）、`cookies`/`meta`（按 key）、`url`、`scriptSrc`/`scripts`/`css`（同源资源）。
  版本模板同时支持 `${version}`/`${name}` 与 wappalyzer 的 `$1`/`$2`。
- **预筛**：1.6 万条正则不可能每条都跑一遍——每条匹配式先抽一个「必现字面量」（≥3 字节），
  全部字面量建成一棵 Aho-Corasick 自动机，扫一遍素材就知道哪些规则需要跑正则；
  抽不出字面量的 799 条规则（多为 header / cookie / meta 查表）进 always 集合直接求值。
  `go test ./pkg/webtech -run Prefilter` 会校验「有预筛 / 无预筛命中集合完全一致」。
- **耗时**（M2 Pro，内置库 16,425 条，`go test -bench` 口径）：空响应体 ≈0.09 ms；
  20 KB 普通页面 ≈37 ms；正文上限 256 KB 时 ≈0.34 s。成本主要是 always 集合把正则
  在全文上跑一遍，因此与页面长度近似线性——`-nofp` 关掉内置库即可归零。
- **内存**：16,425 条规则 / 20,539 个正则**不在装配时编译**，改成首次匹配时编译 +
  4,096 条上限的环形缓存（[regexcache.go](pkg/webtech/regexcache.go)）。装配后活堆约
  **15 MB**（惰性编译前为 55 MB，其中正则本身约 40 MB）；进程峰值 RSS：跑一次 webtitle
  约 **75 MB**（惰性编译前 150 MB），`-nofp` 约 9 MB；`-modules` 不再装配指纹库与模板，约 5 MB（冷启动 0.4 s 内）。
  缓存有上限，规则面再大也不会把内存推回装配期水平；小内存机器仍可用 `-nofp` 或
  `-fprules` 挂精简库。
- **同源资源**（`-fpassets`，默认 10）：抓首页引用的同源 JS/CSS，单文件 256 KB 封顶、
  JS 合计 1 MB、CSS 512 KB、并发 4、只抓同 host，失败即跳过。SPA 首页只有一个
  `<div id="app">`，不抓资源就识别不出 React/Vue/Element Plus——wappalyzer 里约 1/4 的
  规则看的就是 `scriptSrc`。
- **替换 / 关闭**：`-fprules ./rules/webapp-rules.yaml` 用外部库**替换**内置库（想只留公司
  自研系统的特征时用）；`-nofp` 完全关闭，纯服务指纹扫描零额外开销。

规则数据来源与更新方式见 [pkg/webtech/data/README.md](pkg/webtech/data/README.md)。

指纹结果有三个去处：

1. 作为 `plugin=fingerprint` 的信息结果输出（服务 / 产品 / 版本 / banner）；
2. 把后续请求路由给对应插件（3307 → `mysql`，2222 → `ssh`）；
3. 是 Web 时交给 `webtitle` 与 PoC 阶段，并作为 `requires` 门控依据。

关闭用 `-nosp`。信息收集模式（默认）不做主动探测；攻击模式下单主机最多探测 32 个陌生端口，
超出后回落到 `webtitle`，避免端口列表很大时被逐个探测拖慢。

**两套 Web 指纹的分工**（字段不同、用途不同，暂未合并）：

| 字段 | 来源 | 特点 |
|---|---|---|
| `banner` | `pkg/webdict`（241 条手写规则） | 中文/国产系统特征多、输出简名（如 `ThinkPHP`），不关也不受影响 |
| `tech` | `pkg/webtech`（16,425 条，afrog + wappalyzer） | 带版本号（`Nginx/1.24.0`）、覆盖 SPA/JS 生态，`-nofp` 只关这个 |

`requires` 门控只看 `tech`（内置库或 `-fprules` 都算）；两者同时存在时以 `tech` 为准做技术栈判断。

## 反连（OOB）：盲打验证，离线可用

盲打类漏洞（SSRF、盲 RCE、Log4j2/JNDI、XXE 外带、SQL 盲注带外）发出去的请求没有回显，
判定只能靠「目标有没有回连过来」。内网断网环境里公网 DNSLog/CEYE 不可达，所以这里把反连做成本地可部署的：

**默认就开，不需要任何 `-oob-*` 参数**：`-satt`（以及 `-m poc`）会把本地收集器起在
`0.0.0.0:9999`，写进模板的地址按本次目标的出口 IP 推导（不是 127.0.0.1，目标才连得回来）：

```bash
# 一条命令：扫描 + 本地反连收集器（自动启用、扫描结束自动关闭）
./lscan -h 10.0.0.0/24 -p 80,443,8080 -satt

# 只想关掉反连能力（89 条盲打模板会被跳过并记录原因）
./lscan -h 10.0.0.0/24 -satt -oob-auto=false

# 内网一台专门当收集器，多台扫描器共用（此时扫描侧不起本地监听）
# 收集器：./lscan -h 127.0.0.1 -p 1 -np -oob-listen 0.0.0.0:9999 -no-save-db
./lscan -h 10.0.0.0/24 -p 80,443,8080 -satt -oob-server http://10.0.0.5:9999 -oob-wait 5s

# 多网卡 / NAT 环境：显式指定目标能访问到的本机地址或域名
./lscan -h 10.0.0.0/24 -satt -oob-advertise 10.0.0.5
```

自动模式的取舍：

- 端口 9999 被占用时按 9998→9995 退让，再不行交给内核分配，最终地址打在日志里；
- 起不来（权限/端口全占）只告警，扫描照常，依赖反连的模板跳过；
- 只听 `0.0.0.0`，仅本次扫描进程存活期间开启，退出即关；
- 想固定端口就用 `-oob-listen`，想完全掌控就用 `-oob-server`。

模板里就两个东西：反连地址变量与判定函数。

```yaml
rules:
  r0:
    request:
      method: GET
      path: /proxy?url={{oob.URL}}          # 目标会去访问它
    expression: response.status == 200
expression: r0() && oobCheck(oob.ProtocolHTTP, 3)   # 3s 内等到回连就算命中
```

- 变量：`oob.URL` / `oob.Host` / `oob.DNS`（每条「模板 × 目标」一个独立 token）；
- 函数：`oobCheck(protocol, seconds)`，命中即返回 `true` 并写进证据（请求 / 响应 / 来源地址 / 时间）；
- 滞后校验：模板只要渲染过 `{{oob.URL}}`，即使没写 `oobCheck`，跑完后也会按 `-oob-wait` 再看一次——
  很多真实漏洞的回连比响应慢；
- 收集器只记录「谁在什么时间访问了哪条带 token 的路径」，从不解析或执行载荷内容，
  命中按 token 分桶，30 分钟 TTL、单 token 200 条、全局 1 万条封顶；
- 不用反连时不产生任何额外请求：OOB 模板在加载阶段就被跳过并在日志里说明原因。

两件事都由默认行为兜住了，不需要额外操作：

1. **语料**：随仓库的 `pocs/` 是按「启用反连」口径导入的，89 条反连模板（Log4j2、SSRF、
   XXE 外带、Fastjson/JNDI…）都在里面：45 条由本地 HTTP 收集器验证，44 条只依赖 DNS 反连
   （要 `-oob-dns-suffix` 才有意义）。自己按离线口径重导时会丢掉全部 89 条
   （见「更新语料」的两种口径）；
2. **运行**：`-satt` / `-m poc` 默认自动起收集器，`AllowOOB` 为真，模板正常加载。

启动日志会给出确认：

```
自动反连已启用：http://10.0.0.5:9999（本机监听 [::]:9999；本次扫描结束后关闭，-oob-auto=false 可关掉）
已加载 1654 条 PoC 模板（扫描 1698 个文件，耗时 182ms），其中 45 条依赖反连，跳过 44 条（只依赖 DNS 反连（需 -oob-dns-suffix 指向可控权威域名）×44）
```

只有下面几种情况才会"有反连能力但没生效"，日志里都有对应说明：
`-oob-auto=false`、显式 `-oob-server` 探活失败、自动监听起不来、`-m` 里没有 poc 类插件、
或者用离线口径重新导入过语料。

**反连模板是要等的**：每条都可能在 `oobCheck` 或滞后校验上最多等 3 秒（`-oob-wait`）。
单个 Web 目标（M2 Pro，默认 `-poct 8`，默认口径加载 1,654 条）：`-oob-wait 0` 约 49 s，
默认 3 s 约 64 s——多出来的就是等待回连的时间（45 条反连模板 × 等待窗口）。
想压回来：

```bash
-oob-wait 0            # 关掉滞后校验（只保留模板内 oobCheck 的显式等待）
-poct 16               # 提高单目标 PoC 并发（默认 8）
-pocsev critical,high  # 或直接用 -poctag/-pockw 缩小模板集
```

协议细节（hit API、自建收集器怎么对接、限制）见 **[docs/OOB.md](docs/OOB.md)**。

## 报告

```bash
./lscan -h 10.0.0.0/24 -satt \
  -o report.txt -json out.jsonl -html report.html \
  -json-summary summary.json -sarif lscan.sarif -assets assets.csv
```

| 产物 | 内容 |
|---|---|
| `-o` 文本 | 逐条结果，便于 `grep` |
| `-json` JSONL | 每行一条 `Result`，便于二次处理 / 入库 |
| `-html` | 单文件自包含报告：级别统计卡片 + 按严重度排序的结果表，无外链、无 CDN、无 JS 依赖 |
| `-json-summary` | `{meta, summary, results}` 完整文档 |
| `-sarif` | SARIF 2.1.0：`ruleId` 用「插件/标题」、级别映射 critical/high→error、medium→warning、其余 note，带 `partialFingerprints`，可直接接 CI / 代码扫描平台 |
| `-assets` | 资产清单 CSV：`host,port,service,title,tech,url`，与台账 `assets` 表同语义；单元格做公式注入中和 |

同一个端口开了但没有任何插件命中时，`-assets` 也会把它列出来（端口开放本身就是资产）；
`-u` 模式没有端口扫描，则用 webtitle 认出 host:port 兜底。

`Result.data` 里带 PoC 的 `poc` / `rule` / 提取字段 / 请求响应证据；控制台只显示单行短值，
完整证据在 JSONL 与报告里。

## Web 控制台与本地台账

```bash
./lscan -web                                                  # 127.0.0.1:8899，密码打印在终端
./lscan -web -web-pass my-secret -db /data/lscan.db -web-addr 0.0.0.0:8899
```

只有一套界面：左侧分区导航（工作台 / 自动化 / 结果 / 数据 / 其他），每个页面都对应 Lscan 的真实能力。
没有会员、集群、被动扫描这类不存在的入口。

| 页面 | 做什么 | 数据来源 |
|---|---|---|
| 概览 | 任务 / 命中 / 待研判 / 漏洞库 / 项目 / 计划计数，级别分布，资产概览，最近任务与命中 | 台账 `Stats()` |
| 新建扫描 | 表单建任务（等价于拼 CLI argv），可挂到项目 | `internal/engine` 进程内执行 |
| 任务列表 | 独立一页：按项目过滤、关键字搜索、实时进度与日志、停止、**删除单条任务**、改挂项目、导出 HTML / JSONL；任务抽屉里同时看本次命中与本次发现的资产 | `tasks` + 内存实时进度 |
| 项目 | 任务的归档单位：增删改查、默认目标，按项目看任务 / 台账 / 计划 / 最近扫描 | `projects` + `tasks.project_id` |
| 计划扫描 | 选定项目 + 固定节奏（30 分钟 ~ 每周或自定义）自动重扫，可启停 / 立即执行 | `schedules` + 进程内调度器 |
| 资产发现 | 开放端口清单：一台主机的一个端口一行，跨任务保留首次 / 最近发现时间与次数；web 端口带标题 / 指纹，可按项目 / 服务 / 关键字过滤、排序、导出 CSV | `assets` + `asset_scans` |
| 命中报告 | 每条命中一行（含重复命中），带请求 / 响应证据 | `occurrences` |
| 漏洞台账 | 按「目标+端口+插件+标题」去重，四态流转 + 备注，跨任务累计次数，导出 CSV | `findings` |
| 漏洞库 | 列出 `-pocdir` 目录能加载的模板（含按级别 / 标签统计），点开看元信息与 YAML 原文 | `pkg/poc` |
| 设置 | 版本、监听地址、台账路径、PoC 目录 / 条数、项目 / 计划数、常用启动命令 | 进程内状态 |

控制台**不限制同时执行的扫描任务数**（本机单用户工具，同时跑几个由使用者决定）。
会话用一个密码搞定：登录后下发 HttpOnly + `SameSite=Strict` Cookie（页面用）+ Bearer token（脚本用），
`/api/*` 一律校验，默认 7 天有效；`/api/health` 免登录，但**只回 `{"ok":true}`**
（版本 / 运行时长 / 任务数这些信息要登录后看 `/api/me`，免得免登录接口替对方做指纹）；
`/console` 作为兼容入口 302 到 `/`。细节见 [docs/WEB_CONSOLE.md](docs/WEB_CONSOLE.md)。

**对外开放 + 弱口令会拒绝启动**：`-web-addr` 不是回环地址、而 `-web-pass` 少于 12 个字符时，
直接报错退出（`-web-addr 127.0.0.1` 时不受此限，密码强度由使用者自己负责）。
所有改状态的 `/api/*` 请求还会做一次同源校验：带 `Origin` 时必须与 `Host` 一致，
`Sec-Fetch-Site` 为 `cross-site` / `same-site` 时拒绝——Cookie 本身是 `SameSite=Strict`，
这一层是纵深；curl / 脚本不带这些头，照常放行。

#### 登录限速

`-web-pass` 允许自己设口令，`-web-addr 0.0.0.0` 又允许它对整个局域网开放，所以 `/api/login` 不能裸跑：

- 连续失败 < 5 次：正常 `401`，不惩罚（防手滑）；
- 第 5 次起进入退避：`30s` 起步，每多失败一次翻倍，封顶 `10min`；退避期内**连正确密码也拒**（否则限速形同虚设），
  返回 `429` + `Retry-After`；
- 登录成功立刻清零；记账按来源子网（IPv4 `/24`、IPv6 `/64`）汇总，避免换地址绕开；
- 记账表上限 4096 条、空闲 30 分钟自动回收，来源地址不可信也不会把内存撑爆。

```text
1..4 次 → 401 {"error":"密码错误"}
第 5 次 → 429 Retry-After: 30 {"error":"登录失败次数过多，请 30 秒后再试"}
```

自动化脚本如果硬编码了错误口令，会开始收到 429 —— 这是预期行为。

#### 接口约定

- 列表接口统一用 `page`/`size` 分页，`size` 上限 500（超出按 500 计），返回 `{items,total,page,size}`；
  页码统一从 `0` 开始；
  - 资产发现：`q=` 关键字、`service=` 服务名、`project=`、`task=`、`sort=host|port`；
  - 漏洞台账：`q=`、`status=`、`severity=`、`plugin=`、`task=`、`sort=severity`；
  - 命中报告：`q=`、`severity=`、`task=`；
  - 漏洞库：`?page=1&size=20`（页码从 1 开始）、`q=`（id / 名称 / 标签）、`severity=`；单条可看 YAML 原文；
- CSV 导出（`/api/assets/export.csv`、`/api/findings/export.csv`）**按 500 行翻页拉全量**，
  不会因为后端 `limit` 钳制而静默截断；
- 导出单元格对 `=`、`+`、`-`、`@`、TAB、CR 开头的内容加 `'` 前缀，中和 Excel / WPS 的公式注入
  （页面标题、任务名、目标都来自被扫描目标，属于不可信输入）；
- 请求体上限 1 MB、`DisallowUnknownFields`，未知字段与超大 body 直接 `400`；
  目标字段做 `-` 开头校验，防止把 `-np` / `-p -1` 塞进 argv；
- 页面带 `Content-Security-Policy`（`script-src 'self'`），前端不引用任何 CDN；
- 除 `GET /api/health` 与登录外，非 `GET` 方法一律按路由白名单校验，其余方法返回 `405`。

### 台账怎么记

- 同一 `target + port + plugin + title` 收敛成一条记录（`findings`），跨扫描复用：保留首次 / 最近出现时间与出现次数；
- 开放端口单记一套资产表（`assets` + `asset_scans`）：「端口开着」不是漏洞，没有误报 / 已修复一说，
  因此与 `findings` 分开；删任务时按剩余扫描重算首末时间与次数，不留孤儿行；
- 每次出现另存一行（`occurrences`），带 `data` 证据与完整 `Result`，所以控制台能按任务导出与 CLI `-html` 同款报告；
- 状态是人工判定，四态流转 `pending → confirmed / false_positive / fixed`，可加备注；
- 命令行扫描默认也记账（`-no-save-db` 关掉），cron 跑出来的结果同样进台账；
- 资产表的 `service` 列来自 `pkg/portdb` 的端口标签表（打点高价值端口已补齐：6379/2376/2379/
  6380/6443/7001/9092/10250/15672…），插件认出的服务优先于端口默认标签。

台账就是普通 SQLite，可以直接查：

```sql
select target, plugin, severity, title, status, hits, last_seen
from findings order by last_seen desc limit 20;

select host, port, service, title, hits, last_seen
from assets order by last_seen desc limit 20;
```

> `lscan.db` 含内网地址与命中信息，默认已在 `.gitignore` 里，不要提交。

## 接入外部工具（不写 Go）

把任意 CLI 工具包装成插件，放在 `plugins/*.yaml`：

```yaml
name: nuclei
kind: vuln
ports: [80, 443, 8080]
output: jsonl                 # 工具输出 JSONL；纯文本用 lines
command: ["nuclei", "-u", "{{url}}", "-silent", "-json", "-no-color"]
```

```bash
./lscan -h 10.0.0.0/24 -p 80,443,8080 -m nuclei
```

结果会自动归一成同一套 `Result`（目标 / 严重级别 / 标题 / 详情 / 原始数据），和内置插件一起
输出到文本报告与 JSONL。字段说明与更多写法见 [docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md)。

## 目录结构与实现要点

```
cmd/lscan/            入口（参数解析 → 引擎调度）
cmd/pocimport/        语料导入工具（外部模板 → 本地目录 + 导入清单）
internal/
  config              参数、默认值、用法文本
  target              目标解析（IP / CIDR / 段 / 域名 / URL）
  engine              阶段编排：存活 → 端口 → 指纹 → 插件；自动反连生命周期（oob_auto.go）
  plugin              插件注册表与端口→插件映射
  plugin/external     YAML 外部工具插件
  plugins             内置插件实现
  netx                统一连接层：拨号 / 代理 / 限速 / 超时；端口扫描（三态 / 自适应 / 档位 / 续扫）
  brute               口令爆破（字典、并发、命中即停）
  fingerprint         服务 banner 指纹
  pocengine           PoC 执行：渲染 / 请求 / 表达式 / 提取 / 爆破 / 证据 / 反连滞后校验
                      （respcache.go 是 -poc-cache 的短 TTL 请求复用）
  oob                 反连：本地 mock 收集器 + 客户端（hit API）
  pocplugin           PoC 接入插件体系
  report              HTML / 汇总 JSON / SARIF（sarif.go）/ 资产 CSV（assets.go）
  output              结果输出（文本 / JSONL；去重锁与 IO 锁分离）
  ledger              本地台账（SQLite；CGO 驱动 + 无 CGO 退化 stub）
  console             Web 控制台（API + 内嵌前端；loginguard.go 是登录限速）
  assetmeta           资产字段归一（服务名 / 标题），CLI 与控制台共用
  logging             分级日志
  version             版本号单一来源（-version / 报告 / 横幅）
pkg/
  expr                表达式引擎（xray v2 DSL 兼容子集，零依赖，支持原始字符串 r""）
  poc                 模板模型 / YAML 加载 / 校验 / 筛选
  mmh3                favicon murmur3 哈希（与 shodan 对齐）
  webtech             Web 技术指纹库（内置 1.6 万条 embed + 外部替换 + AC 预筛 + 正则惰性编译）
  grdp smb gosnmp        第三方协议实现（已注入拨号钩子，代理与限速对其生效）
  portdb webdict exploit  端口表 / 内置指纹规则 / MS17-010 检测
docs/                 架构、PoC 编写、插件开发、控制台、端口内核、反连说明
pocs/                 内置模板（手写示例 + 导入语料）
plugins/              外部工具插件示例
.github/workflows/    CI（vet / race / 语料回归 / gofmt / staticcheck / 交叉构建 / fuzz 冒烟）
```

### 性能与实现要点

- **插件驱动分发**：端口→插件映射由插件元信息自动生成，新增插件零改引擎；
- **端口扫描**：原子游标 + worker pool，无大缓冲 channel，`/24` 全端口不再预分配数百 MB；
  三态判定（open/closed/filtered/unknown）+ 按主机 RTT 自适应超时 + 链路档位预算 + JSONL 断点续扫；
- **存活探测**：单 ICMP 连接（优先免 root 的 `udp4`），失败回退 TCP 探测，不 fork 系统 `ping`；
- **口令爆破**：并发 + 命中即停 + 全局限速，避免把字典跑完触发账户锁定；
- **表达式**：模板表达式编译结果进程内缓存，避免“每个目标重新编译四千条表达式”；
- **指纹匹配**：内置 1.6 万条规则的匹配走「AC 字面量预筛 → 候选正则」两段式，
  body 只转一次字符串；耗时随正文线性增长（M2 Pro：空响应 ≈0.09 ms、20 KB 页面 ≈37 ms、
  256 KB 上限时 ≈0.34 s），细节与复现方式见上文「Web 技术指纹」；
- **日志**：`bufio` 批量落盘，不逐行 `Open/Write/Close`；
- **结果**：去重后同时输出文本、JSONL、HTML、汇总 JSON；`Sink` 用两把锁（去重表 / 文件与终端 IO），
  去重与计数的临界区里不做 IO，`BenchmarkEmitParallel` 约 218 ns/op；
- **参数校验**：只校验用户显式写过的 flag，非法值直接 `exit 2`，默认值不受影响；
- **按需加载**：PoC 模板只在 `-satt` / `-m poc` 时解析（信息收集与单插件扫描省 ~100 ms），
  `-modules` 不装配指纹库与模板；
- **请求复用（可选）**：`-poc-cache` 对同一目标内相同的 GET 做 5s 缓存；内置语料里静态 GET
  重复路径有 267 个（`GET /` 55 次），单目标约能省 175 次请求；
- **Web 指纹缓存**：favicon 按 origin 缓存 10 分钟，技术指纹按「origin + 素材摘要」缓存，
  同一站点多 URL 扫描不再重复跑 1.6 万条规则；
- **统一连接层**：所有插件与 PoC 共用 `netx.Dialer`，SMB / RDP / SNMP / TCP / UDP 全部走代理与限速。

更细的模块边界与数据流见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 开发

```bash
go build ./...                          # 编译全部包
go vet ./...                            # 静态检查
go test ./...                           # 单元测试
go test -race ./...                     # 竞态检测（CI 口径，macOS 上会有 cgo 链接器
                                        # malformed LC_DYSYMTAB 警告，与代码无关）
go test ./pkg/webdict -bench .          # 老指纹规则匹配基准
go test ./internal/output -bench EmitParallel   # 结果去重 + 落盘基准（217.8 ns/op 基线）
go test ./pkg/expr -count=1             # 表达式引擎
go test ./pkg/poc -run TestCompileCorpus -v   # 模板语料兼容性回归
go test ./pkg/webtech -run 'Builtin|Prefilter' -v   # 内置指纹库条数 + 预筛等价性
go test ./internal/netx -run 'States|Resume|Profile' -v   # 端口三态 / 续扫 / 档位
go test ./internal/oob -v                          # 反连收集器（命中/TTL/上限/hit API）
go test ./internal/pocengine -run Oob -v           # 模板侧 oobCheck 与滞后校验
go test ./internal/console -v                      # 控制台：鉴权、登录退避、分页、CSV、停止、同源校验
go test ./internal/config -run 'Validate|NewFlags' -v   # 参数校验 + 新增开关语义
go test ./internal/pocengine -run 'RequestCache|RespCache' -v  # -poc-cache 命中/作用域/TTL
go test ./internal/report -run 'SARIF|Assets' -v         # SARIF 与资产 CSV
go test ./pkg/webtech -run 'Cache|Prefilter' -v          # 正则惰性编译缓存 + 预筛等价性
```

CI（[.github/workflows/ci.yml](.github/workflows/ci.yml)）跑的是同一套口径：`vet` / `-race` /
语料回归 / 预筛等价性 / `gofmt` / staticcheck（只扫第一方）/ linux+darwin+windows 交叉构建
（含 CGO off）/ 四个 fuzz 目标各 30 s 冒烟。

模糊测试（Go 原生 fuzz，语料已入库，可长期作为回归种子）：

```bash
go test ./pkg/expr -fuzz FuzzEval -fuzztime 60s          # 表达式词法/求值（曾抓出死循环与除零 panic）
go test ./pkg/poc -fuzz FuzzParse -fuzztime 60s          # 模板 YAML 解析
go test ./internal/target -fuzz 'FuzzParseHosts|FuzzParsePorts' -fuzztime 60s   # 目标 / 端口表达式
```

覆盖率：

```bash
go test ./... -coverprofile=coverage.out -covermode=atomic
go tool cover -func=coverage.out | tail -1
```

提交前请保证：

1. `gofmt -l .` 无输出；
2. `go vet ./...` 与 `go test ./...` 通过（改动并发路径时加 `-race`）；
3. 新增插件附带 `Metadata`（端口、级别、默认模式），新增能力更新对应 `docs/*.md`；
4. 改了 `pocs/` 就跑一遍 `-run TestCompileCorpus`，改了指纹库就跑 `-run Prefilter`；
5. staticcheck 只对第一方包跑（CI 已配置）；vendor 包（`pkg/grdp` / `pkg/smb` / `pkg/gosnmp`）
   的告警单独跟踪，不要混在业务改动里。

测试集中在纯逻辑与安全边界上：`pkg/portdb`（端口表）、`pkg/mmh3`（favicon 哈希）、
`pkg/webtech`（指纹库与 AC 预筛等价性）、`pkg/poc`（语料加载与表达式编译）、
`internal/config`（参数校验）、`internal/netx`（三态 / 续扫 / 档位）、`internal/oob`、
`internal/output`、`internal/console`（鉴权 / 分页 / CSV / 同源校验）。
服务插件（`internal/plugins`）与 MS17-010 载荷需要真实服务端或靶机，覆盖天然偏低，
这部分靠靶场手工验证。

## 使用边界

- 本工具面向**已授权的**安全测试与自建靶场；扫描前请确认目标范围与授权。
- MS17-010 的利用能力被收敛在 `ms17010exp` 插件里，只有显式 `-m ms17010exp -sc <payload>` 才会投递载荷，
  默认集合永远不含它。
- **PoC 语料不是"只读探测"**：`pocs/` 里的模板来自上游公开模板库（afrog），相当一部分 RCE 类模板
  通过执行命令、落地临时文件来证明漏洞存在（例如写入一个仅用于校验的 webshell 或临时 txt）。
  这是语料本身的语义，不是 Lscan 额外加的能力。**默认全部加载**，不会替你过滤；
  生产环境请用 `-pocsev` / `-poctag` / `-pockw` 收窄模板集，或先 `-poc` 指向自己评审过的目录，
  对只读场景可以只跑 `pocs/disclosure`、`pocs/fingerprinting` 这两类。
  引擎只负责把模板里写的请求发出去并判定结果，**不额外生成 payload**；但模板写什么就发什么，
  这一点和"只做验证"是两件事。
- 台账文件包含内网资产信息，请按敏感数据管理（`.gitignore` 已默认忽略）。
- `-satt` 默认会在 `0.0.0.0:9999` 起一个反连收集器（仅收集带 token 的回连路径，不执行任何内容），
  进程退出即关闭；不需要时加 `-oob-auto=false`，需要换地址/端口用 `-oob-listen`。
  收集器的管理接口（`/_oob/api/hits`）没有鉴权：同网段任何人都能读取命中、也能往任意 token
  里写一条伪造命中。它只应在受控网段里运行；需要跨网段共用时，用 `-oob-server` 指向你自己的
  收集器（自带鉴权/防火墙），不要把 9999 直接暴露给不可信网络。
- 外部工具插件（`plugins/*.yaml`）的 `command` 会被原样执行；若写成 `sh -c` 形式，`{{host}}` /
  `{{url}}` 会原样插进脚本，目标里带引号或 `$` 时等价于在本机执行命令。只用自己信任的清单，
  并且优先用 argv 形式（如 `plugins/example-nuclei.yaml`）而不是 `sh -c`。
- 控制台是**单用户本机工具**：会话密码派生的密钥就是唯一凭据，没有账号体系、没有多租户隔离，
  也不该直接当团队共享平台放在公网。

## 已知限制

| 限制 | 现状 / 规避 |
|---|---|
| 单条目标表达式展开上限 4,194,304 台 | 超过直接报错；大网段拆段或 `-hf` 分批 |
| 控制台不限制同时任务数 | 单机工具，并发度由使用者控制；同时跑多个任务会共享 CPU 与网络 |
| 控制台只有一套密码 | 没有账号体系；`-web-pass` 设强口令，或用 `-web-addr 127.0.0.1` 只开本机 |
| 反连收集器无鉴权 | 仅限受控网段；跨网段用 `-oob-server` 指向自建带鉴权的收集器 |
| 台账需要 CGO | `CGO_ENABLED=0` 构建没有 SQLite：`-db` / `-web` 不可用，扫描与报告照常 |
| 不支持 `type: javascript` / `transport: go` 模板 | 加载期跳过并记录原因；没有内置 JS 运行时 |
| PoC 语料 2 条表达式编译失败 | 上游模板引号写错（`panel-detect`），运行期该规则判失败、不命中；`go test ./pkg/poc -run TestCompileCorpus` 可复现 |
| `pkg/grdp` / `pkg/smb` / `pkg/gosnmp` 为 vendor 代码 | 只做了拨号钩子与 ctx 取消改造，未跟随上游重构；静态检查告警（约 150 条，含 17 条 SA4011）保留在 vendor 包内，CI 只对第一方代码做 staticcheck |
| `gopkg.in/mgo.v2` 未替换 | MongoDB 插件仍用已停更的 mgo.v2；换官方 driver 要重写 SCRAM 认证路径，列为后续项 |

## 版本与更新

当前版本 **v2.3.5**。版本号只有一个来源：`internal/version/version.go`，`-version`、启动横幅、
HTML/SARIF 报告里的版本字段都读它——不存在"文档写 2.x、二进制是 2.y"的情况，
`internal/version` 的测试会校验 README 徽标与 CHANGELOG 最新条目的版本号与它一致。

| 项 | 当前值 |
|---|---|
| 版本 | `v2.3.5`（`./lscan -version`） |
| 更新记录 | [CHANGELOG.md](CHANGELOG.md) |
| PoC 语料 | 1,698 个模板文件，默认加载 1,654 条（见「内置语料」） |
| 插件 | `-modules` 列出 47 条 = 45 个内置（含 `poc`）+ 2 个外部工具插件示例 |
| Web 技术指纹 | 16,425 条（afrog rules + wappalyzer） |

### 本次更新（在 v2.3.5 之后合入，待随下一版本发版）

当前版本号与 `CHANGELOG.md` 最新条目仍为 `v2.3.5`；以下修复已在源码与回归测试中完成，发版时再统一升版本号并同步更新记录：

- **内网 Web PoC 的 404 误报治理**：统一 404 页 / SPA 回退页 / 反向代理错误页不再因为正文或响应头里带有模板特征就被判攻击成功。只有显式接受 404 / 非 200 的判定式、或实际收到回连的 OOB 规则才能在 404 上命中；常量 `true` 只作多步前置门；非 404 与显式依赖 404 的模板（如 Jumpserver、ThinkPHP 调试页等）不受影响。详见[404 误报防护（本次更新）](#404-误报防护本次更新)与 [docs/POC_GUIDE.md 第 8.1 节](docs/POC_GUIDE.md)；
- **命中证据归因修正**：最多 5 条证据按「OOB 回连 → 最终判定规则 → 其余较近命中」挑选；常量前置门不再写入证据；OOB 命中在插件 emit 时优先展示 `oob hit: ...` 回连记录，而不是规则附带请求的 404 / 500 HTTP 响应；
- **验证**：新增 404 门禁回归测试（纯正文 / 响应头、宽松状态条件、`stop_if_match` 无表达式、`brute`、`expressions` 列表、模板级直接表达式、Nuclei 转换模板、OOB、多步真实证据链等），并完成真实 CLI 对新旧二进制的对比、全量语料统一 404、现有 PoC 参数与报告输出的端到端复验；`go test ./...` 29 个有测试的包全部通过，`go vet ./...` 干净，`go test -race ./internal/pocengine/ ./internal/pocplugin/ ./internal/engine/` 通过；
- **兼容性**：没有新增或修改命令行参数；`-m poc` / `-m webpoc` / `-satt` 的 PoC 阶段自动使用新口径，原有 `-poc*`、OOB、输出与报告参数用法不变。

### v2.3.5

v2.3.5 修的是「停下来之后还会骗人」的那一类（细节见 CHANGELOG）：

1. **中止仍报「扫描完成」+ rc=0**：`-gt` 到点/`Ctrl-C` 后日志写「扫描完成：命中 0 条」，
   实测 65536 个探测只跑了 127 个——现在逐阶段说明「被中止」，收尾写「扫描中止（结果不完整）」，
   退出码 `3`，控制台记「已停止」而不是「失败」；
2. `/api/pocs?page=<大数>` 的 `page*size` 整数溢出成负数 → `slice bounds out of range` panic，
   现在两头都夹取（负数页码按第 0 页处理）；
3. 目标持续限流时 worker 退避后无限重试同一批凭据（不给 `-gt` 就再也不结束），
   现在按「凭据数 × 3 + 64」封顶；
4. 控制台补齐 `ReadTimeout` / `WriteTimeout` / `IdleTimeout`（原来只有 `ReadHeaderTimeout`，
   `-web-addr 0.0.0.0` 时可被慢连接拖住）；
5. 台账「复制命令」按 POSIX shell 转义参数（目标串里带 `'` 时过去会提前闭合引号）。

v2.3.4 修复的四个「会拿到错结果」的问题（仍在回归里）：

1. 弱口令字典被熔断截断到「并发 × 5」——认证失败被当成网络错误，200 条字典只试 40 条；
2. `-u` 的路径被丢弃，PoC 全打在站点根（子目录部署的业务系统静默 0 命中）；
3. 模板表达式里出现 `||` 字面量时首规则命中即判命中（任意 200 页面误报）；
4. 结果合并就地改共享 map，`-race` 可复现的数据竞争。

---

## 致谢与许可

- 协议实现与部分工程思路参考了 fscan、gomap、LadonGo、afrog、nacs 等开源项目；调度、并发、日志与结果体系为自研实现。
- 随仓库包含的第三方协议实现（各自遵循上游许可证，来源与钩子改造见 `docs/ARCHITECTURE.md` 第 6 节）：
  - `pkg/smb`：vendor 自 [stacktitan/smb](https://github.com/stacktitan/smb)（MIT，`pkg/smb/LICENSE`）；
  - `pkg/gosnmp`：vendor 自 [gosnmp/gosnmp](https://github.com/gosnmp/gosnmp)（BSD-3-Clause，`pkg/gosnmp/LICENSE`）；
  - `pkg/grdp`：基于 [icodeface/grdp](https://github.com/icodeface/grdp) 分支维护（上游 GPL-3.0），
    本仓库对该目录做的改动仅限注入拨号钩子与 ctx 取消。
- 端口表、内置 Web 指纹规则、murmur3 favicon 哈希算法来自公开资料与开源实现。
- PoC 模板语料来自上游开源模板库，遵循其原始许可证；导入清单与跳过原因见 `pocs/IMPORT.md`。

本项目**自有代码**采用 **MIT License**，详见 [LICENSE](LICENSE)；`pkg/smb`、`pkg/gosnmp`、`pkg/grdp`
等第三方目录与 `pocs/` 内的模板语料遵循各自上游许可，不按 MIT 授权。
