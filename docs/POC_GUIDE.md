# Lscan PoC 模板编写指南

> Lscan 的漏洞检测走「模板驱动」：一份 YAML 描述请求与判定逻辑，引擎负责渲染变量、发请求、求值表达式、提取证据。
> 模板格式对齐 xray v2 的常用子集，**目标是可以直接复用现成的 YAML PoC 语料**。

## 1. 最小模板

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
    expression: response.status == 200 && response.body.bcontains(b"[core]")

expression: r0()
```

```bash
# 单条模板
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs/disclosure/git-config.yaml -np

# 整个目录
./lscan -h 10.0.0.0/24 -p 80,443,8080 -m poc -poc ./pocs -np -html report.html
```

`-m poc` 只跑模板；不写 `-m` 时，`-satt`（扫描探测模式）会自动带上 PoC 阶段。

## 2. 顶层字段

| 字段 | 必填 | 说明 |
|---|---|---|
| `id` | 是 | 唯一标识，缺省用文件名 |
| `info.name` | 是 | 展示名（报告标题） |
| `info.severity` | 是 | `info` / `low` / `medium` / `high` / `critical` |
| `info.author`、`info.description`、`info.reference`、`info.tags` | 否 | tags 用逗号分隔，参与 `-poctag` / `-pockw` 过滤 |
| `info.classification` | 否 | `cve-id` / `cwe-id` / `cvss-score`，`cve-id` 会带进结果 |
| `info.requires` | 否 | 技术栈前置条件（`spring`、`jquery<3.5`），配合 Web 指纹做门控（内置库默认开启） |
| `info.requires-mode` | 否 | `strict`（默认）/ `opportunistic`（不匹配也跑） |
| `set` | 否 | 全局变量，按书写顺序求值，值可以是表达式 |
| `payloads` | 否 | 与 `set` 等价的一次性变量（兼容 xray 的 `payloads: {payloads: {...}}` 嵌套写法） |
| `rules` | 是 | 有序规则表，键名即表达式里的函数名（惯例 `r0`、`r1`…） |
| `expression` | 否 | 模板级判定，通常是 `r0() \|\| r1()`；为空时以「任一规则命中」为准 |
| `extractors` | 否 | 模板级提取器，在最终表达式之前执行 |

## 3. 规则字段

```yaml
rules:
  r0:
    request: {...}
    expression: response.status == 200 && response.body.bcontains(b"ok")
    expressions: ["...", "..."]   # OR 语义，与 expression 二选一
    output: {...}                 # 旧式提取，只写变量表
    extractors: [...]             # 新式提取，写变量表 + 结果字段
    brute: {...}                  # 爆破组合
    stop_if_match: true           # 命中后停止后续规则（最终判定仍看模板级 expression）
    stop_if_mismatch: true        # 未命中即定值并结束
    before_sleep: 1               # 发请求前等待 N 秒（上限 10）
```

判定顺序：`expressions`（OR）→ 否则 `expression`。求值出错按「未命中」处理，并把错误记入 debug 日志，不会中断扫描。

### 3.1 request（HTTP）

```yaml
request:
  method: POST
  path: /api/login          # 相对「目标基路径」；^/absolutepath 表示从站点根重写
  headers:
    Content-Type: application/json
    X-Token: "{{token}}"
  body: '{"user":"admin"}'
  follow_redirects: false   # 默认不跟随
  host: vhost.example.com   # 覆盖 Host 头
  type: http                # 可选 http/https，强制切换 scheme
```

#### path 的解析规则

`path` 不是"从站点根出发的绝对路径"，而是**拼在目标基路径后面**的。目标基路径来自
扫描目标本身：

| 目标 | 基路径 | `path: /api/login` 实际请求 |
|---|---|---|
| `-h 10.0.0.5`（端口扫描出来的 http://10.0.0.5） | `/` | `http://10.0.0.5/api/login` |
| `-u http://10.0.0.5/app/` | `/app/` | `http://10.0.0.5/app/api/login` |
| `-u http://10.0.0.5/app/v1/index.php` | `/app/v1/` | `http://10.0.0.5/app/v1/api/login` |

推导只看 URL 结构：以 `/` 结尾按目录；最后一段带扩展名（`index.php`）就当成文件名去掉；
最后一段没有扩展名（`/app`）按目录补 `/`。**不会去探测站点真实的 Web 根**。

想让某条模板忽略基路径、直接打站点根，把 path 写成 `^` 开头：

```yaml
path: ^/phpmyadmin/index.php   # 永远是 http://<host>/phpmyadmin/index.php
```

同一条命令里给多个不同路径，会按「origin + 基路径」各自成为独立目标：

```bash
./lscan -u http://10.0.0.5/app/,http://10.0.0.5/admin/ -m poc -np
# → 2 个目标，分别从 /app/ 和 /admin/ 出发
```

### 3.2 request（raw 原始报文）

```yaml
request:
  raw: |
    GET /admin/..;/ HTTP/1.1
    Host: {{host}}
    X-Forwarded-For: 127.0.0.1
    Connection: close
```

原始报文会被解析成方法/路径/头/Body 后交给统一 HTTP 客户端（保留路径穿越、畸形头等语义），
证据里的请求文本仍是模板渲染后的原文。

### 3.3 request（tcp / udp / ssl）

```yaml
request:
  type: tcp
  data: "PING\r\n"       # 或 data-type: hex
  read-size: 128
  read-timeout: 3
```

多步交互：

```yaml
request:
  type: tcp
  steps:
    - write: {data: "AUTH admin\r\n"}
    - read:  {read-size: 256, read-until: "\r\n", save-as: banner, read-type: string}
    - write: {data: "INFO\r\n"}
    - read:  {read-size: 4096, save-as: info}
```

`save-as` 的变量可在后续表达式/路径里引用。

### 3.4 技术栈门控（requires）

```yaml
info:
  name: Spring Boot Actuator 未授权
  severity: medium
  requires: [spring]
  requires-mode: strict
```

引擎会把 `webtitle` 的技术指纹作为画像。指纹来自内置库（1.6 万条规则，默认开启），
不需要额外准备规则文件；`-fprules` 可换成自己的规则库，`-nofp` 可整体关掉。

- 画像里没有该技术、且模板不是 `opportunistic` → **跳过该模板**，少打无效请求；
- 目标没有任何指纹画像（一个技术也没识别出来）→ 保守放行（避免因为指纹库没覆盖而漏扫）；
- `-nofp` 时不存在画像，门控自动失效（等价于"全量打"）。

启动日志会显示 `requires 门控已启用：N 条模板带技术栈条件`，`-logl 4` 还能看到每个目标实际执行的模板数。

## 4. 变量与渲染

`{{...}}` 的解析顺序：

1. 变量表里存在同名变量 → 直接取值（`randstr`、`token`、提取结果等）；
2. 否则把内容当表达式求值（`{{randomLowercase(6)}}`、`{{response.status}}`）；
3. 都失败 → 原样保留占位符（方便排查模板）。

内置变量：

| 变量 | 值 |
|---|---|
| `target` / `fulltarget` | 当前目标 URL（跟随重定向后会更新为最终地址） |
| `host` / `hostname` | 目标主机名 |
| `Host` | `host:port` |
| `Port` | 端口（整数） |
| `scheme` | `http` / `https` |
| `randstr` / `randbody` / `rboundary` / `rfilename` | 随机串（每次 PoC×目标 一组） |
| `request` / `response` / `response_text` | 最近一次请求/响应对象与响应体文本 |

`response` 字段：`status`、`body`（bytes）、`headers`（map）、`content_type`、`raw`（报文文本）、`raw_header`、`latency`（毫秒）、`url.scheme/domain/host/port/path/query`。
`request` 字段：`method`、`url.*`、`headers`、`body`、`raw`。

## 5. 表达式

语法与 CEL 一致：`&& || ! == != > >= < <= + - * / % ?:`、`in`、`=~`、列表/映射字面量、`b"..."` 字节串、`r"..."` 原始字符串。

常用函数（方法写法与函数写法等价，如 `body.bcontains(b"x")` / `bcontains(body, b"x")`）：

| 类别 | 函数 |
|---|---|
| 字符串 | `contains` `icontains` `startsWith` `endsWith` `matches` `substr` `replaceAll` `trim` `toLower` `toUpper` `split` `join` `repeat` `printable` `length` |
| 字节 | `bcontains` `ibcontains` `bstartsWith` `bmatches` `toBytes` `toUtf8` |
| 正则 | `submatch` `submatchall` `bsubmatch` `bsubmatchall` `rcount` `bcount`（命名组 `(?P<name>...)` 返回 map） |
| 摘要/编码 | `md5` `sha1` `sha256` `sha512` `hex` `hexdecode` `base64` `base64Decode` `urlencode` `urldecode` `faviconHash` |
| 随机/时间 | `randomInt` `randomLowercase` `year` `shortyear` `month` `day` `timestamp_second` `timestamp_milli` |
| 其它 | `versionCompare(v1, op, v2)` `int` `float` `bool` `string` `sleep` |

示例：

```yaml
expression: |
  response.status == 200 &&
  response.body.bcontains(b"root:") &&
  versionCompare(response.body.submatch('(?P<v>\\d+\\.\\d+)')["v"], ">", "2.0")
```

## 6. 提取器

```yaml
extractors:
  - name: token          # 变量名（可被后续规则引用）
    type: regex          # regex | kval | json | literal | cel
    part: body           # body | raw | header | status | request | request_body
    regex: '"token":"([^"]+)"'
    group: 1             # 组序号或命名组名；空=整段
    all: false           # true 时返回列表

  - name: server
    type: kval
    part: header
    key: Server

  - name: version
    type: json
    part: body
    path: $.data.version

  - name: fixed
    type: literal
    value: "1.0"

  - name: computed
    type: cel
    value: response.status
```

旧式写法同样支持（存量 PoC 大量使用）：

```yaml
output:
  token: response.body.bsubmatch(b'"token":"(?P<t>[^"]+)"')["t"]
```

`output` 只写变量表；`extractors` 还会写进结果字段，出现在控制台与报告里。

## 7. 爆破（brute）

```yaml
brute:
  mode: pitchfork        # pitchfork=按位对齐；其它/缺省=笛卡尔积
  commit: winner         # winner/first 命中即保留；last 保留最后一次；none 不保留
  continue: false        # true 时命中后继续跑完组合
  user: ["admin", "root"]
  pass: ["123456", "admin"]
```

单条规则的请求上限默认 3000（引擎侧），避免模板写错把目标打挂。

## 8. 短路与执行流程

- 规则按 YAML 顺序执行；
- `poc.expression` 只含 `&&` → 任何一条规则未命中即结束；只含 `||` → 任何一条命中即结束（省掉后续请求）；
- `stop_if_mismatch` 未命中即结束整条模板；`stop_if_match` 命中后停止后续规则，但**最终是否算命中仍由模板级 `expression` 决定**（没有 `expression` 时才按"任意规则命中"计）；
  典型写法：`r0` 做存在性确认并 `stop_if_mismatch`，`r1` 用 `stop_if_match` 收缩请求，顶层 `expression: r0() && r1()`；
- 命中后记录请求/响应证据（最多 5 条），写入 JSONL 与报告。

### 8.1 404 响应的判定口径（防误报）

内网里大量“统一 404 页 / SPA 回退页 / 反向代理错误页”会带着首页脚本、报错细节甚至回显请求，
而存量语料里不少规则只写了正文特征、没约束状态码。引擎把 **404 响应本身视为不可信证据**：

| 规则在 404 上的情况 | 是否算命中 | 说明 |
|---|---|---|
| `response.status == 200 && ...` | 否 | 表达式本身为假，与以前一致 |
| 只有 `response.body.bcontains(...)`、`raw_header` 等正文/头特征 | 否 | 404 上的正文匹配不构成漏洞证据，也不写证据 |
| `response.status != 0`、`>= 200` 等宽松条件 | 否 | 这类条件对普通成功响应同样成立，不是显式接受 404 |
| `status == 404`、`status in [404, ...]`、`status != 200`、`status >= 400` | 是 | 判定式明确筛掉了普通 200 成功响应，按模板作者意图保留 |
| `oobCheck(...)` 且收集器确实收到该规则的回连 | 是 | 带外回连与 HTTP 状态码无关 |
| `expression: true` 的常量规则 | 仅作前置门 | 多步模板里可继续参与 `&&` 链，单独在 404 上不报命中 |
| 无表达式但 `stop_if_match: true` | 否 | “有响应即命中”的写法不再把 404 当成功；200/403 仍按原语义 |

`rules.*.expressions`、`brute` 的每个组合、模板级直接对 `response` 求值的表达式都按同一口径处理。
纯 `r0() || r1()` 链里前一条在 404 上被忽略后，仍会继续尝试后面的规则；
`r0() && r1()` 里若关键证据只来自不可信的 404，整条模板不命中。非 404（200/302/401/403/500 等）
的判定逻辑完全不变。

命中证据最多保留 5 条：带外回连记录优先于 HTTP 规则响应展示（OOB 命中时报告里的 `response`
是 `oob hit: ...`，而不是目标那条可能为 404/500 的过程响应）；其余情况优先保留最终判定规则的那条证据。

写模板时仍建议显式写状态码条件；确实需要用 404 作为漏洞信号时，请像
`pocs/vulnerability/jumpserver-unauth-rce.yaml` 一样写出 `response.status == 404 && ...`，
让意图可审计，而不是依赖正文特征在错误页上碰巧成立。

## 9. 与 xray v2 的兼容边界

**已支持**：HTTP / raw / tcp / udp / ssl、`set`/`payloads`、`rules`、`expression(s)`、`output`/`extractors`、`brute`、`stop_if_*`、命名组正则、绝大多数 DSL 函数。
内置语料：**1,698 个模板文件（默认加载 1,654 条）、4,213 条表达式**，其中 2 条上游模板引号写错（`panel-detect`），
加载期编译失败、运行期该规则判失败不命中（口径含 89 条反连模板，即 `AllowOOB: true`；
其中 44 条只依赖 DNS 反连，另需 `-oob-dns-suffix` 才会加载）。

**明确不支持（加载时直接跳过并给出原因，不会“跑了但永远不命中”）**：

| 能力 | 原因 |
|---|---|
| `type: javascript` 规则 | 需要 JS 运行时（goja），内网扫描器不引入 |
| `transport: go` / `gopoc` | 依赖上游内置 Go 脚本体系 |
| `oobCheck` / `{{oob.*}}` 反连检测 | 未启用反连（`-oob-auto=false` 且没给 `-oob-server`）时跳过；默认的 `-satt` / `-m poc` 会自动起本地收集器，见 [OOB.md](OOB.md) |
| `ysoserial` / `aesCBC` / `pkcs7Pad` 等 | 依赖反序列化 payload 生成库，超出「验证」范围 |

跳过统计会在启动日志里一行说清。指向未筛选的外部模板目录时是这种形态：

```
已加载 1587 条 PoC 模板（扫描 1706 个文件，耗时 180ms），跳过 119 条（依赖 gopoc/go 脚本×21，依赖反连平台（未启用 -oob-server 时不可用）×89，依赖 javascript 规则（本工具不内置 JS 运行时）×9）
```

而仓库自带的 `pocs/`（启用反连口径导入）在 `-satt` 下的实际输出是：

```
已加载 1654 条 PoC 模板（扫描 1698 个文件，耗时 182ms），其中 45 条依赖反连，跳过 44 条（只依赖 DNS 反连（需 -oob-dns-suffix 指向可控权威域名）×44）
```

反连模板之所以默认可用：`-satt` / `-m poc` 会自动起本地收集器（`-oob-auto`，默认开），
见 [OOB.md](OOB.md)。加 `-oob-auto=false` 或显式给一个不可达的 `-oob-server` 时，
这 89 条会退回「跳过」并注明原因。

## 10. 导入外部语料

```bash
# afrog 的模板库不在本仓库里，先克隆到同级目录
git clone --depth 1 https://github.com/zan8in/afrog.git ../afrog

# 把外部语料里「能执行」的模板复制进本地目录，并生成排除清单
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs

# 只看计划
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -dry-run
```

复制标准与引擎加载标准完全一致：校验、去重、不支持能力（JS/gopoc）都会被标记，
不会出现「文件在、模板永远不命中」的假象。导入保留源目录内的相对路径：源语料的 `CVE/`、`vulnerability/` 等分类目录会原样并入 `pocs/`。

反连（OOB）模板默认跳过，加 `-allow-oob` 导入后即可用——扫描时配合 `-oob-listen` / `-oob-server`，
详见 [OOB.md](OOB.md)。

## 11. 调试模板

```bash
# 只看某几条模板
./lscan -u http://target -m poc -poc ./pocs -pockw git -pocsev high -logl 4

# 限制加载量，快速验证语法
./lscan -u http://target -m poc -poc ./pocs -pocmax 20 -logl 5

# 生成报告复核证据
./lscan -u http://target -m poc -poc ./pocs -np -html report.html -json out.jsonl
```

`-logl 4` 会打印每个请求与表达式错误；模板语法错误在加载阶段就会进「跳过原因」，不会等到扫描时才发现。

## 12. 模板的副作用（写文件 / 执行命令）

语料里有一部分 RCE 模板靠「确实把文件写进去 / 确实执行一条命令」来证明漏洞存在：
上传一个随后 `unlink(__FILE__)` 的 php 文件、`cmd.exe /c` 回显、`Runtime.exec("id")` 等。
这是上游 afrog 语料的写法，不是引擎额外加的能力。

**引擎不做风险过滤：默认口径下 1,654 条全部加载、按模板内容发请求。** 需要收窄时由使用者自己决定：

```bash
-pocsev critical,high     # 按级别
-po tag / -pockw          # 按标签 / 关键字（如 -pockw 上传）
-poc ./pocs/disclosure    # 只跑纯读类目录
-pocmax N                 # 限量
```

写模板时请自己审视请求后果：生产环境优先只读判定（版本串、特征文件、状态码 + 专属响应体），
需要写文件/执行命令的验证放到授权靶场。

## 13. 重复请求复用（-poc-cache）

内置语料里静态 GET 请求有 1,090 个，其中 267 个落在重复路径上（`GET /` 出现 55 次）。
`-poc-cache` 会让同一目标内**方法 + URL + 请求头完全相同**的 GET 在 5 秒内复用上一次响应
（单目标约省 175 次请求）。默认关闭，因为缓存会改变「每个模板都真的发了请求」的语义：
依赖服务端副作用、或需要「多次请求看差异」的模板请在关闭状态验证。
