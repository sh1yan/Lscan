# 更新记录

## v2.3.5（2026-12-04）

终检的收尾一批：「扫描停下来之后还会骗人」的问题。功能面没有新增，全部是行为准确性 +
局部硬化，每条带回归测试。

### 功能错误

- **被中止的扫描仍然打印「扫描完成」+ rc=0**：`-gt` 到点与 Ctrl-C 走的是正常收尾，
  日志照样写「扫描完成：命中 0 条」，退出码照样 0。实测 `-gt 2s` 扫 65536 个探测只跑了
  **127 个**，自动化与写报告的人都会把半成品当成扫干净的结果。现在：
  - 端口/存活阶段被打断时如实写「端口扫描被中止（原因）：已探测 X/Y 个（以下为部分结果）」，
    不再对残缺集合说「未发现存活主机」；
  - 收尾动词由 `finishVerb` 统一决定：`扫描中止（结果不完整）`；
  - 引擎返回哨兵 `engine.ErrAborted`，CLI 退出码 **3**（与 1「扫描异常」、2「开扫前失败」区分），
    台账记 `TaskStopped` 而不是 `TaskFailed`，控制台任务状态记「已停止」；
  - 中止后不再进入插件分发/PoC 阶段（减少"对残缺端口表做工"的噪声日志）。
  回归：`engine/abort_test.go`（动词口径、包裹错误、ctx 已取消时 Run 必须返回 ErrAborted）、
  `cmd/lscan/main_test.go::TestExitCodeFor`。

### 正确性硬化

- **`/api/pocs?page=<大数>` panic**：`start := page * size` 在 page 很大时整数溢出成负数，
  旧代码只夹上界，`filtered[start:end]` 直接 `slice bounds out of range [-20:]`，
  客户端收到断连（`code=000`）、服务端只剩一行堆栈。现在两头都夹取，负数页码按第 0 页处理。
  回归：`console/abort_hardening_test.go::TestPocsPageOverflowNoPanic`。
- **限流时无限重试同一批凭据**：`KindThrottle` 退避后把游标回退重试，没有任何上限，
  目标一直限流（`too many connections` / `slow down`）而用户没给 `-gt` 时扫描永不结束。
  现在按「凭据数 × 3 + 64」封顶，仍保留"退避后补打一次"的正确行为。
  回归：`brute/throttle_cap_test.go`（上限生效 + 退避后仍能命中）。
- **控制台 HTTP 超时不完整**：原来只有 `ReadHeaderTimeout`，声明 `Content-Length` 却不发 body
  的慢连接可以一直占着 goroutine（默认只绑 `127.0.0.1` 时无害，`-web-addr 0.0.0.0` 时是
  现成的连接耗尽入口）。补齐 `ReadTimeout` 60s / `WriteTimeout` 60s / `IdleTimeout` 120s，
  并把 server 构造抽成 `httpServer()` 以便测试。回归：`TestHTTPServerTimeouts`。
- **台账「复制命令」未按 shell 转义**：目标串里带 `'` 时（`10.0.0.1';echo PWNED;'`）
  落库命令会提前闭合引号，粘贴到终端即执行。新增 `shellQuote`：整体套单引号，
  内部 `'` 按 `'\''` 收尾-转义-续引；空格、逗号、`$`、反引号、`;`、`|`、`&`、`()`、`\` 等
  一律进引号。回归：`TestCommandQuotesApostrophe` + `TestShellQuoteCases`（12 组口径）。

### 文档

- README：退出码表新增 `3`（被中断，结果不完整）、流程图节点同步、「版本与更新」换成 v2.3.5 摘要。
- README / CHANGELOG / `internal/version` 三处版本号由 `TestVersionMatchesDocs` 守着。

### 校验

- `go test ./...` 全绿（32 个有测试的包）、`go vet ./...` 干净、第一方 `gofmt -l` 无输出；
- `go test -race` 覆盖 brute / output / pocengine / engine / console；
- 交叉编译 `CGO_ENABLED=0` darwin/arm64、linux/arm64、windows/amd64 通过；
- 端到端复验：`-gt 2s` → 日志「端口扫描被中止（全局超时 -gt 到点）：已探测 N/65536」+
  「扫描中止（结果不完整）」，rc=3；`/api/pocs?page=9223372036854775807` → 200 + 空列表。

## v2.3.4（2026-12-04）

终检复核（第五轮）后修的四条「不修就会拿到错结果」的问题，全部带回归测试。

### 功能错误

- **弱口令字典被截断到「并发 × 5」**：v2.3.3 引入的错误分类把"没归类的错误"
  一律当成网络错误，而 mysql/mssql/postgres/oracle/ssh/smb/rdp/redis 这些插件在
  "密码错误"时返回的正是驱动/协议层的认证错误（`Access denied`、`1045`、
  `WRONGPASS`、`unable to authenticate`…）。于是每个 worker 连错 5 次就熔断退出：
  200 条字典配 `-t 8` 只试了 **40 条**就报"未发现弱口令"，真实口令排在后面时
  100% 漏报。现在 `classify` 只在**确有网络语义**的错误上判 `KindNetwork`
  （`net.Error`/超时/EOF/连接拒绝），认证失败落到 `KindUnknown`——照常计入失败、
  但不触发熔断，且会把"连续网络错误"计数清零。真正的目标不可达仍然熔断。
  回归：`brute/notruncate_test.go`（字典必须打满、网络错误仍熔断、交替不误熔断）。
- **PoC 表达式里出现 `||` 字面量 → 首规则命中即判命中**：短路模式原先用
  `strings.Contains(expression, "||")` 判定，只要文本里出现 `||`（哪怕只写在
  字符串/正则字面量里，如 `bcontains(b"a||b")`）就被当成 `first_match`，
  第一条规则一 matched 就直接判命中、模板级表达式根本不求值——任意 200 页面
  都会报 high。现在只对 `r0() || r1()` 这种**纯规则链**短路（`shortcircuit.go`），
  其余表达式一律完整求值。
  回归：`pocengine/shortcircuit_test.go`（4 条：真值/假值/短路仍在/口径表）。
- **`-u` 的路径被丢弃，PoC 全打在站点根**：目标身份从「origin」改成
  「origin + 应用根目录」。`-u http://h/app/v1/index.php` 现在以 `/app/v1/` 为基路径，
  模板 `path: /admin` 请求 `http://h/app/v1/admin`；`^/admin` 仍然直接打站点根。
  同 origin 下的不同路径不再被合并成一个目标。基路径只按 URL 结构推导
  （以 `/` 结尾按目录、末段带扩展名当文件去掉、末段无扩展名按目录补 `/`），
  不做任何"探测 Web 根"的猜测。
  回归：`engine/poc_target_test.go`（规则表 + 目标去重 + 端到端 URL 断言）。
- **结果合并就地改写已发布的 `Data` map**：`mergeResult` 里的 `merged := old`
  是结构体浅拷贝，`merged.Data` 与 `records[idx].Data`、以及 `Records()` 交出去的
  快照共用同一个 map。重复上报补字段时等于改读者正在遍历的数据结构——
  `-race` 报 DATA RACE，最坏 `fatal error: concurrent map read and map write`
  （不可 recover，通常在收尾生成报告时炸）。现在合并前先复制一份 map。
  回归：`output/merge_alias_test.go`（快照不被污染 + 并行读写）。

### 命令行

- **所有参数错误把用法打印两遍（248 行）**：`flag` 包在解析失败时会自己打印错误
  并调用一次 `Usage`（`flag.go` 的 `failf`），`config.Parse` 又把它接到 stderr，
  而 `main` 还会打印「参数错误: …」+ 一份用法——同一段错误出现两次、124 行用法
  出现两遍。现在 flag 的注册与输出收进 `config.newFlagSet`（`SetOutput(io.Discard)`
  + 空 `Usage`），错误统一由 `main.writeUsageError` 打印「一行错误 + 一份用法」；
  `-help` 由 main 补打唯一一份用法并 exit 0。
  回归：`cmd/lscan/main_test.go`（用法只出现一次）+
  `config.TestParseDoesNotPrintOnFlagErrors`（Parse 不得自己往 stderr 写）。
- **`-plugdir` 注册了、README 写了，`-h` 里没有**：帮助正文是手写字符串，与 97 处
  flag 注册没有任何关联，唯一的守护是一份手写白名单（23 项），漏了不会红。现在
  补上 `-plugdir`，并把白名单测试换成遍历真实 FlagSet 的穷举断言（5 个 legacy
  兼容参数显式例外）。
  回归：`config.TestUsageCoversAllFlags`（漏一个报一个，已验证移除 `-plugdir` 会 FAIL）。

### 文档

- `docs/POC_GUIDE.md` 补「path 的解析规则」一节：基路径从哪来、`^` 前缀怎么用、
  同一 origin 多路径会拆成多个目标。
- `-h` 用法里 `-u / -uf` 补一行说明"带路径的 URL 会把该目录作为 PoC 基路径"。

---

## v2.3.3（2026-12-04）

第三轮全参数 / 全按钮测试后的修复版本。只修缺陷、只对齐口径，不新增能力；
逐条复现与确认记录见 `Lscan-功能测试报告-2026-12-04-第三轮.md`。

### 功能错误

- **PoC 请求不认 `-ua` / `-cookie`**：`netx.HTTPClient.Do()` 过去无条件写死
  `DefaultPoCUserAgent`，也从不注入全局 Cookie——`-cookie` 的帮助文案写的是
  「带认证的 PoC / 指纹抓取需要」，但所有模板请求都不带它，需要登录态的模板必然 0 命中。
  模板里自己写的 `User-Agent` 也会被默认 UA 顶掉（Go 只发第一个 UA 值）。现在：
  模板头 > `-ua` > PoC 默认 UA；模板没写 Cookie 时整条会话带上 `-cookie`。
- **计划名稍长就「创建成功、永远触发不了」**：触发时的任务名是
  `[项目·]计划名 MM-DD HH:MM`，再撞 `tasks.Start` 的 60 字上限（不挂项目 ≥49 字、
  挂 3 字项目 ≥44 字就必然失败；60 字项目名下任何计划都跑不了）。现在按
  「完整名 → 去掉项目前缀 → 截断计划名」的顺序压到 60 字，时间戳后缀完整保留。

### 数据与一致性

- **任务列表「刷新」只换表体**：`共 N 条`、`运行中 N 个` 不更新，任务跑完 chip 还写着
  「运行中 1 个」。现在轮询与刷新共用一套计数渲染。
- **任务列表被 `limit=200` 静默截断**：超过 200 条后「共 N 条」只数得到当前页，
  关键字也只能搜当前页。现在服务端分页（`page/size`）+ 服务端关键字（`q`），
  `total` 走权威计数，页面加首页/上一页/下一页/末页。
- **`-db` / `-resume` 与报告同路径不校验**：`-o` 与 `-db` 同路径时报告静默丢失
  （文件变成 SQLite），`-o` 与 `-resume` 同路径时两种产物混写、断点 JSON 被截断，
  之后续扫直接报「头部损坏」。现在纳入同一张输出路径冲突表（`-no-save-db` / `-modules` /
  `-web` 时不会误报）。
- **`samePath` 认不出大小写不敏感文件系统上的同一文件**：macOS/Windows 上
  `out.txt` 与 `OUT.TXT` 会互相覆盖且 exit 0。现在先比字符串、再 `os.SameFile`
  （覆盖硬/软链接），两个路径都还不存在时按平台判断大小写是否敏感。
- **退出登录后仍在轮询**：`doLogout` 不清定时器、不复位视图，退出后每 2 秒一条
  `/api/tasks` 401。现在退出即停轮询并复位到概览。
- **停用状态创建的计划仍给未来 `next_run_at`**，且从未跑过的计划 `last_run_at`
  返回 `0001-01-01`：现在两条都输出 `null`（与 toggle 路径一致）。
- **计划「立即执行」失败后列表不刷新**：`last_status` 要手动刷新页面才看得到。

### 参数校验

- **`-eh` 的校验从引擎阶段前移到参数阶段**：非法排除项现在是「参数错误 + exit 2」，
  不再是打完横幅的「扫描异常 + exit 1」。
- **多个时长参数同时写错只报一条且顺序随机**：现在按帮助里的声明顺序全部列出。
- **`-p` 与 `-pf` 同给静默按 `-p`**：现在直接报冲突（与 `-apon` 的口径一致）。
- **`-oob-dns-suffix` 放过空标签与标签首尾连字符**（`a..b` / `-a.com` / `a.-b.com`）：
  现在拒绝，并补了单标签 63 / 总长 253 的上限。
- **`-time ""` / `-wto ""` 静默取默认值**：现在报「不能为空」。
- **`-redis-file` / `-redis-write-file` 不在启动期校验**：路径写错时只在真打到未授权
  Redis 才报「读取公钥文件失败」，白扫一轮。现在与 `-sshkey` 一样在启动阶段 `Stat`。
- **`-h 999.0.0.1` 被当域名静默接受**（结果只是「0 存活」）：现在按域名处理并给一条
  WARN，说明它被当成了什么。
- **PoC 过滤到 0 条时给不出真正原因**：报错会退化成「PoC 模板为空（pocs）：」，
  跑真实模板目录时还会拿无关的 DNS-OOB 跳过原因冒充。现在报
  「有 N 条模板被过滤条件排除（-poctag …）；跳过原因：…」。

### 测试

新增回归：`netx` 的 UA/Cookie 三条（全局 / 模板优先 / 默认值）、`config` 六条
（时长顺序与空值、`-p/-pf`、`-db/-resume` 冲突、大小写同路径、DNS 后缀标签）、
`target` 两条（排除项参数校验、假 IP 警告）、`ledger` 两条（分页+关键字、停用计划
`next_run_at`）、`console` 三条（`/api/tasks` 分页、计划 JSON 的 null 口径、计划名截断）、
`engine` 一条（Redis 输入文件启动校验）、`pkg/poc` 一条（过滤计数）。`go test ./...` 全绿。

## v2.3.2（2026-12-04）

第二轮全参数 / 全控制台按钮测试后的修复版本。只修缺陷，不新增能力；
22 条确认问题全部修复，逐条复核记录见 `Lscan-功能测试报告-2026-12-04-第二轮.md`。

### 错误可见性

- **`-q` / `-logl 0` 把 ERROR 一起吞掉**：失败时进程以非 0 退出却一个字都不输出。
  现在 ERROR（含 Fatal）不受 `-q` 与日志等级影响；`-q` 仍然只压 Info/人类可读行。
- **报告写入失败仍 `exit 0`**：`-html/-sarif/-assets/-json-summary` 写不出来时只打
  一行 ERROR 就返回 0，CI 会以为产物已生成。现在聚合为 `Engine.ReportErrors()`，
  CLI 据此以 `2` 退出。

### 数据正确性

- **台账"提取字段"把大数字打成科学计数法**：`extractorsOf` 对 `float64` 用
  `fmt.Sprint`，`584400791` 变成 `5.84400791e+08`、`-168445994` 变成
  `-1.68445994e+08`（favicon mmh3 几乎必然中招）。改为按类型格式化。

### 网络

- **`-max-redirect N` 实际只跟 N-1 跳**：`CheckRedirect` 用 `len(via) >= n`，
  现在改成 `len(via) > n`。
- **`webtitle` 的 `url` 与真实最终地址差一跳**：去掉手工跳转，改用
  `netx.Response.FinalURL`（跟随重定向后的真实地址），与 PoC / favicon 抓取
  共用同一套限额。
- **全部 web 请求失败时补一条告警**：代理写错 / socks5 挂掉 / 出口不通，此前
  表现只是"命中 0 条"。
- **`-socks5` 校验补全**：空主机、缺端口、端口越界以前都算"已启用"。

### 参数校验

- **`-time/-wto/-gt/-oob-wait/-vuln-budget` 写错时重复打印两遍**（246 行）：
  `durationValue.Set` 不再向 flag 包抛错，统一由 `validateExplicit` 报一条。
- **输出路径两两冲突**：`-o/-json/-html/-json-summary/-sarif/-assets` 任意两个
  指向同一文件现在直接报错（此前只有 `-o`+`-json` 被拦，其它会互相覆盖）。
- **`-sc` 取值校验**：只接受 `bind|add|guest|file:<路径>|十六进制`；给了 `-sc`
  但没启用 `ms17010exp` 时告警。
- **`-oob-dns-suffix` 校验**：不接受协议前缀、空标签、非法字符。
- **`-eh` 拒绝"像 IP 却不是 IP"的排除项**（`999.0.0.1`），此前会被当域名静默收下。
- **`-ao` 与 `-satt` 冲突报错**（此前静默按 `-ao` 执行）。
- **`-hashf` 全是非法行时直接报错**，不再让 pass-the-hash 插件空转。
- **`-num` 负值报错**。
- **`-plugdir` 显式指定但目录不存在时告警**（默认 `./plugins` 缺失仍静默）。
- **`-fprules` 指向零规则的外部库时告警**，与加载失败保持同一可见性。
- **`-h host:port` 的语义写进帮助**：扫"默认端口表 + 该端口"，只扫一个端口用 `-p`。

### 模块口径

- **`-m fingerprint` 报"未知插件"**：服务指纹阶段在结果里叫 `plugin=fingerprint`
  却不是注册插件。现在 `-m fingerprint|service` 可用（自动带上端口阶段），
  `-nm fingerprint|service` 等价于 `-nosp`。

### 控制台

- **`?severity=` 非法级别静默返回空列表**：`occurrences/findings/pocs` 及其 CSV
  导出现在 400 并说明可用级别（与 CLI 的 `-pocsev` 口径一致）。
- **`/api/tasks` 增加 `total`**（新增 `ledger.CountTasks`）。
- **停用计划的 `next_run_at` 返回 `null`**，不再是 `0001-01-01T00:00:00Z`。
- **任务名 / 计划名限制 60 字符**（与项目名一致），超长 400；前端加 `maxlength`。
- **登录页空密码给中文提示**，不再静默无响应。
- **项目表单 / 自定义间隔**的校验文案此前被原生校验挡住（死代码），现在能正常显示。
- **命中报告级别筛选加"全部"**，一键清空多选。
- **退出登录后复位路由、标题、抽屉与页面内容**，不再停在上一个页面。

### 测试

新增 6 个回归文件（config / netx / console / engine / logging / target），覆盖：
ERROR 可见性、报告失败聚合、科学计数法、重定向跳数、`FinalURL`、socks5 校验、
`-m/-nm fingerprint`、参数路径冲突与各类取值校验、控制台 `severity`/`total`/
`next_run_at`/名称长度。`go test ./...` 全绿。

## v2.3.1（2026-12-04）

一轮全参数 / 全控制台按钮功能测试后的修复版本。没有新增能力，只修缺陷。

### 崩溃

- **mssql 插件崩溃**：`msdsn.Config` 直接构造时漏了 `Protocols`，go-mssqldb 的
  `dialConnection` 返回 `(nil, nil)`，`timeoutConn.Write` 空指针，`-m mssql` /
  `-satt` 打到 1433 上的非 MSSQL 服务会把整个进程打崩。补上 `Protocols: ["tcp"]`，
  并给 brute worker 加 panic 隔离（任何插件的 panic 只算一次失败尝试）。

### 输出

- **`-o` 报告重复写两遍、混入日志**：logger 与 `output.Sink` 同时打开同一个文件。
  现在 `-o` 由 Sink 独占，且每次运行覆盖（`O_TRUNC`），文件里只有结果行。
- **`-ndjson` 不能给 jq 用**：开启后横幅 / 日志 / 人类可读行全部走 stderr，
  stdout 只输出扁平 JSON 行。
- **`-o` 与 `-json` 同路径**：直接报参数错误，不再混写两种格式。

### PoC 引擎

- **`stop_if_match` 绕过模板级 `expression`**：规则命中后直接返回 `Hit=true`，
  导致 `pocs/vulnerability/shiro-key.yaml` 在任意返回 200 的站点上误报 critical。
  现在 `stop_if_match` 只停止后续规则，最终判定仍看模板 `expression`；
  shiro-key 的 r0 补 `stop_if_mismatch`，非 Shiro 站点不再白跑 43 个 key。
- **`-m poc` 且 PoC 目录不存在**：报「PoC 目录不可用」而不是误导性的「未知插件: poc」。
- **`-pocsev` 非法级别**：开扫前报错（`critical,high,medium,low,info`）。

### 网络 / 插件

- **`-max-redirect 0` 语义相反**：0 现在真的不跟随（含 webtitle 的手工跳转），N 仍是最多 N 跳。
- **SMB 握手无读超时**：对「端口开着但不是 SMB」的目标会阻塞数分钟且没有进度。
  现在握手阶段带 `SetDeadline`，`-time 1` 下 183 次尝试 5 秒跑完并正常打印进度。
- **`-fprules` 加载失败静默关闭技术指纹**：改为 WARN；指定外部库时启动日志不再
  误报「已加载内置 Web 指纹库」。
- **`-sshkey` 内容不是合法私钥**：启动阶段解析，失败直接报错（加密私钥单独提示）。
- **`-iface` 非本机地址**：开扫前报错，不再打印「已绑定本地出口 IP」后静默 0 命中。

### 参数与状态

- **`-apon` 与 `-p`/`-pf` 同时给**：直接报冲突，不再静默按 `-p` 执行。
- **`-u` 非 http/https**：跳过并 WARN；全部被跳过时以错误退出。
- **`-eh`/`-ep` 把目标/端口排空**：明确报错并以非 0 退出，不再“成功”跑完空轮。
- **`-states` 默认无效**：判定行改为 Info 级，开关打开即可见。
- **`-logl` 越界**：报错，不再静默夹取到 0/5。

### Web 控制台

- **停用计划点「立即执行」假成功**：手动执行不再受启停开关限制，会真的起一轮；
  停用状态下手动跑完不推进「下次执行」。
- **不存在的台账行改状态返回 500 + SQL 错误**：改为 404「台账记录不存在」。
- **`mode=single` 未填 module**：报「单插件模式必须填写 module」，不再自称未知模式。
- **控制台负数并发 / 速率**：与 CLI 一致，直接报错。
- **设置页 `-poc` 提示**：改为控制台真正认的 `-pocdir`。
- **任务列表「共 N 条」**：显示过滤后条数（不同时附「全部 N 条」）。
- **计划扫描强制选项目**：下拉增加「未分组」，与 API 允许 `project_id=0` 保持一致。
- **退出登录后 Bearer token 仍有效**：登出把当前 token 记入进程内失效名单（重启清空）。

### 测试

- 新增回归：mssql 配置协议、brute panic 隔离、`stop_if_match` + expression、
  `-max-redirect 0`、登出 token 失效、新参数校验。

## v2.3.0（2026-12-03）

首个公开版本：内网资产扫描与打点工具（存活 / 端口 / 指纹 / 插件 / PoC / 台账 / Web 控制台）。