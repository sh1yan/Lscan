# Web 控制台与本地台账

`lscan -web` 起一个本地服务，**只有一套界面**：

| 入口 | 说明 |
|---|---|
| `http://127.0.0.1:8899/` | 控制台唯一入口。单页应用，左侧分区导航 + 顶部实例条，页面全部对应 Lscan 自己的能力 |
| `http://127.0.0.1:8899/console` | 兼容入口，302 到 `/` |

界面视觉沿用深色扫描控制台语言（侧栏分区、卡片指标、密排表格、严重度配色），
但**页面、字段、交互都是按 Lscan 的数据模型重新画的**：没有"会员中心/集群/被动扫描/Agent 工具面"
这类 Lscan 不存在的入口，也没有为了对齐别人的前端而写的兼容接口层。

## 1. 启动

```bash
# 默认 127.0.0.1:8899；密码每次启动随机生成并打印在终端
./lscan -web

# 固定密码（重启后已登录的浏览器不掉线）、指定台账与控制台地址
./lscan -web -web-pass 'my-secret' -db /data/lscan.db -web-addr 0.0.0.0:8899
```

| 参数 | 说明 |
|---|---|
| `-web` | 启动控制台（本进程不扫描） |
| `-web-addr` | 监听地址，默认 `127.0.0.1:8899` |
| `-web-pass` | 访问密码，空 = 每次启动随机 24 位并打印 |
| `-db` | 台账 SQLite 文件，默认 `lscan.db` |
| `-pocdir` | PoC 模板目录（默认 `pocs`；漏洞库页只认这个参数，命令行扫描里 `-poc` 优先） |
| `-no-save-db` | 命令行扫描不写台账（报告文件不受影响） |

启动后终端会打印：

```
控制台已启动: http://127.0.0.1:8899  台账: lscan.db
访问密码: xxxxxxxx
```

打开页面输入该密码即可。

## 2. 会话

- 登录 `POST /api/login {"password":"..."}` → 下发 **HttpOnly + SameSite=Strict 的会话 Cookie**（页面同源 fetch 自动带上）；
- 同一响应里还返回 **Bearer token**，脚本/CI 用 `Authorization: Bearer <token>` 调用同一批接口；
- 签名密钥由 `-web-pass` 派生，因此固定密码时重启不踢人，改密码则旧会话自然失效；
- 默认 7 天有效；`/api/health` 免登录，但只回 `{"ok":true}`（版本/运行时长/任务数属于内部信息，
  登录后看 `/api/me`）；`/api/session` 也免登录，只回 `{"authenticated":true|false}`，供首屏判断
  显示登录页还是直接加载数据（避免未登录时先打 `/api/me` 吃 401）；其余 `/api/*` 一律校验会话。
- **退出登录**：同时把当前 token 记入进程内失效名单（重启后清空），Cookie 与 Bearer 一并失效；
- **登录限速**：按来源子网（IPv4 `/24`、IPv6 `/64`）记账，连续失败 5 次后进入退避
  30s→60s→120s…封顶 10min；退避期内**正确密码也拒绝**（返回 `429` + `Retry-After`），
  登录成功立刻清零；记账表上限 4096 条、空闲 30 分钟回收。
- **对外开放 + 弱口令直接拒绝启动**：`-web-addr` 非回环且 `-web-pass` 少于 12 个字符时报错退出。
- **同源校验**：改状态的 `/api/*` 请求带 `Origin` 时必须与 `Host` 一致；`Sec-Fetch-Site`
  为 `cross-site` / `same-site` 时返回 403。curl / CI 不带这些头，照常放行。

## 3. 页面

![概览](images/web-overview.png)

![新建扫描](images/web-scan.png)

![任务列表](images/web-tasks.png)

![项目](images/web-projects.png)

![计划扫描](images/web-schedules.png)

![资产发现](images/web-assets.png)

![命中报告](images/web-reports.png)

![漏洞台账](images/web-ledger.png)

![漏洞台账详情](images/web-ledger-drawer.png)

![漏洞库](images/web-pocs.png)

![设置](images/web-settings.png)

| 页面 | 做什么 | 数据来源 |
|---|---|---|
| **概览** | 任务数/进行中、台账命中、待研判、漏洞库条数、项目数、计划数、级别分布、最近任务与最近命中 | `ledger.Stats()` + 运行中任务 |
| **新建扫描** | 只放建任务表单（字段与 CLI flag 一一对应），可指定归属项目；提交后跳到任务列表 | `internal/engine` 进程内执行 |
| **任务列表** | 独立一页：项目过滤 + 关键字搜索（服务端过滤）+ 分页（首页/上一页/下一页/末页），实时进度、日志、本次命中；可停止、**删除单条任务**、下载 HTML/JSONL 报告 | `tasks` 表 + 内存实时进度 |
| **项目** | 项目的增删改查；任务挂项目后按项目索引（任务数/运行中/台账条数/最近扫描/计划数），删除项目只让任务退回"未分组" | `projects` 表 + `tasks.project_id` |
| **计划扫描** | 选定项目 + 固定节奏（30 分钟 ~ 每周，或自定义分钟）自动重扫；可启停、立即执行一次、删除；停用只约束"到点自动跑"，手动「立即执行」仍会跑一轮；同一计划上一轮未跑完时到点/手动触发都会被跳过（不会并发跑两轮）；关闭进程时错过的轮次在启动后补跑一次 | `schedules` 表 + 进程内调度器 |
| **资产发现** | 开放端口清单：一台主机的一个端口一行；跨任务累计发现次数与首末时间，web 端口带页面标题 / 指纹；可按项目、服务、关键字过滤，按最近发现 / 主机 / 端口排序，导出 CSV；点开看详情并跳到任务或该主机的台账 | `assets` + `asset_scans` 表（端口阶段与插件结果写入） |
| **命中报告** | 每条命中一行（含重复命中），点开看请求/响应证据 | `occurrences` 表 |
| **漏洞台账** | 按 `目标+端口+插件+标题` 去重的漏洞身份，四态流转 + 备注，跨任务累计命中次数，可按最近出现/级别排序，导出 CSV | `findings` 表 |
| **漏洞库** | 列出 `-pocdir` 目录里能加载的模板（默认加载 1,654 条，来自 1,698 个模板文件；89 条依赖反连，其中 44 条需 `-oob-dns-suffix`），分页带首页/末页，可看元信息与 YAML 原文 | `pkg/poc` 加载器 |
| **设置** | 版本、监听地址、台账文件、PoC 目录/条数、项目/计划数、并发（不限制）、已运行时长与常用启动命令 | 进程内状态 |

> 控制台**不限制同时执行的扫描任务数**：本机单用户工具，同时跑几个由使用者决定。

## 4. 页面 ↔ 接口 ↔ 数据模型

| 接口 | 页面 | 落点 |
|---|---|---|
| `GET /api/overview` | 概览 | `Stats()`：tasks / findings / occurrences / by_severity / by_status / recent_*，外加资产概览 `assets` |
| `GET/POST /api/tasks` | 新建扫描 / 任务列表 | `tasks` 表 + 内存实时进度；`?project=` 按项目过滤（`-1` = 未分组），`?q=` 服务端关键字，`?page=&size=` 分页（`size` 上限 200），返回 `total` 为权威总数 |
| `GET /api/tasks/{id}` | 任务详情 | 台账任务 + 日志尾（结束后从 `tasks.log` 回放）+ 本次 `assets` |
| `DELETE /api/tasks/{id}` | 删除任务 | 先停再等收尾 → 删任务行与出现记录，没人引用的台账身份一起清掉；资产同理按剩余扫描重算 |
| `POST /api/tasks/{id}/stop` | 停止 | `context.CancelFunc` |
| `POST /api/tasks/{id}/project` | 任务改挂项目 | `tasks.project_id` |
| `GET/POST /api/projects`、`GET/POST/DELETE /api/projects/{id}` | 项目 | `projects` 表；列表带任务/运行中/台账/计划计数与最近扫描 |
| `GET/POST /api/schedules`、`DELETE /api/schedules/{id}` | 计划扫描 | `schedules` 表（项目 + 参数 payload + 间隔） |
| `POST /api/schedules/{id}/toggle`、`/run` | 启停 / 立即执行 | 调度器到点按 payload 起一次普通任务；手动执行不受启停开关限制 |
| `GET /api/tasks/{id}/report.html`、`/results.jsonl` | 导出 | `internal/report`（与 CLI `-html` 同款） |
| `GET /api/occurrences`、`/{id}` | 命中报告 | `occurrences`（带完整 `Result` 与 request/response） |
| `GET /api/findings`、`/{id}` | 漏洞台账 | `findings`（身份去重）+ 出现记录 |
| `POST /api/findings/{id}/status` | 处置 | `status` / `note` 四态 |
| `GET /api/findings/export.csv` | 导出 | 台账 CSV（带 BOM，Excel 直接开） |
| `GET /api/assets` | 资产发现 | `assets`（身份 `host+port`）+ `asset_scans`（每任务一条）；`?q=` 关键字、`?project=`（`-1` = 未分组）、`?service=`、`?task=`、`?sort=`、分页 |
| `GET /api/assets/export.csv` | 导出 | 资产 CSV（与列表同一套过滤条件） |
| `GET /api/pocs`、`/stats`、`/{id}` | 漏洞库 | `-poc` 目录（进程内缓存一次） |
| `GET /api/me`、`/api/health` | 设置/探活 | 版本、台账路径、并发、运行时长 |

### 分页与导出约定

- 所有列表接口用 `?page=&size=`：`size` 上限 500（超出按 500 计），页码**从 0 开始**，
  返回 `{items,total,page,size}`；
- CSV 导出按 500 行翻页拉全量，不会因为后端 limit 钳制而截断；
- 导出单元格对 `=` `+` `-` `@` TAB CR 开头的内容加 `'` 前缀（Excel/WPS 公式注入中和）。

### 资产发现与漏洞台账的分工

| | 资产发现（`assets`） | 漏洞台账（`findings`） |
|---|---|---|
| 身份 | `host + port` | `target + port + plugin + title` |
| 记录什么 | 这个端口开着、它像什么服务 | 发现了什么问题、证据、处置状态 |
| 处置状态 | 没有（端口开放不存在"误报/已修复"） | 四态流转 + 备注 |
| 数据来源 | 端口扫描阶段每确认一个开放端口回调一次；插件结果补服务名与标题 | 插件 / PoC 命中的 `Result` |
| 删任务 | 按剩余 `asset_scans` 重算次数与首末时间；只剩这次任务的资产一起删 | 按剩余 `occurrences` 重算，没人引用则删行 |

已有台账第一次打开时会用已有 `findings` 回填一次资产（`findings` 存在 ⇒ 那个端口当时开着），
因此升级后页面不是空的；之后以端口阶段的实际结果为准。

## 5. 代码结构

| 文件 | 职责 |
|---|---|
| `internal/console/console.go` | 服务装配、路由、静态资源（go:embed）、工具函数 |
| `internal/console/auth.go` | 会话：JWT 签发/校验、Cookie、`/api/*` 中间件 |
| `internal/console/api.go` | 页面数据契约：概览、任务、命中、台账、漏洞库 |
| `internal/console/projects.go` | 项目接口：增删改查、任务挂载 |
| `internal/console/schedules.go` | 计划扫描接口 + 进程内调度器（20 秒一跳，到点触发任务） |
| `internal/console/pocs.go` | PoC 清单加载与缓存 |
| `internal/console/tasks.go` | 表单 → CLI argv、任务调度、日志环形缓冲、台账钩子 |
| `internal/console/ui/` | 单页前端：`index.html` + `app.css` + `app.js` + `theme.js` + 字体/图标 |
| `internal/ledger/` | SQLite 台账：`tasks` / `findings` / `occurrences` / `assets` / `asset_scans` / `projects` / `schedules`；`assets.go` 负责资产发现与升级回填 |

前端零构建、零依赖：不引 CDN、不引框架，全部 embed 进二进制（断网可用，页面 CSP 只允许自身资源）。
路由用 hash（`#/scan`、`#/tasks?project=3`、`#/projects`、`#/schedules`），因此后端不需要为前端做任何路由回落。

## 6. 任务是怎么跑起来的

控制台不复制扫描逻辑，只把表单拼成 argv 交给 `config.Parse`：

```
表单字段                      argv
targets=10.0.0.0/24          -h 10.0.0.0/24
ports=22,80,443              -p 22,80,443
mode=attack                  -satt
module=ssh,redis             -m ssh,redis
poc=./pocs, pocsev=high      -poc ./pocs -pocsev high
threads=200, rate=100        -t 200 -rate 100
```

因此在控制台里点"开始扫描"与在终端敲同一条命令，走的是同一个引擎、同一套插件、同一种输出；
任务命令会写进台账（`tasks.command`），方便线下复现。

`mode=attack`（等价 `-satt`）的任务同样会自动启用反连：每个任务在自己进程内起一个收集器，
默认端口 `0.0.0.0:9999`，被占用时按 9999→9995 退让再交给内核分配——所以并发跑多个任务不会
互相抢端口，每个任务的「本次命中」里都能看到自己的回连证据。不想要就加 `-oob-auto=false`。

任务结束/失败/被停止都会把状态与统计落库，日志尾巴存进 `tasks.log`，页面刷新后仍能回看。

> 三种终态要分清：`done` 跑完了；`stopped` 是被停止/被中断（v2.3.5 起引擎把中止包成 `engine.ErrAborted`，
> 即使 ctx 取消晚一拍也不会再记成 `failed`）；`failed` 才是真出错（目标解析失败、断点文件损坏等）。

## 7. 台账怎么记

- 同一 `target + port + plugin + title` 收敛成一条 `findings`，跨扫描复用：保留首次/最近出现时间与次数；
- 每次出现另存一行 `occurrences`，带 `data` 证据与完整 `Result`，所以能按任务导出与 CLI `-html` 同款的报告；
- 状态是人工判定：`pending → confirmed / false_positive / fixed`，可加备注；
- 命令行扫描默认也记账（`-no-save-db` 关掉），`cron` 跑出来的结果同样进台账。

台账就是普通 SQLite：

```sql
select target, plugin, severity, title, status, hits, last_seen from findings order by last_seen desc limit 20;
select id, project_id, name, status, started_at from tasks order by id desc limit 10;
select id, name, project_id, interval_sec, enabled, next_run_at, runs from schedules;
```