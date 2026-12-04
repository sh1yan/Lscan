# Lscan 能力扩展说明（从 fscan 吸收的 22 项改造 + 21 个新插件）

> 本次改造的取向：**只吸收 fscan 里与 Lscan「内网测绘 + 漏洞验证」定位契合的部分**，
> 明确不抄它的后渗透插件（用户模型相反）、两套结果类型、双份配置、单阀门并发。
>
> 规模：新增 9,852 行（21 个插件 + 7 个核心模块 + 7 个测试文件），改动 18 个既有文件
> （+1,431 / -119 行）。全部 `go build` / `go vet` / `go test`（27 个包）/ `gofmt` 通过。

---

## 一、参数总览：新增了什么

```bash
# 目标范围控制（之前完全没有，扫 /16 无法避让自己所在段）
-eh  10.0.0.1,10.0.1.0/24,10.0.2.1-100   排除主机
-ehf ex.txt                              排除主机文件（支持 # 注释）
-ep  22,8000-8010                        排除端口

# 阶段开关（"只做一半"的扫描）
-ao         仅存活探测（摸底，不扫端口不跑插件）
-nobr       禁用全部口令类插件（按 Kind 过滤，不会随插件增长而失效）
-ntp        存活探测禁用 TCP 补充探测（只信 ICMP）
-nsp        禁用子网预筛

# 预算
-gt 3600    全局超时（秒或 1h 写法；到点中止并写完已有报告）
-flush 1    每 N 条结果 flush 落盘（默认 1 = 每条）

# 凭据（内网三大横向路径：口令复用 / PTH / 密钥登录）
-upf pairs.txt        user:pass 对文件，给了它就不再跑笛卡尔积
-hashf hash.txt       NTLM hash 文件
-hash aad3b4...:31d6...   单个 hash（自动取 NT 段）
-sshkey /tmp/id_rsa   SSH 私钥
-domain CORP          域（SMB/LDAP 认证用）

# 网络 / Web
-iface 10.8.0.5      绑定本地出口 IP（多网卡/多 VPN 必须）
-ua "Mozilla/5.0"    自定义 UA
-cookie "SESS=abc"   全局 Cookie（带认证的 PoC 现在能跑了）
-max-redirect 10     HTTP 最大重定向次数

# 输出
-ndjson              扁平 NDJSON 到 stdout（给 agent / jq）

# Redis 利用链（默认只检测未授权，给了参数才动手）
-redis-file ~/.ssh/id_rsa.pub      写目标 authorized_keys
-redis-shell /var/www/html/s.php   写 webshell
-redis-write-path /var/spool/cron/root
-redis-write-content / -redis-write-file
-noredis                           显式关掉利用
```

`-modules` 现在会列出 45 个内置插件（原来 23 个；另有 2 个从 `-plugdir` 加载的外部工具插件示例，合计 47 条）。

---

## 二、22 项改造：每一项是怎么加的

### P0 级（补齐"能用"的缺口）

#### 1. 排除主机 / 端口 `-eh / -ehf / -ep`

**新文件** `internal/target/exclude.go`（227 行），`internal/target/target.go` 接入。

关键设计：**不展开排除段**。10.0.0.0/8 有 1677 万个地址，展开成 map 要吃掉几百 MB；这里用 CIDR 解析成 `[lo,hi]` 的 uint32 区间表，一条规则固定 8 字节，匹配是一次整数比较。

接入点在 `Build()` 的 `addHost` 闭包入口——被排除的主机永远不进 `s.Hosts`，不做"先展开再过滤"。

`HostPorts`（`-hf` 里的 `host:port` 行）也过一遍 `-ep`，否则排除规则能被目标文件绕过。

**踩到的一个坑**：`10.0.0.1-` 这类写错的区间原本会落到"当域名处理"分支被静默接受，结果是"排除了但一个都没排除"。修法是加 `looksNumericExpr()`：只由数字/点/横线/斜杠组成且以数字开头的表达式，解析失败就必须报错。

#### 2. 抗崩溃写盘 `-flush`

**改** `internal/output/sink.go`。

根因确认：`textBuf.Flush()` 只在 `Close()` 里调一次，`Emit` 的写盘路径里没有任何 flush。扫了 8 小时被 OOM killer 干掉 → txt 里一条结果都没有。

改法：新增 `writeResult()` / `writeSupplement()`，写完按 `flushEvery` 节流刷缓冲（默认 1 = 每条）。同时修掉一个连带问题：**只有真落了盘才计数**——原来"先计数再写"，`Close` 插在中间会出现"汇总说 N 条、文件里 M 行"。

#### 3. 全局超时 `-gt`

**改** `cmd/lscan/main.go`。在 `signal.NotifyContext` 之后套一层 `context.WithTimeout`。

与 `-vuln-budget`（单插件预算）是两层：那个防"一条模板卡死"，这个防"整轮扫描没有上界"。到点后 ctx 取消，引擎逐阶段说明"被中止"，报告和台账照样落盘（内容按已完成部分）。**v2.3.5 起退出码是 `3`（结果不完整）**，日志末行写「扫描中止（结果不完整）」——早先返回 0 且写「扫描完成」，脚本与报告都会把半成品当全量。

#### 4. 三个阶段开关 `-ao / -nobr / -ntp`

- `-ao`：`engine.Run()` 在存活探测之后、端口扫描之前提前 `finish()`
- `-nobr`：`resolvePlugins()` 里按 `Kind == KindAuth` 过滤（不是按名字列表，新增插件不会漏）
- `-ntp`：`stages.go` 新增 `survivalOpts()`，把 `FallbackTCP` 接上 flag

#### 5. `-upf` 用户密码对

**改** `internal/config/config.go` + `internal/engine/engine.go`（`readUserPassFile`）+ `internal/brute/brute.go`（`runFixed`）。

`brute.Options.Fixed` 非空时走 `runFixed()`，完全跳过笛卡尔积。这是"已知有效凭据直连验证"——比跑字典快两个数量级且不触发账号锁定。

#### 6. `{user}` 字典变体

**改** `internal/engine/engine.go`（`expandUserPlaceholders`）+ `internal/brute/brute.go`。

`expandUserPlaceholders` 把字典里含 `{user}` 的条目**摘出来单独存**（`cfg.PassTemplates`），渲染发生在 `brute.Run` 的 `credAt` 里——因为账号字典是每个插件不同的（ftp 用 ftp/admin/www，mssql 用 sa/sql），在字典加载阶段展开只能用全局账号列表。

不预展开还保住了 O(1) 内存：总数按 `usersN × (passesN + tmplN)` 算，取第 i 条用整除/取余。

#### 7. NTLM hash 认证 `-hashf / -hash`

**改** `internal/config/config.go`（`NormalizeNTLMHash`）+ `engine.loadDicts()` + `plugin.Context.Hashes()`。

`NormalizeNTLMHash` 接受三种写法：32 位 hex、`LM:NT`（自动取后 32 位）、`0x` 前缀。内网 dump 出来的 hash 基本都是 `aad3b...:31d6...` 原样贴过来，让用户自己切一半太不友好。

#### 8. Redis 利用链

**新文件** `internal/plugins/redis_exploit.go`（250 行），`redis.go` 里挂钩。

三条路径：写 SSH 公钥 / 写 webshell / 任意文件写入。都走 `CONFIG SET dir → dbfilename → SET → SAVE`。

**默认不启用**：只有用户显式给了 `-redis-file` / `-redis-shell` / `-redis-write-path` 才动手。扫描器默认不该改动目标状态。

没实现主从复制 RCE：需要扫描器自己起伪造 master + 携带平台相关 .so，超出职责边界，且失败会在目标留下 SLAVEOF 配置。

每条利用动作**单独上报**（不并进"未授权"那一条）：一次利用是多个可独立成败的动作，"写公钥成功但写 webshell 失败"必须能看出来。

### P1 级

#### 9. Shiro key 爆破（表达式引擎的 AES 原语）

**新文件** `pkg/expr/crypto.go`（300 行）+ `pocs/vulnerability/shiro-key.yaml`（47 个 key，CBC + GCM 双模式）。

这是本次最有价值的一项，因为**根因不是缺一条 POC，而是缺原语**：`pkg/expr` 的内建函数表里一个加解密函数都没有，Shiro 这类"先构造加密载荷再判定"的模板写不出来。就算把 fscan 的 `shiro-key.yml` 拷进来，也会因为 `shirokey()` 未定义在加载期被跳过。

新增内建函数：

| 函数 | 说明 |
|---|---|
| `aesCBC(key, plaintext[, iv])` | AES-CBC 加密，返回 base64（IV 前置拼在密文前） |
| `aesGCM(key, plaintext[, nonce])` | AES-GCM 加密，返回 base64 |
| `aesCBCDecrypt(key, b64)` | 解密（排查模板用） |
| `shiroKey(key[, mode])` | 生成 rememberMe cookie 值，mode ∈ cbc/gcm |

**一个关键的实现决策**：`normalizeAESKey` 优先按 base64 解。因为 `kPH+bIxk5D2deZiIxcaaaA==` 恰好是 24 个字符，如果先按 raw 用，它会被当成 24 字节 key（AES-192），和真正的 16 字节 key 差了十万八千里——而且不会报错，只是"所有 key 都判定失败"，属于最难查的那类 bug。

有了这层，解锁的不只是 Shiro：Weblogic T3、JWT 伪造、Fastjson 自定义 payload、各类自定义 AES 票据的业务系统都能写了。

#### 10. nuclei / afrog 模板直接吃入

**新文件** `pkg/poc/nuclei.go`（470 行），`Parse()` 里按结构自动识别。

判据：有顶层 `http`/`requests` 段且没有 `rules` 段。只看 id/info 不够——两者都有这两个键。

matcher 转换：

| nuclei | Lscan 表达式 |
|---|---|
| `word`（part: body） | `response.body.bcontains(b"...")` |
| `word`（part: header） | `response.raw_header.bcontains(b"...")` |
| `regex` | `response.body.bmatches(b"...")` |
| `status` | `response.status == N` |
| `size` | `len(response.body) == N` |
| `binary` | `response.body.bcontains(hexdecode("..."))` |
| `dsl` | 映射 `status_code`/`len(body)`/`contains()`/`regex()`，支持 and/or |

`matchers-condition: and` → `&&`，否则 `||`。

**表达不出来的 matcher 让整条规则跳过并报错**，不生成"永远为假"或"请求成功即命中"的规则。半吊子的转换会造出"看着像命中其实判错"的模板，比不加载有害得多。

`{{BaseURL}}` 会被剥掉（Lscan 的 path 本身就是相对基址的）；raw 请求模式原样保留。

#### 11. nmap 式二级版本探针

**新文件** `internal/fingerprint/nmap_probe.go`（430 行），接在 `ProbeService` 的第 4.5 步。

只在**前面四步都没结论**时才跑，所以正常识别出来的端口不额外发一个字节。

14 个探针（GenericLines / GetRequest / TLSSessionReq / DNSVersionBindReqTCP / JavaRMI / RPCCheck / ms-sql-s / oracle-tns / Socks5 / MemcachedVersion / DockerVersion…），50 个端口映射，~50 条 match 规则。

与 nmap 的差距要说清楚：nmap 有 188 个探针 / 11952 条 match，这里实现的是覆盖率最高的子集。完整移植会把二进制撑大 2.5MB，收益集中在长尾。

`fallbackBudget = 600ms` 是独立的总时间上限——不能用主预算，否则兜底层把预算吃干净会让"已知服务反而识别不出来"。

#### 12. 子网预筛 `-nsp`

**新文件** `internal/engine/subnet.go`（205 行），在 `stageSurvival` 之前。

> 1024 个目标时按 /24 分组，每段抽 4 个地址（.1 / .254 / 段内前 1/3 / 后 1/3），整段无响应就跳过。

与 fscan 刻意的不同：fscan 用 TCP 探 .1/.254 + 8 个常见端口，只开 1521 的 Oracle 服务器所在网段会被整段跳过（漏扫）。这里用 ICMP 为主 + TCP 兜底，不受端口分布影响。

少于 8 个地址的 /24 不预筛（抽样几乎覆盖不住）。失败时保守跳过预筛——预筛只该加速，不该改变结果。

**测试抓到的真 bug**：`sampleAddrs` 里 `net.SplitHostPort(key+":0")` 对 `10.0.7.0/24` 必然失败，抽样点为空 → 预筛永远"全部网段都活着"，功能形同虚设。

#### 13. 爆破框架：Throttle 分类 + 熔断 + 泄漏治理

**改** `internal/brute/brute.go`。

错误四分类（`brute.Throttle(err)` / `brute.Network(err)` 包装）：

| 分类 | 处理 |
|---|---|
| Auth（密码错） | 正常失败，继续 |
| **Throttle**（服务端限流） | **退避后重试同一条凭据，不计入熔断** |
| Network | 计入熔断，连续 5 次该 worker 退出 |
| Unknown | 按认证失败处理 |

为什么分：目标被 30 个并发打崩（`too many connections`）时，如果每条都当"密码错误"继续猛打，只会越打越慢还容易被 WAF 拉黑。

另外两处：`waitGroupBounded()` 在 ctx 取消后最多等 2 秒（防止 `wg.Wait()` 无限等）；`Result.Throttled` / `NetErrors` 命中与否都带出去——"命中了但被限流 30 次"说明这次是运气好。

#### 14. goroutine 有界等待

**新文件** `internal/engine/wait.go`（55 行）。

`dispatch` 的 `wg.Wait()` 换成 `waitBounded(ctx, &wg, stage)`：ctx 结束后最多再等 3 秒，超时放弃等待并报出"还有几个插件没退出"。

取舍很明确：**报告完整性 > goroutine 整洁**。宁可带着几个 goroutine 退出，也不能让"按了 Ctrl-C 卡住不动"。

#### 15. 结果合并补全

**新文件** `internal/output/merge.go`（210 行），`sink.go` 里接入。

去重键（`Result.Key()`）完全相同时不直接丢弃，而是把新字段**并进**已有记录：

- Title / Detail 为空才填
- Data 只补新键，同键不覆盖（不降级）
- Severity 取更高者

**重要的边界**：title 不同的两条**不合并**。同一台机器 80 端口上的两个不同漏洞是两个发现，混成一条会直接丢一个。

补充信息打成 `+` 开头的一行，不重复整条记录，也不进 JSONL。

#### 16. NDJSON 输出 `-ndjson`

**改** `internal/output/merge.go`（`flatten`）+ `sink.go`。

扁平结构，`type`/`target`/`port`/`severity`/`username`/`password`/`service`/`url`/`banner` 在第一层，其余压进 `extra` 字符串。给 agent / `jq` 用。

```bash
lscan -h 10.0.0.0/24 -satt -ndjson -q | jq 'select(.severity=="critical")'
```

#### 17. `-iface` 绑网卡

**改** `internal/netx/dialer.go`，新增 `DialerOptions` / `NewDialerWithOptions`。

`net.Dialer.LocalAddr = &net.TCPAddr{IP: ip}`。启动日志回显实际绑定的 IP——绑错的后果不是"扫不到"，而是"扫到了不该扫的地方"。

#### 18. `-ua / -cookie / -max-redirect`

**改** `internal/netx/http.go`，新增 `HTTPOptions` / `NewHTTPClientWithOptions`。

`-cookie` 从"兼容保留"升级为真实生效（`Legacy.Cookie` 移除）。没有它，后台弱口令、越权、未授权接口这些需要登录态的模板全部跑不了。

#### 19. UDP 插件分发

**新文件** `internal/engine/udp.go`（110 行）。

发现的一个存量缺陷：`Metadata.UDPPorts` 原来**只给 `-modules` 显示用**，引擎从来不看这个字段——`snmp` 声明了 UDPPorts{161}，但默认模式下一次都没被调度过，只有 `-m snmp` 才跑得到。

补上后：按存活主机 × UDP 插件直接发探测包（UDP 没有"连接成功"语义，不能走"先扫端口再分发"）。

**尊重 `-p`**：用户写 `-p 22` 是明确的授权范围声明，此时只打 `-p` 里出现的 UDP 端口。`explicitPortSet()` 返回 nil 表示"没限制"（全量发），空 map 表示"限制了但一个都没有"（一个都不发）。

### P2 级

#### 20-22. 其余

`-domain`（SMB/LDAP 认证）、`plugin.Context` 新增 `Hashes()/SSHKeyPath()/Domain()/PassTemplates()/FixedCredentials()`、`dispatch` 的 `servicePluginAlias` 表补全 26 项（非标准端口路由）。

---

## 三、21 个新插件

### 未授权即等于控制（6 个，最要紧）

| 插件 | 端口 | 判定方式 |
|---|---|---|
| **vnc** | 5900-5905 | RFB 握手后安全类型列表含 `0x01`(None) → Critical，无需凭据接管桌面。3.3 走 4 字节 uint32，3.7+ 走 1 字节 count + 类型列表 |
| **jdwp** | 5005/8000/8787/5050 | 发 14 字节 `JDWP-Handshake` 原样回显 → Critical，攻击者可下发 `InvokeMethod` 调 `Runtime.exec` |
| **rsync** | 873 | `@RSYNCD:` 问候 + `#list` 列出模块 → High |
| **nfs** | 2049 | 手工拼 40 字节 ONC RPC NULL call（NFS v3 再 v4），再经 portmapper 查 mountd 发 MOUNT EXPORT 拿导出路径 |
| **ldap** | 389 | 手写 BER 空 DN 匿名 bind，`resultCode==0` → High；同连接读 RootDSE `namingContexts`（直接告诉渗透人员这台的域是什么） |
| **ipmi** | 623/udp | Get Channel Auth Capabilities 确认 BMC，再发 RAKP Message 1（CVE-2013-4786），取 20 字节 HMAC-SHA1 |

### 中间件 / 大数据（5 个）

| 插件 | 端口 | 判定方式 |
|---|---|---|
| **activemq** | 8161/61613/61616 | 控制台 200 且 body 含 ActiveMQ（**302 跳登录页不误判**）；STOMP `CONNECTED` → Critical |
| **rabbitmq** | 5672/15672 | `/api/overview` 拿版本 + 匿名队列枚举；AMQP 完整握手，`Tune` = 凭据有效、`Close` = 被拒 |
| **kafka** | 9092-9094 | ApiVersions v0，corr 匹配且 `error_code==0` → 匿名可连 |
| **cassandra** | 9042/9160 | CQL OPTIONS→SUPPORTED 确认；STARTUP 后 `READY` = 无认证，再 `SELECT release_version` 解析 ROWS |
| **neo4j** | 7474/7687 | `/db/data/` 200 → HTTP 未授权；Bolt 无凭据 HELLO 拿到 SUCCESS → High |

### 明文协议（4 个）

| 插件 | 端口 | 能力 |
|---|---|---|
| **telnet** | 23/2323 | 5 状态机处理 IAC 协商（不卡在协商上）；弱口令 + **无认证直接给 shell → Critical** |
| **smtp** | 25/465/587 | 开放中继（指示性，Medium）+ VRFY/RCPT 用户枚举 + 弱口令；随机账号探针识别"不区分用户"的服务端 |
| **pop3** | 110/995 | 用户枚举 + 弱口令；命中后只 `STAT`/`LIST`，**绝不 RETR** |
| **imap** | 143/993 | `CAPABILITY` + `LOGIN` 爆破 + 邮箱目录列举；`PREAUTH` 免认证单独报 High |

### 工控 / 基础协议（6 个）

| 插件 | 端口 | 能力 |
|---|---|---|
| **modbus** | 502 | FC3 读 10 个保持寄存器 → High。**不实现 FC5/FC6**——写寄存器会直接驱动阀门/电机 |
| **bacnet** | 47808/udp | Who-Is / I-Am，解析设备实例号 |
| **mqtt** | 1883/8883 | CONNACK 返回码 `0x00` → 匿名。只 CONNECT 不 subscribe |
| **dns** | 53/udp | CHAOS `version.bind` 拿 BIND 版本 + 开放递归检测（RA=1 且 ANSWER 非空） |
| **dnstcp** | 53/tcp | 同上走 TCP（UDP 53 被过滤时 TCP 53 常开着，且常是域控） |
| **tftp** | 69/udp | RRQ 读 `config.text`/`startup-config` 等（网络设备配置泄露）。用 `ListenUDP` 而非 connected socket——tftpd 从新 TID 回包，connected socket 会被内核丢包 |

---

## 四、怎么用：典型组合

```bash
# 1) 摸底：只要存活，不要端口不要插件（客户初勘）
lscan -h 10.0.0.0/16 -ao -gt 600 -o alive.txt

# 2) 资产测绘：跳过自己所在段、VPN 池、打印机网段，不打任何认证
lscan -h 10.0.0.0/16 \
      -eh 10.0.5.0/24,10.0.9.0/24 -ehf exclude.txt \
      -ep 25,9100 \
      -nobr -gt 3600 \
      -assets assets.csv -html report.html

# 3) 内网打点：全量 + 已知凭据验证 + 反连
lscan -h 10.0.0.0/24 -satt \
      -upf leaked.txt \
      -hashf ntlm.txt \
      -sshkey ~/.ssh/id_rsa -domain CORP \
      -o outcome.txt -json out.jsonl

# 4) 只看未授权（最快的"谁在裸奔"）
lscan -h 10.0.0.0/24 -satt -nobr \
      -m vnc,rsync,nfs,ldap,jdwp,redis,memcached,elastic,mongodb,kafka,cassandra,neo4j,rabbitmq,activemq,k8s,docker,zookeeper

# 5) 工控段
lscan -h 10.20.0.0/24 -m modbus,bacnet,mqtt -p 502,1883

# 6) 多 VPN 作战机（出口必须绑对）
lscan -h 172.16.0.0/16 -iface 10.8.0.5 -satt

# 7) 带认证的后台扫描
lscan -u https://target.example.com -m poc \
      -cookie "JSESSIONID=xxx" -ua "Mozilla/5.0 ..." \
      -pocsev critical,high

# 8) Shiro 默认 key 爆破
lscan -u http://target.example.com -m poc -poc pocs/vulnerability/shiro-key.yaml -np

# 9) 用社区 nuclei 模板（不需要先转换）
lscan -u https://target.example.com -m poc \
      -poc ~/nuclei-templates/http/cves/ -pocsev critical,high

# 10) 接进 agent 管道
lscan -h 10.0.0.0/24 -satt -ndjson -q | jq 'select(.type=="vuln" and .severity=="critical")'

# 11) Redis 未授权 → 写公钥（授权范围内）
lscan -h 10.0.0.5 -m redis -p 6379 -np \
      -redis-file ~/.ssh/id_rsa.pub
```

---

## 五、测试与验证

```
27 个测试包全绿（go test ./... -count=1）
gofmt 全仓干净、go vet 零告警
```

新增 7 个测试文件、约 1,100 行：

| 文件 | 覆盖 |
|---|---|
| `internal/target/exclude_test.go` | CIDR 不展开、`-hf` 的 host:port 也过 `-ep`、非法表达式报错、注释文件解析 |
| `internal/output/merge_test.go` | **未 Close 时磁盘上就有结果**（抗 kill -9）、`-flush 0` 保持旧行为、合并补全、不同 title 不合并、Severity 升级、NDJSON 扁平性 |
| `internal/brute/capability_test.go` | `{user}` 按账号渲染、`-upf` 跳过笛卡尔积、网络错误熔断、限流重试同一条凭据、命中即停 |
| `pkg/expr/crypto_test.go` | shiroKey 密文**能解回 Java 序列化魔数 0xACED**、GCM 分支、非法 key 报错、base64/raw 两种 key 写法等价、PKCS7 严格性 |
| `pkg/poc/nuclei_test.go` | word/status/dsl matcher 转换、不支持的类型必须跳过、raw 保留、xray 不被误判、布尔切分尊重字符串内容 |
| `internal/config/newflags_test.go` | 24 个新参数全部生效、非法值报错、NTLM 三种写法归一、UsageText 覆盖 |
| `internal/engine/switch_test.go` | `-nobr` 真的摘掉 auth 插件、`-ao` 不扫端口、`-gt` 到点不卡死、UDP 端口作用域、子网抽样点 |

**实测验证**（起假服务端跑的端到端）：

```
VNC 5900  → critical  VNC 无密码访问        version=003.008 security_type=None(0x01)
Rsync 8730 → high     Rsync 未授权访问       modules=[backup backup share]
JDWP 5005 → critical  JDWP 调试端口暴露      handshake=JDWP-Handshake
NDJSON    → {"type":"vuln","target":"127.0.0.1:5900","severity":"critical",...}
-eh       → 已排除主机 1 次命中，实际目标 0 个
-gt 2     → 2.0s 准时中止，已完成部分落盘
nuclei    → plugin=poc sev=high Nuclei 命中测试 rule=n00
```

---

## 六、已知限制（写在这里而不是让人自己踩）

| 限制 | 原因 |
|---|---|
| VNC 不做口令爆破 | 3.8 的 CHALLENGE/RESPONSE 需要 VNC 版 DES（位序反转），且反复失败会打满连接。只判断未授权 |
| IPMI 完整 RAKP 解析未实现 | 跳过 Open Session 协商，只定位 Message 2 的 20 字节校验码；解析不出时降级为"响应了 RAKP 请求"并 dump hex |
| 不实现 modbus FC5/FC6 | 写寄存器会直接驱动阀门/电机、改安全联锁 |
| 不实现 Shiro 反序列化利用链 | 只做 key 判定。构造利用链需要 ysoserial 载荷 |
| DNS 不做 AXFR | 需要真实 zone 名，反解 `in-addr.arpa` 无意义，扫描器不猜 |
| Redis 无主从复制 RCE | 需要伪造 master + 平台相关 .so，失败会在目标留 SLAVEOF 配置 |
| mqtt 只 CONNECT 不 subscribe | 不越界拉取主题树 |
| 二级指纹探针是 nmap 的子集 | 14 探针 / ~50 规则 vs nmap 的 188 / 11952，完整移植 +2.5MB 收益在长尾 |
| nuclei 的 dns/tcp/javascript 模板不加载 | 静默丢弃比"看起来加载成功但永远不命中"好 |