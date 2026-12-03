# Lscan 内置 PoC 模板

这里的模板既是可直接运行的漏洞库，也是写模板的参考实现。语法说明见 [../docs/POC_GUIDE.md](../docs/POC_GUIDE.md)。

## 目录约定

`pocs/` 按「漏洞编号体系 / 漏洞类型」分目录，手写示例与导入语料同目录共存——`-poc ./pocs` 一次加载全部，
也可以用 `-poc ./pocs/CVE` 只跑某一类。

```
pocs/                 # 共 1697 条 = 1676 条导入 + 21 条本地维护，其中 89 条依赖反连
├── CVE/              # 446 条 CVE 模板，按年份分子目录：CVE/2016/CVE-2016-3088.yaml
├── CNVD/             # 51 条 CNVD 编号漏洞（国内 OA / 中间件 / 设备）
├── vulnerability/    # 887 条厂商与框架漏洞：RCE、SQLi、文件上传、反序列化…
├── fingerprinting/   # 131 条指纹与探测：WAF、CDN、中间件、服务探活
├── default-pwd/      # 91 条默认口令模板
├── unauthorized/     # 36 条导入 + 5 条手写：Actuator、Swagger、Nacos、Redis、Memcached…
├── disclosure/       # 34 条导入 + 3 条手写：.git/config、.env、Druid…
├── unverified/       # 11 条本地维护、上游未标 verified 的模板，隔离存放，自行决定是否启用
├── template.yaml     # 带注释的模板写法样例（HTTP）
├── tcp-demo.yaml     # 协议模板样例（TCP）
└── IMPORT.md         # 导入清单：复制了什么、跳过了什么、为什么跳过
```

新增模板时按同样的规则落位：CVE 编号进 `CVE/<年份>/`，CNVD 编号进 `CNVD/`，没有编号的按漏洞类型
（`vulnerability/`、`disclosure/`、`unauthorized/`、`default-pwd/`、`fingerprinting/`）放置，
不确定是否可用的放 `unverified/`。文件名与模板 `id` 保持一致。

## 用法

```bash
# 整个目录（启动日志会打印加载条数）
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs -np

# 只跑某一类
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs/unauthorized -np
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs/CVE -np

# 单个模板
./lscan -u http://10.0.0.5:8080 -m poc -poc ./pocs/CVE/2016/CVE-2016-3088.yaml -np

# 只跑高危
./lscan -h 10.0.0.0/24 -p 80,443,8080 -m poc -poc ./pocs -pocsev critical,high -np
```

## 反连模板（89 条）默认就在里面

SSRF、盲 RCE、Log4j2/JNDI、XXE 外带这类漏洞只能靠"目标有没有回连"判定，模板里用
`{{oob.URL}}` + `oobCheck(...)` 表达。本目录按**启用反连口径**导入，这 89 条随仓库分发；
`-satt` 会自动在 `0.0.0.0:9999` 起收集器（`-oob-auto`，默认开），所以不需要额外参数就能跑。
关掉反连能力（这 89 条会被跳过并记录原因）：`-oob-auto=false`。详见
[../docs/OOB.md](../docs/OOB.md)。

## 语料是导入进来的，不是手抄的

`pocs/` 下大部分模板由导入工具生成：只复制「引擎确实能执行」的模板，并给出跳过原因。清单见
[`IMPORT.md`](IMPORT.md)。

```bash
# 上游模板库不在本仓库里，先克隆到同级目录
git clone --depth 1 https://github.com/zan8in/afrog.git ../afrog

# 更新语料（幂等；分类目录原样并入 pocs/）
#   -allow-oob 是当前仓库用的口径（1676 条，含 89 条反连模板）
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -allow-oob

# 不带 -allow-oob 就是离线口径：可 1587 / 跳过 119（丢掉那 89 条反连模板）

# 只看计划，不落盘
go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -allow-oob -dry-run
```

导入时跳过 30 条，全部写明原因：依赖 `gopoc` Go 脚本 21、依赖 javascript 规则 9。
（按离线口径导入会再多跳过 89 条反连模板。）明细见 [IMPORT.md](IMPORT.md)。

## 默认加载全部模板会慢吗

会。1697 条模板 × 每个 Web 目标 = 1697 次起步的请求。实战建议至少加一个筛选：

```bash
-pocsev high,critical      # 只跑高危
-poctag cve                # 只跑带某标签的
-pockw thinkphp            # 按 id / name / tags 关键字
-nofp                      # 关掉内置指纹（默认开），少一次本地匹配
-nm webtitle               # 不需要 Web 指纹时直接排除该插件
```

## 写模板的三条约定

1. **先能证伪**：判定条件里至少有一个「目标服务独有」的特征（版本串、特定 JSON 字段、专属响应头），
   不要只判 `status == 200`；
2. **注意副作用**：语料里约 50 条模板会写 webshell / 执行命令（上游写法），引擎默认**全部照发**；
   生产环境请自己用 `-pocsev` / `-poctag` / `-pockw` 收窄，破坏性验证放到授权靶场；
3. **给出证据**：用 `extractors` 提取版本 / 路径 / Token 等关键字段，报告里能直接复核。