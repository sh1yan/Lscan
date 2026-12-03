# PoC 语料导入清单

本文件由导入工具生成的口径 + 一次人工核对组成，作用是让「哪些模板没进来、为什么」可复核，
而不是让语料目录变成一个只增不减的黑箱。

- 上游语料：`afrog/pocs/afrog-pocs`（afrog 维护的公开模板库，仓库 `github.com/zan8in/afrog`；
  本仓库不随附，导入时用 `-src` 指向本地克隆的该目录）
- 扫描文件：**1706**
- 可用模板：**1676**（当前仓库用的口径：`-allow-oob`，含 89 条反连模板）
- 跳过：**30**（依赖 `gopoc` Go 脚本 21 + 依赖 javascript 规则 9）

当前 `pocs/` 目录里可直接运行 **1697** 条模板 = 1676 条导入 + 21 条本地手写/维护。
其中 **89 条依赖反连（OOB）**，`-satt` 默认会自动起收集器，所以这 89 条开箱即用
（`-oob-auto=false` 时退回跳过，见 [docs/OOB.md](../docs/OOB.md)）。

导入是**原样复制**：模板内容不改写，连上游用来探活的标识串（如
`/fileserver/afrog-poc.txt`、`EHLO afrog.local`）也保持原样，因此按本文件的命令重跑能得到
与仓库一致的结果。

导入保留源目录内的相对路径；上游有个别文件名带前导空格（例如
`vulnerability/ yonyou-ksoa-previewkpqt-sqli.yaml`），导入时会把每段路径的空格去掉，
所以这 1 条落在 `vulnerability/yonyou-ksoa-previewkpqt-sqli.yaml`。

## 两种口径

| 口径 | 可用 | 跳过 | 命令 |
|---|---|---|---|
| **启用反连（当前仓库用的）** | **1676** | 30 | `go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -allow-oob` |
| 离线（不带反连模板） | 1587 | 119 | `go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs` |
| 存量目录（就地重算清单） | 1697 | 0 | `go run ./cmd/pocimport -dst pocs -manifest-only -allow-oob` |

按离线口径重导会把 89 条反连模板挡在目录外（此时即使开着自动反连也没有模板可跑）；
跳过原因里写得很明确。

## 跳过的模板

| 文件 | id | 原因 |
|---|---|---|
| `CVE/2011/CVE-2011-2523.yaml` | `CVE-2011-2523` | 依赖 gopoc/go 脚本 |
| `CVE/2020/CVE-2020-1938.yaml` | `CVE-2020-1938` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `CVE/2023/CVE-2023-25157.yaml` | `CVE-2023-25157` | 依赖 gopoc/go 脚本 |
| `CVE/2024/CVE-2024-23897.yaml` | `CVE-2024-23897` | 依赖 gopoc/go 脚本 |
| `CVE/2026/CVE-2026-24061.yaml` | `CVE-2026-24061` | 依赖 gopoc/go 脚本 |
| `default-pwd/dameng-weak-login.yaml` | `dameng-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/ftp-weak-login.yaml` | `ftp-weak-login` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `default-pwd/imap-weak-login.yaml` | `imap-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/memcached-weak-login.yaml` | `memcached-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/mongodb-weak-login.yaml` | `mongodb-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/mssql-weak-login.yaml` | `mssql-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/oracle-weak-login.yaml` | `oracle-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/pop3-weak-login.yaml` | `pop3-weak-login` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `default-pwd/postgresql-weak-login.yaml` | `postgresql-weak-login` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `default-pwd/redis-weak-login.yaml` | `redis-weak-login` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `default-pwd/smb-weak-login.yaml` | `smb-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/smtp-weak-login.yaml` | `smtp-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/ssh-weak-login.yaml` | `ssh-weak-login` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `default-pwd/telnet-weak-login.yaml` | `telnet-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/vnc-weak-login.yaml` | `vnc-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/winrm-weak-login.yaml` | `winrm-weak-login` | 依赖 gopoc/go 脚本 |
| `default-pwd/zookeeper-weak-login.yaml` | `zookeeper-weak-login` | 依赖 gopoc/go 脚本 |
| `javascript/fingerprint/ajp-protocol-detect.yaml` | `ajp-protocol-detect` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `javascript/unauthorized/ftp-anonymous-access.yaml` | `ftp-anonymous-access` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `javascript/weak-login/mysql-weak-login.yaml` | `mysql-weak-login` | 依赖 javascript 规则（本工具不内置 JS 运行时） |
| `unauthorized/ftp-anonymous-login.yaml` | `ftp-anonymous-login` | 依赖 gopoc/go 脚本 |
| `vulnerability/backdoored-zte.yaml` | `backdoored-zte` | 依赖 gopoc/go 脚本 |
| `vulnerability/backup-files.yaml` | `backup-files` | 依赖 gopoc/go 脚本 |
| `vulnerability/ms17-010.yaml` | `ms17-010` | 依赖 gopoc/go 脚本 |
| `vulnerability/shiro-key.yaml` | `shiro-key` | 依赖 gopoc/go 脚本 |

## 本地新增（不在上游语料里，共 21 条）

这些模板是手工写的，覆盖内网常见暴露面与上游没有的场景，随仓库维护：

- `pocs/disclosure/druid-console.yaml`
- `pocs/disclosure/env-file.yaml`
- `pocs/disclosure/git-config.yaml`
- `pocs/tcp-demo.yaml`
- `pocs/template.yaml`
- `pocs/unauthorized/memcached-unauth.yaml`
- `pocs/unauthorized/nacos-console.yaml`
- `pocs/unauthorized/redis-unauth.yaml`
- `pocs/unauthorized/spring-actuator.yaml`
- `pocs/unauthorized/swagger-ui.yaml`
- `pocs/unverified/CVE-2020-22208.yaml`
- `pocs/unverified/coremail-manager-password-disclosure.yaml`
- `pocs/unverified/dahua-sso-initsession-action-create-user.yaml`
- `pocs/unverified/easyimage-download-upload.yaml`
- `pocs/unverified/glodon-oa-msgbroadcastuploadfile-uploadfile.yaml`
- `pocs/unverified/hue-default-credential.yaml`
- `pocs/unverified/nacos-sync-login-bypass.yaml`
- `pocs/unverified/rpcbind-portmapper-detect.yaml`
- `pocs/unverified/sangfor-vpn-supersession-rce.yaml`
- `pocs/unverified/swagger-ui-xss.yaml`
- `pocs/unverified/tidb-unauth.yaml`

## 说明

- 只有能被 Lscan 引擎执行的模板才会被复制进来；跳过的模板（javascript、gopoc、校验失败，
  以及离线口径下的反连模板）不会写进本目录，因此不会出现"文件在、永远不命中"。
- 反连模板属于"能执行，但需要运行时收集器"：本仓库默认口径把它们导进来了，
  运行侧由 `-satt` 自动起收集器兜住（见 [docs/OOB.md](../docs/OOB.md)）。
- 重新导入（幂等）：

  ```bash
  # 先把上游语料克隆到同级目录（本仓库不随附）
  #   git clone --depth 1 https://github.com/zan8in/afrog.git ../afrog
  go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -allow-oob
  # 只看计划不落盘
  go run ./cmd/pocimport -src ../afrog/pocs/afrog-pocs -dst pocs -allow-oob -dry-run
  # 目录被手工改动后就地重算本文件
  go run ./cmd/pocimport -dst pocs -manifest-only -allow-oob
  ```
- 引擎侧还有一层校验：`go test ./pkg/poc -run TestCompileCorpus` 会把整个目录（含反连模板）
  编译一遍，任何模板语法失效都会在测试阶段暴露。
