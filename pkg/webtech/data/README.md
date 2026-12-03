# 内置 Web 技术指纹库（数据来源与维护约定）

这两个文件不是本仓库原创，是从 afrog 的指纹库同步过来的**数据**，随二进制内嵌
（`pkg/webtech/embedded.go` 的 `go:embed`）。代码（解析 / 合并 / 预筛 / 匹配）在本目录
上一层的 `pkg/webtech`。

| 文件 | 来源 | 条数 | 说明 |
|---|---|---|---|
| `afrog-rules.yaml` | `afrog/pkg/webscan/fingerprints/rules.yaml` | 10,529 | afrog 手工整理，含 CPE、`search_tags`、可信度标注 |
| `wappalyzer.json` | `afrog/pkg/webscan/fingerprints/wappalyzer.json` | 5,965 | wappalyzer 目录格式，覆盖广、偏 `scriptSrc` 判据 |

合并后（同 id 合并 match 条目）**16,425 条规则 / 21,318 条匹配式**，首次解析 + 全部
正则编译约 **0.23 s**（Apple M2 Pro），只发生在进程启动阶段。

## 更新方式

```bash
# 1) 覆盖数据文件（保持文件名不变）
cp ../afrog/pkg/webscan/fingerprints/rules.yaml     pkg/webtech/data/afrog-rules.yaml
cp ../afrog/pkg/webscan/fingerprints/wappalyzer.json pkg/webtech/data/wappalyzer.json

# 2) 跑指纹测试：条数下限、真实响应命中、预筛与无预筛结果一致性
cd .. && go test ./pkg/webtech/ -run 'Builtin|Prefilter|Merge' -v

# 3) 看规模与耗时
go test ./pkg/webtech/ -run TestBuiltinLoads -v
```

`TestBuiltinLoads` 断言规则数不少于 15,000 条：数据文件被误删、被截断、或合并逻辑
退化时，构建仍然能通过，但能力会静默消失——这条测试就是拦这种情况的。

## 字段与语义差异（Lscan 侧）

- `source`：`header`（可按 `header` 指定具体响应头）、`body`/`html`/`text`、`title`、
  `favicon`（有符号十进制 mmh3，与 shodan 对齐）、`cookies`/`meta`（按 `key` 判存在或匹配值）、
  `url`、`scriptSrc`（抓到的同源脚本地址）、`scripts`（同源脚本正文）、`css`（同源样式表正文）。
- `scriptSrc` / `scripts` / `css` 三类素材依赖运行时的 `-fpassets`（默认抓 10 个同源资源）。
  不开启时这三类规则不会命中，也不会误报。
- 版本模板两种写法都支持：afrog 的 `${version}` / `${name}`（具名分组）与 wappalyzer 的
  `$1`、`$2`（位置分组）。展开不出来的占位符会让版本字段留空，而不是把 `$1` 当版本号写进结果。

## 许可证

两文件均来自 afrog（MIT）与其内置的 wappalyzer 技术目录（GPL-3.0，wappalyzer 项目
的 `technologies.json` 衍生数据）。本仓库同样以 MIT 分发，指纹**数据**的许可证随上游；
如用于再分发，请保留本说明与上游许可信息。