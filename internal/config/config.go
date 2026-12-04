// Package config 负责命令行参数解析与运行时配置。
//
// 设计要点：
//  1. 不再使用包级全局变量（老版本 configs 包是全局状态，无法并发/无法测试）；
//  2. 兼容老版本全部 flag 名称，额外提供插件化相关开关；
//  3. 只做"采集与校验"，不做业务判断，业务判断交给 engine。
package config

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Mode 扫描模式
type Mode int

const (
	// ModeInfo 信息收集：存活 → 端口 → 服务识别/指纹
	ModeInfo Mode = iota
	// ModeAttack 扫描探测：存活 → 端口 → 分发所有端口对应插件（含口令/漏洞）
	ModeAttack
	// ModeSingle 单插件模式：-m xxx
	ModeSingle
)

func (m Mode) String() string {
	switch m {
	case ModeInfo:
		return "info"
	case ModeAttack:
		return "attack"
	case ModeSingle:
		return "single"
	default:
		return "unknown"
	}
}

// Config 运行时配置（只读，构造完成后不再修改）
type Config struct {
	// 目标输入
	Host     string
	HostFile string
	Port     string
	PortFile string
	URL      string
	URLFile  string

	// 目标/端口排除
	ExcludeHosts     []string // -eh 排除主机（IP/CIDR/区间，逗号分隔）
	ExcludeHostsFile string   // -ehf 排除主机文件
	ExcludePorts     []int    // -ep 排除端口

	// 模式
	Mode       Mode
	InfoScan   bool     // -ifms
	AttackScan bool     // -satt
	Module     string   // -m
	NoModules  []string // -nm
	ShowModule bool     // -modules

	// 阶段开关（只做一半的扫描：摸底/只测绘不打）
	AliveOnly     bool // -ao 仅存活探测
	NoBrute       bool // -nobr 禁用全部口令类插件
	NoTCPProbe    bool // -ntp 存活探测禁用 TCP 补充探测
	NoSubnetProbe bool // -nsp 禁用子网预筛

	// 全局超时（0 = 不限）。与逐个插件的 -vuln-budget 是两层不同的预算：
	// 单插件预算防"一条模板卡死"，全局超时防"整轮扫描没有上界"。
	GlobalTimeout time.Duration // -gt

	// 性能/网络
	PortThreads  int           // -tps 端口扫描并发
	BruteThreads int           // -t 口令爆破并发
	WebThreads   int           // -wt web 并发
	Timeout      time.Duration // -time TCP 超时
	WebTimeout   time.Duration // -wto web 超时
	Retries      int           // -retry 超时端口重试次数
	Rate         int           // -rate 全局每秒请求上限（0=不限）

	// 功能开关
	AllPorts bool // -apon 全端口
	// PortsExplicit 用户是否显式指定端口（-p/-pf/-apon），单插件模式下决定是否用插件默认端口
	PortsExplicit bool
	NoProbe       bool // -np 跳过存活性探测
	NoColor       bool
	Quiet         bool // -q 只输出结果

	// 端口扫描内核
	// NoAdaptiveTimeout 关闭「按主机 RTT 折算超时」：链路抖动大或目标握手慢时，
	// 关闭它可以保证每个探测都用满 -time，代价是大段扫描变慢。
	NoAdaptiveTimeout bool
	// LinkProfile 链路档位 auto|lan|metro|wan：决定全端口扫描的耗时预算与速率上限
	LinkProfile string
	// ResumeFile 断点文件：存在则跳过已完成主机，运行时持续追加进度
	ResumeFile string
	// ReportStates 逐条打印 closed/filtered 判定（默认只打印汇总计数）
	ReportStates bool

	// 输出
	OutputFile string // -o 文本报告
	JSONFile   string // -json JSONL 结果
	LogLevel   int    // -logl
	// NDJSON 把命中按扁平 NDJSON 打到 stdout，供 agent / jq 管道消费。
	// 与 -json 的区别：-json 是 Result 原样编码（Data 嵌套），-ndjson 是一层扁平结构。
	NDJSON bool // -ndjson
	// FlushEvery 每多少条结果 flush 一次落盘（默认 1 = 每条）。
	// 扫了 8 小时被 OOM killer 干掉、txt 里一条结果都没有，是最伤的失败模式。
	FlushEvery int // -flush

	// 凭据
	Users     []string
	UserFiles []string
	Passwords []string
	PassFiles []string
	// PassTemplates 含 {user} 占位符的密码模板。由 engine 在加载字典时从 Passwords
	// 里摘出来，爆破引擎按每个插件自己的账号列表渲染成 <user>123 / <user>@2019 这类变体。
	PassTemplates []string
	// UserPassFile -upf 用户:密码对文件。给了它就不再跑笛卡尔积：
	// 这里面的每一行都是"已知可能有效"的凭据，混着字典一起打只会
	// 触发账号锁定。语义对齐 fscan 的 -upf。
	UserPassFile string
	// UserPassPairs 解析后的 (user, pass) 对（由 engine 加载字典时填充）
	UserPassPairs [][2]string
	// HashFile / HashValue NTLM hash（SMB/WMI pass-the-hash）
	HashFile  string // -hashf
	HashValue string // -hash
	// Hashes 解析后的 32 位 NTLM hash 列表
	Hashes []string
	// SSHKeyPath SSH 私钥文件路径
	SSHKeyPath string // -sshkey
	// Domain 域（SMB/LDAP 认证使用）
	Domain string // -domain

	// 网络代理
	Socks5    string // -socks5
	HTTPProxy string // -proxy
	// Iface 绑定本地出口 IP（多网卡/多 VPN 场景必须，否则可能走错出口）
	Iface string // -iface

	// Web 请求全局覆盖
	UserAgent   string // -ua 自定义 User-Agent
	Cookie      string // -cookie 全局 Cookie（带认证的 PoC 需要）
	MaxRedirect int    // -max-redirect 最大重定向次数（0 = 用库默认）

	// 漏洞利用
	Shellcode string // -sc MS17-010 shellcode

	// Redis 利用链（默认全关，只有显式给参数才动手）
	RedisFile         string // -redis-file 本地公钥文件路径（写 ~/.ssh/authorized_keys）
	RedisShell        string // -redis-shell 写 webshell 的绝对路径
	RedisWritePath    string // -redis-write-path 任意文件写入的目标路径
	RedisWriteContent string // -redis-write-content 写入内容
	RedisWriteFile    string // -redis-write-file 从本地文件读内容写入
	NoRedisExploit    bool   // -noredis 只检测未授权，不做利用

	// PluginDir 外部工具插件目录（YAML 清单），为空则不加载
	PluginDir string
	// PluginDirExplicit 用户是否显式写了 -plugdir。
	// 默认值指向 ./plugins，换个目录跑扫描时它通常不存在——静默跳过是对的；
	// 但用户显式指定了目录却不存在，就必须告警，否则"外部插件没加载"无迹可寻。
	PluginDirExplicit bool

	// PoC 模板
	PocPath     string   // -poc 指定文件或目录（独占语义）
	PocDir      string   // -pocdir 模板目录（默认 pocs）
	PocSeverity []string // -pocsev 只跑指定级别
	PocTags     []string // -poctag 只跑带指定标签
	PocKeyword  string   // -pockw 关键字过滤（id/name/tags）
	PocMax      int      // -pocmax 最多加载 N 条（0 不限）
	PocThreads  int      // -poct 单目标内模板并发
	PocCache    bool     // -poc-cache 同目标内对相同的 GET 请求做短 TTL 复用（默认关）
	// VulnBudget 单目标单漏洞类插件的执行预算（-vuln-budget，默认 10m）。
	// 早先所有非 auth 插件共用 2 分钟硬上限：1608 条模板 / 8 并发在慢目标上
	// 会被静默截断，表现为“扫完了 0 命中”，看不出是预算打穿。
	VulnBudget time.Duration

	// 报告
	HTMLFile    string // -html 自包含 HTML 报告路径
	JSONSummary string // -json-summary 汇总 JSON 报告路径
	SARIFFile   string // -sarif SARIF 2.1.0 报告路径（接 CI / 代码扫描平台）
	AssetsFile  string // -assets 资产清单 CSV 路径（host,port,service,title,tech,url）

	// 服务指纹（banner 识别后按服务分发插件）
	NoServiceProbe bool // -nosp 关闭服务指纹探测

	// 外部 Web 技术指纹规则（wappalyzer YAML），为空表示使用内置库
	FingerprintRules string // -fprules

	// 内置 Web 技术指纹库（embed，随二进制分发）
	NoBuiltinFP bool // -nofp 关闭内置 Web 指纹库（省 CPU / 只看外部库）
	FPAssets    int  // -fpassets 抓取几个同源 JS/CSS 做内容指纹（0 关闭）

	// OOB 反连（盲打验证）：本地 mock 或内网可控的反连平台
	OOBServer    string        // -oob-server 反连平台地址（http://host:port）
	OOBListen    string        // -oob-listen 本进程启动 mock 反连服务的监听地址
	OOBWait      time.Duration // -oob-wait 命中等待时间（默认 3s）
	OOBAuto      bool          // -oob-auto 扫描探测类模式（-satt / -m poc|vuln）下自动起本地收集器
	OOBAdvertise string        // -oob-advertise 自动模式下写进模板的反连主机（空 = 按目标探测本机出口 IP）
	// OOBDNSSuffix 反连域名后缀（-oob-dns-suffix，如 oob.example.com）。
	// 配置后 {{oob.DNS}} 渲染成「token.后缀」，供自建权威 DNS 收集器核对；
	// 不配置时只依赖 DNS 的模板会在加载阶段被跳过（本地 mock 只有 HTTP）。
	OOBDNSSuffix string
	// OOBListenAuto 标记 OOBListen 是 -oob-auto 填的默认值（不是用户显式指定）：
	// 端口被占用时允许换端口重试，用户可以显式 -oob-listen 强制某个地址。
	OOBListenAuto bool

	// 本地台账（SQLite）
	DBPath   string // -db 台账文件路径（默认 lscan.db）
	NoSaveDB bool   // -no-save-db 测试扫描时不写台账

	// Web 控制台
	Web     bool   // -web 启动 Web 控制台（不扫描）
	WebAddr string // -web-addr 监听地址（默认 127.0.0.1:8899）
	WebPass string // -web-pass 访问密码（空 = 每次启动随机生成并打印）

	// ShowVersion 打印版本号后退出（-version）
	ShowVersion bool

	// 兼容老版本但已不参与调度的参数
	Legacy LegacyFlags
}

// durationValue 兼容老版本 `-time 3`（纯秒数）与 `-time 3s` 两种写法。
//
// Set 故意不返回错误：flag 包一旦拿到错误，会自己打一行 "invalid value …"
// 并调用一次 fs.Usage，调用方再打一次 "参数错误" + 用法，于是同一个错误在
// stderr 里出现两遍、帮助打印两遍（语义其实只有一条）。
// 这里把解析失败记在 err 里，交给 validateExplicit 统一报一条干净的错误。
type durationValue struct {
	d   *time.Duration
	err *error
}

func (v durationValue) String() string {
	if v.d == nil {
		return "0s"
	}
	return v.d.String()
}

func (v durationValue) fail(err error) error {
	if v.err != nil {
		*v.err = err
	}
	return nil
}

func (v durationValue) Set(s string) error {
	if v.err != nil {
		*v.err = nil
	}
	s = strings.TrimSpace(s)
	if s == "" {
		// 显式给了空值（-time= / -time ""）不能静默当默认值用：用户以为改了，
		// 实际还是 2s，属于"看不出参数有没有生效"的典型。
		return v.fail(fmt.Errorf("不能为空（示例：3 或 3s 或 500ms）"))
	}
	if sec, err := strconv.Atoi(s); err == nil {
		if sec < 0 {
			return v.fail(fmt.Errorf("超时不能为负: %s", s))
		}
		if v.d != nil {
			*v.d = time.Duration(sec) * time.Second
		}
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return v.fail(fmt.Errorf("无法解析时长 %q（示例：3 或 3s 或 500ms）", s))
	}
	if v.d != nil {
		*v.d = d
	}
	return nil
}

// LegacyFlags 老版本遗留参数：继续接受，避免既有脚本报错
type LegacyFlags struct {
	PocName string
	DnsLog  bool
	PocFull bool
	NoPoc   bool
	PocNum  int
	PocPath string
}

// ErrNoTarget 未提供任何扫描目标
var ErrNoTarget = errors.New("未提供扫描目标")

// ErrHelp 表示用户请求帮助（-help / --help / 未定义的 -h 之外写法）。
//
// flag 包在遇到 ErrHelp 时已经调用过 fs.Usage 打印了完整用法，调用方唯一正确的
// 反应是「安静退出 0」。老版本把 ErrHelp 当成普通参数错误处理，于是用法被打印
// 两遍、后面还跟着一行"参数错误: flag: help requested"——第一印象直接扣分。
var ErrHelp = errors.New("已显示帮助")

// splitInterspersed 把参数拆成「flag 参数」和「位置参数」两部分。
//
// flag 包只会在第一个位置参数前解析 flag，之后的 flag 全部当位置参数返回；
// 对 `lscan 192.168.1.0/24 -satt` 这种写法，-satt 会被静默丢掉。这个函数按
// flag 的取值规则把 token 重新排序（bool flag 不带值，其它 flag 吃下一个 token），
// 再交给 flag 包解析，行为与「flag 全部写在前面」一致。
//
// 未知 flag 不在这里报错，原样留给 flag 包输出标准错误信息。
func splitInterspersed(fs *flag.FlagSet, args []string) (flags, positional []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" { // 显式终止符：后面的内容一律按位置参数处理
			positional = append(positional, args[i+1:]...)
			return flags, positional
		}
		if a == "-" || !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") { // -flag=value 自带取值
			continue
		}
		f := fs.Lookup(name)
		if f == nil { // 未知 flag：交给 fs.Parse 报 "flag provided but not defined"
			continue
		}
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) { // 非 bool flag 取下一个 token（即使它以 - 开头，如 -t -3）
			i++
			flags = append(flags, args[i])
		}
	}
	return flags, positional
}

// flagState 保存"注册在 FlagSet 上、解析后才读"的中间变量。
//
// 单独拎出来是为了让注册逻辑可以被测试直接调用：用法文本的覆盖检查要遍历
// 真实注册的 flag 名单。早先的检查是一份手写白名单，-plugdir 注册了却没人
// 发现 -h 里没写。
type flagState struct {
	excludeHosts string
	excludePorts string

	users     string
	userFiles string
	passes    string
	passFiles string
	noMods    string

	pocSev  string
	pocTags string

	// 每个时长参数一个错误槽：解析失败不通过 flag 包往上抛（那会连带打印用法），
	// 而是记下来，统一由 validateExplicit 按声明顺序报一条。
	durErrTime, durErrWeb, durErrGT, durErrOOB, durErrVuln error
}

// newFlagSet 注册全部命令行参数，返回 FlagSet 与解析期中间变量。
//
// 注意 fs 的输出被丢弃、Usage 是空实现：flag 包在解析失败时会自己打印错误并
// 调用一次 Usage，而 main 已经统一打印「参数错误: …」+ 一份用法，两边都打就是
// 248 行（同一段错误 + 124 行用法出现两遍）。
func newFlagSet(cfg *Config) (*flag.FlagSet, *flagState) {
	fs := flag.NewFlagSet("lscan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	st := &flagState{}

	// 目标
	fs.StringVar(&cfg.Host, "h", "", "扫描目标：192.168.1.1 | 192.168.1.1-255 | 192.168.1.0/24 | a.com（host:port 会扫默认端口表 + 该端口；只扫单个端口请用 -p）")
	fs.StringVar(&cfg.Host, "host", "", "同 -h")
	fs.StringVar(&cfg.HostFile, "hf", "", "目标文件（每行一个 IP/CIDR/host:port；带端口的行只扫该端口）")
	fs.StringVar(&cfg.Port, "p", "", "端口：22 | 1-65535 | 22,80,3306")
	fs.StringVar(&cfg.PortFile, "pf", "", "端口文件")
	fs.StringVar(&cfg.URL, "u", "", "URL 列表，逗号分隔（web 插件用）")
	fs.StringVar(&cfg.URLFile, "uf", "", "URL 文件")

	// 排除
	fs.StringVar(&st.excludeHosts, "eh", "", "排除主机：IP/CIDR/区间，逗号分隔（如 10.0.0.1,10.0.1.0/24）")
	fs.StringVar(&cfg.ExcludeHostsFile, "ehf", "", "排除主机文件（每行一个 IP/CIDR/区间）")
	fs.StringVar(&st.excludePorts, "ep", "", "排除端口：22,80,8000-8010")

	// 模式
	fs.StringVar(&cfg.Module, "m", "", "只运行指定插件（逗号分隔），如 -m ssh,redis；-modules 查看全部")
	fs.BoolVar(&cfg.InfoScan, "ifms", false, "信息收集模式（默认）")
	fs.BoolVar(&cfg.AttackScan, "satt", false, "扫描探测模式：全量插件")
	fs.BoolVar(&cfg.ShowModule, "modules", false, "列出所有已注册插件")
	fs.BoolVar(&cfg.ShowVersion, "version", false, "打印版本号并退出")

	// 性能
	fs.IntVar(&cfg.PortThreads, "tps", cfg.PortThreads, "端口扫描并发数")
	fs.IntVar(&cfg.BruteThreads, "t", cfg.BruteThreads, "口令爆破单目标并发数")
	fs.IntVar(&cfg.WebThreads, "wt", cfg.WebThreads, "web 插件并发数")
	fs.Var(durationValue{&cfg.Timeout, &st.durErrTime}, "time", "TCP 连接超时，支持 3（秒）或 2s/500ms")
	fs.Var(durationValue{&cfg.WebTimeout, &st.durErrWeb}, "wto", "web 请求超时，支持 3（秒）或 2s/500ms")
	fs.IntVar(&cfg.Retries, "retry", cfg.Retries, "超时端口重试次数")
	fs.IntVar(&cfg.Rate, "rate", 0, "全局每秒请求上限（0 表示不限速）")

	// 端口扫描内核
	fs.BoolVar(&cfg.NoAdaptiveTimeout, "no-adaptive", false, "关闭按主机 RTT 折算的自适应连接超时（保持每个探测都用满 -time）")
	fs.StringVar(&cfg.LinkProfile, "link-profile", cfg.LinkProfile, "链路档位 auto|lan|metro|wan：决定全端口预算与速率上限")
	fs.StringVar(&cfg.ResumeFile, "resume", "", "断点文件：存在则跳过已完成主机续扫，运行中持续写进度（签名覆盖目标+端口集，且要求目标顺序一致，改动后需换文件）")
	fs.BoolVar(&cfg.ReportStates, "states", false, "逐条上报 closed/filtered 端口判定（默认只给汇总计数）")

	// 开关
	fs.BoolVar(&cfg.AllPorts, "apon", false, "全端口 1-65535 扫描")
	fs.BoolVar(&cfg.NoProbe, "np", false, "跳过主机存活探测")
	fs.BoolVar(&cfg.NoColor, "no-color", false, "关闭彩色输出")
	fs.BoolVar(&cfg.Quiet, "q", false, "静默模式：只输出命中结果（ERROR 仍会输出）")
	fs.BoolVar(&cfg.AliveOnly, "ao", false, "仅做存活探测（不扫端口、不跑插件）")
	fs.BoolVar(&cfg.NoBrute, "nobr", false, "禁用全部口令类插件（只做信息收集与未授权/漏洞检测）")
	fs.BoolVar(&cfg.NoTCPProbe, "ntp", false, "存活探测禁用 TCP 补充探测（只信 ICMP）")
	fs.BoolVar(&cfg.NoSubnetProbe, "nsp", false, "禁用子网预筛（大网段里逐段探活的优化）")
	fs.Var(durationValue{&cfg.GlobalTimeout, &st.durErrGT}, "gt", "全局超时，如 3600 或 1h（0 = 不限；到点后中止扫描并写完已有报告）")

	// 输出
	fs.StringVar(&cfg.OutputFile, "o", cfg.OutputFile, "文本报告路径（默认 outcome.txt）")
	fs.StringVar(&cfg.JSONFile, "json", "", "JSONL 结果文件路径")
	fs.IntVar(&cfg.LogLevel, "logl", cfg.LogLevel, "日志等级 0-5（5 最详细；ERROR 不受等级限制，始终输出）")
	fs.BoolVar(&cfg.NDJSON, "ndjson", false, "命中以扁平 NDJSON 打到 stdout（供 agent / jq 消费）")
	fs.IntVar(&cfg.FlushEvery, "flush", 1, "每多少条结果 flush 落盘（1 = 每条，0 = 只在结束时）")

	// 凭据
	fs.StringVar(&st.users, "user", "", "用户名，逗号分隔")
	fs.StringVar(&st.userFiles, "userf", "", "用户名字典文件")
	fs.StringVar(&st.passes, "pwd", "", "密码，逗号分隔")
	fs.StringVar(&st.passFiles, "pwdf", "", "密码字典文件")
	fs.StringVar(&cfg.UserPassFile, "upf", "", "用户:密码对文件（每行 user:pass）。给了它就不再跑笛卡尔积")
	fs.StringVar(&cfg.HashFile, "hashf", "", "NTLM hash 文件（SMB/WMI pass-the-hash，每行一个 32 位 hex）")
	fs.StringVar(&cfg.HashValue, "hash", "", "单个 NTLM hash（32 位 hex，或 LM:NT 形式取 NT 段）")
	fs.StringVar(&cfg.SSHKeyPath, "sshkey", "", "SSH 私钥文件路径")
	fs.StringVar(&cfg.Domain, "domain", "", "域（SMB/LDAP 认证使用）")

	// 代理
	fs.StringVar(&cfg.Socks5, "socks5", "", "socks5 代理，如 socks5://127.0.0.1:1080")
	fs.StringVar(&cfg.HTTPProxy, "proxy", "", "http 代理，如 http://127.0.0.1:8080")
	fs.StringVar(&cfg.Iface, "iface", "", "绑定本地出口 IP（多网卡/多 VPN 时指定，如 10.8.0.5）")

	// Web 全局覆盖
	fs.StringVar(&cfg.UserAgent, "ua", "", "自定义 User-Agent")
	fs.StringVar(&cfg.Cookie, "cookie", "", "全局 Cookie（带认证的 PoC / 指纹抓取需要）")
	fs.IntVar(&cfg.MaxRedirect, "max-redirect", 10, "HTTP 最大重定向次数（0 = 不跟随）")

	// 漏洞
	fs.StringVar(&cfg.Shellcode, "sc", "", "MS17-010 shellcode（bind|add|guest|file:path|hex）")

	// Redis 利用链
	fs.StringVar(&cfg.RedisFile, "redis-file", "", "Redis 利用：本地公钥文件路径（写入目标 ~/.ssh/authorized_keys）")
	fs.StringVar(&cfg.RedisShell, "redis-shell", "", "Redis 利用：写 webshell 的绝对路径（如 /var/www/html/shell.php）")
	fs.StringVar(&cfg.RedisWritePath, "redis-write-path", "", "Redis 利用：任意文件写入的目标路径")
	fs.StringVar(&cfg.RedisWriteContent, "redis-write-content", "", "Redis 利用：写入内容（配合 -redis-write-path）")
	fs.StringVar(&cfg.RedisWriteFile, "redis-write-file", "", "Redis 利用：从本地文件读内容写入目标（配合 -redis-write-path）")
	fs.BoolVar(&cfg.NoRedisExploit, "noredis", false, "Redis 只检测未授权，不做任何写入利用")

	// 外部插件目录
	fs.StringVar(&cfg.PluginDir, "plugdir", "plugins", "外部工具插件目录（YAML 清单，默认 ./plugins）")

	// PoC
	fs.StringVar(&cfg.PocPath, "poc", "", "PoC 文件或目录（独占，优先于 -pocdir）")
	fs.StringVar(&cfg.PocDir, "pocdir", "pocs", "PoC 模板目录（默认 ./pocs）")
	fs.StringVar(&st.pocSev, "pocsev", "", "只跑指定级别，逗号分隔：critical,high,medium,low,info")
	fs.StringVar(&st.pocTags, "poctag", "", "只跑带指定标签的模板，逗号分隔")
	fs.StringVar(&cfg.PocKeyword, "pockw", "", "模板关键字过滤（匹配 id/name/tags）")
	fs.IntVar(&cfg.PocMax, "pocmax", 0, "最多加载多少条模板（0 不限）")
	fs.IntVar(&cfg.PocThreads, "poct", 8, "单目标内 PoC 并发数")
	fs.BoolVar(&cfg.PocCache, "poc-cache", false, "同一目标内对相同 GET 请求做短 TTL 复用（减少重复请求，默认关）")

	// 报告
	fs.StringVar(&cfg.HTMLFile, "html", "", "生成自包含 HTML 报告（路径）")
	fs.StringVar(&cfg.JSONSummary, "json-summary", "", "生成汇总 JSON 报告（路径）")
	fs.StringVar(&cfg.SARIFFile, "sarif", "", "生成 SARIF 2.1.0 报告（路径，可直接喂给 CI / 代码扫描平台）")
	fs.StringVar(&cfg.AssetsFile, "assets", "", "生成资产清单 CSV（路径：host,port,service,title,tech,url）")

	// 服务指纹
	fs.BoolVar(&cfg.NoServiceProbe, "nosp", false, "关闭服务 banner 指纹（不做非标准端口的服务识别）")

	// 外部 Web 技术指纹规则
	fs.StringVar(&cfg.FingerprintRules, "fprules", "", "外部 Web 技术指纹规则（wappalyzer YAML，会替换内置库）")
	fs.BoolVar(&cfg.NoBuiltinFP, "nofp", false, "关闭内置 Web 技术指纹库（默认启用，约 1.6 万条规则）")
	fs.IntVar(&cfg.FPAssets, "fpassets", cfg.FPAssets, "抓取几个同源 JS/CSS 做内容指纹（默认 10，0 关闭）")

	// OOB 反连
	fs.StringVar(&cfg.OOBServer, "oob-server", "", "反连平台地址，如 http://10.0.0.5:9999（可用 -oob-listen 在本机起一个）")
	fs.StringVar(&cfg.OOBListen, "oob-listen", "", "在本进程启动 mock 反连服务，如 0.0.0.0:9999")
	fs.Var(durationValue{&cfg.OOBWait, &st.durErrOOB}, "oob-wait", "反连命中等待时间（默认 3s）")
	fs.BoolVar(&cfg.OOBAuto, "oob-auto", cfg.OOBAuto, "扫描探测模式（-satt / -m poc）下自动启动本地反连收集器（默认开）")
	fs.StringVar(&cfg.OOBAdvertise, "oob-advertise", "", "自动模式下写进模板的反连主机/域名（空 = 按目标探测本机出口 IP）")
	fs.StringVar(&cfg.OOBDNSSuffix, "oob-dns-suffix", "", "反连域名后缀（如 oob.example.com）：配置后 {{oob.DNS}} 渲染为 <token>.<后缀>，供自建权威 DNS 收集器核对")
	fs.Var(durationValue{&cfg.VulnBudget, &st.durErrVuln}, "vuln-budget", "单目标漏洞类插件（含 PoC）执行预算（默认 10m；超出即中止并告警）")

	// 本地台账 / Web 控制台
	fs.StringVar(&cfg.DBPath, "db", cfg.DBPath, "本地台账 SQLite 文件路径（默认 lscan.db）")
	fs.BoolVar(&cfg.NoSaveDB, "no-save-db", false, "测试扫描：命中只打印/落文件，不写本地台账")
	fs.BoolVar(&cfg.Web, "web", false, "启动本地 Web 控制台（浏览器管理扫描与台账，不扫描）")
	fs.StringVar(&cfg.WebAddr, "web-addr", cfg.WebAddr, "Web 控制台监听地址（默认 127.0.0.1:8899）")
	fs.StringVar(&cfg.WebPass, "web-pass", "", "Web 控制台访问密码（空 = 每次启动随机生成并打印在控制台）")

	// 兼容开关
	fs.StringVar(&cfg.Legacy.PocName, "pocname", "", "（兼容保留）")
	fs.BoolVar(&cfg.Legacy.DnsLog, "dns", false, "（兼容保留）")
	fs.BoolVar(&cfg.Legacy.PocFull, "full", false, "（兼容保留）")
	fs.BoolVar(&cfg.Legacy.NoPoc, "nopoc", false, "（兼容保留）")

	fs.StringVar(&st.noMods, "nm", "", "排除的插件名，逗号分隔，如 -nm ssh,rdp")

	// 兼容：-num 曾用于 poc 速率
	fs.IntVar(&cfg.Legacy.PocNum, "num", 20, "（兼容保留）")

	return fs, st
}

// Parse 解析命令行参数。args 不包含程序名。
func Parse(args []string) (*Config, error) {
	cfg := &Config{
		PortThreads:  1000,
		BruteThreads: 8,
		WebThreads:   200,
		Timeout:      2 * time.Second,
		WebTimeout:   3 * time.Second,
		Retries:      1,
		LinkProfile:  "auto",
		FPAssets:     10,
		OOBWait:      3 * time.Second,
		VulnBudget:   10 * time.Minute,
		OOBAuto:      true,
		LogLevel:     3,
		OutputFile:   "outcome.txt",
		DBPath:       "lscan.db",
		WebAddr:      "127.0.0.1:8899",
	}

	fs, st := newFlagSet(cfg)

	// 标准库 flag 在遇到第一个位置参数后就停止解析：`lscan 192.168.1.0/24 -satt`
	// 会让 -satt 被静默吞掉。这里先把 flag 与位置参数分开，再让 flag 包按原语义解析，
	// 保证「flag 写在目标前或目标后」表现一致。
	flagArgs, positional := splitInterspersed(fs, args)
	// 位置参数按 "--" 之后的内容处理：否则像 `lscan 1.1.1.1 -- -p 80`
	// 里的 "-p" 被排到后面又会被 flag 包当成参数。
	parseArgs := append([]string{}, flagArgs...)
	if len(positional) > 0 {
		parseArgs = append(parseArgs, "--")
		parseArgs = append(parseArgs, positional...)
	}
	if err := fs.Parse(parseArgs); err != nil {
		// -help：flag 包的输出已经被 newFlagSet 关掉，用法由 main 打印一次
		if errors.Is(err, flag.ErrHelp) {
			return nil, ErrHelp
		}
		return nil, err
	}
	if len(positional) > 0 && cfg.Host == "" {
		cfg.Host = positional[0] // 允许 Lscan 192.168.1.0/24 这种位置参数写法
	}

	// 记录用户显式写过的 flag：校验只针对"用户真的写了"的参数。
	// 默认值必须永远合法，不能因为默认值把一次正常扫描拦下来。
	explicit := make(map[string]bool, 8)
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	// 顺序固定（与帮助里的声明顺序一致）：用 map 遍历时"哪个参数先报"是随机的，
	// 同一条命令在不同进程里给出的第一个错误都不一样。
	durErrs := []durFlagErr{
		{"time", &st.durErrTime},
		{"wto", &st.durErrWeb},
		{"gt", &st.durErrGT},
		{"oob-wait", &st.durErrOOB},
		{"vuln-budget", &st.durErrVuln},
	}
	if err := cfg.validateExplicit(explicit, durErrs); err != nil {
		return nil, err
	}

	cfg.PluginDirExplicit = explicit["plugdir"]
	cfg.Users = splitList(st.users)
	cfg.UserFiles = splitList(st.userFiles)
	cfg.Passwords = splitList(st.passes)
	cfg.PassFiles = splitList(st.passFiles)
	cfg.NoModules = splitList(st.noMods)
	cfg.PocSeverity = splitList(st.pocSev)
	if err := validatePocSeverities(cfg.PocSeverity); err != nil {
		return nil, err
	}
	cfg.PocTags = splitList(st.pocTags)
	cfg.PortsExplicit = cfg.Port != "" || cfg.PortFile != "" || cfg.AllPorts

	// 排除项在这里就展开成结构，别留到 target 阶段：
	// 用户写错了（比如 -ep 8000-）应该在开扫前就报错。
	cfg.ExcludeHosts = splitList(st.excludeHosts)
	if p, err := ParsePortList(st.excludePorts); err != nil {
		return nil, fmt.Errorf("-ep %w", err)
	} else {
		cfg.ExcludePorts = p
	}

	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ParsePortList 把端口表达式展开成去重排序的 []int。
//
// 与 target.ParsePorts 的区别：这里只服务于 -ep（排除端口），
// 放在 config 里是为了避免 config→target 的循环依赖。
func ParsePortList(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if err := ValidatePortExpr(raw); err != nil {
		return nil, err
	}
	seen := make(map[int]struct{}, 32)
	var out []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "-"); i >= 0 {
			lo, _ := strconv.Atoi(strings.TrimSpace(part[:i]))
			hi, _ := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			for p := lo; p <= hi; p++ {
				if _, ok := seen[p]; !ok {
					seen[p] = struct{}{}
					out = append(out, p)
				}
			}
			continue
		}
		p, _ := strconv.Atoi(part)
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

// DefaultOOBListenAddr 自动反连（-oob-auto）默认监听的地址。
//
// 绑通配地址是为了让"目标能连回扫描器"；端口选 9999 只是约定，被占用时引擎会
// 自动换一个可用端口并在日志里说明。
const DefaultOOBListenAddr = "0.0.0.0:9999"

// wantsPoc 本次运行是否会走到 PoC 阶段。
//
// 自动反连只为 PoC 服务：信息收集模式（默认）本来就不跑模板，没必要占一个监听端口。
// WantsPoc 本次运行是否会走到 PoC 阶段。
//
// 引擎据此决定「要不要加载模板」：默认信息收集模式、`-m ssh` 这类单插件扫描
// 都不跑模板，没必要在启动阶段读 1697 个文件（约 100 ms + 对应内存）。
func (c *Config) WantsPoc() bool { return c.wantsPoc() }

func (c *Config) wantsPoc() bool {
	if c.Mode == ModeAttack {
		return true
	}
	for _, name := range strings.Split(strings.ToLower(c.Module), ",") {
		switch strings.TrimSpace(name) {
		case "poc", "pocs", "webpoc", "vuln":
			return true
		}
	}
	return false
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// validateExplicit 校验"用户显式写下的"参数取值。
//
// 过去这类错误一律被 normalize 静默夹到合法区间：-t 0 变成 1、-p 100-1 变成 1-100、
// -rate -100 变成不限速。用户改了参数却看不出变化，只能怀疑"这工具是不是没生效"。
// 现在显式给了非法值就报错——参数错误应该在开扫前就停下，而不是跑完一轮才让人发现。
// durFlagErr 一个时长参数的解析错误槽（顺序即报错顺序）
type durFlagErr struct {
	name string
	slot *error
}

func (c *Config) validateExplicit(set map[string]bool, durErrs []durFlagErr) error {
	// 时长解析失败先报：它连值都没拿到，后面的范围校验没有意义。
	// 多个参数同时写错时全部列出（按声明顺序），不要只报一条。
	var durMsgs []string
	for _, d := range durErrs {
		if d.slot == nil || *d.slot == nil {
			continue
		}
		if set[d.name] {
			durMsgs = append(durMsgs, fmt.Sprintf("-%s %v", d.name, *d.slot))
		}
	}
	if len(durMsgs) > 0 {
		return errors.New(strings.Join(durMsgs, "；"))
	}
	if set["p"] {
		if err := ValidatePortExpr(c.Port); err != nil {
			return err
		}
	}
	if set["tps"] && c.PortThreads < 1 {
		return fmt.Errorf("-tps 端口并发必须 ≥ 1（当前 %d）", c.PortThreads)
	}
	if set["t"] && c.BruteThreads < 1 {
		return fmt.Errorf("-t 爆破并发必须 ≥ 1（当前 %d）", c.BruteThreads)
	}
	if set["wt"] && c.WebThreads < 1 {
		return fmt.Errorf("-wt web 并发必须 ≥ 1（当前 %d）", c.WebThreads)
	}
	if set["rate"] && c.Rate < 0 {
		return fmt.Errorf("-rate 每秒请求上限不能为负（当前 %d；0 表示不限速）", c.Rate)
	}
	if set["retry"] && c.Retries < 0 {
		return fmt.Errorf("-retry 重试次数不能为负（当前 %d）", c.Retries)
	}
	if set["poct"] && c.PocThreads < 1 {
		return fmt.Errorf("-poct PoC 并发必须 ≥ 1（当前 %d）", c.PocThreads)
	}
	if set["pocmax"] && c.PocMax < 0 {
		return fmt.Errorf("-pocmax 模板上限不能为负（当前 %d；0 表示不限）", c.PocMax)
	}
	if set["fpassets"] && c.FPAssets < 0 {
		return fmt.Errorf("-fpassets 不能为负（当前 %d；0 表示关闭）", c.FPAssets)
	}
	if set["time"] && c.Timeout <= 0 {
		return fmt.Errorf("-time 超时必须大于 0（当前 %s）", c.Timeout)
	}
	if set["wto"] && c.WebTimeout <= 0 {
		return fmt.Errorf("-wto web 超时必须大于 0（当前 %s）", c.WebTimeout)
	}
	if set["oob-wait"] && c.OOBWait < 0 {
		return fmt.Errorf("-oob-wait 不能为负（当前 %s）", c.OOBWait)
	}
	if set["vuln-budget"] && c.VulnBudget <= 0 {
		return fmt.Errorf("-vuln-budget 必须大于 0（当前 %s）", c.VulnBudget)
	}
	if set["gt"] && c.GlobalTimeout < 0 {
		return fmt.Errorf("-gt 不能为负（当前 %s；0 表示不限）", c.GlobalTimeout)
	}
	if set["flush"] && c.FlushEvery < 0 {
		return fmt.Errorf("-flush 不能为负（当前 %d；0 表示只在结束时落盘）", c.FlushEvery)
	}
	if set["max-redirect"] && c.MaxRedirect < 0 {
		return fmt.Errorf("-max-redirect 不能为负（当前 %d）", c.MaxRedirect)
	}
	if set["hash"] && strings.TrimSpace(c.HashValue) != "" {
		if _, err := NormalizeNTLMHash(c.HashValue); err != nil {
			return fmt.Errorf("-hash %w", err)
		}
	}
	if set["iface"] && strings.TrimSpace(c.Iface) != "" {
		ip := net.ParseIP(strings.TrimSpace(c.Iface))
		if ip == nil {
			return fmt.Errorf("-iface 必须是本机网卡上的 IP 地址（当前 %q）", c.Iface)
		}
		if !isLocalIP(ip) {
			return fmt.Errorf("-iface %s 不是本机网卡上的地址（请用 ip addr / ifconfig 确认出口 IP）", ip)
		}
	}
	if set["logl"] && (c.LogLevel < 0 || c.LogLevel > 5) {
		return fmt.Errorf("-logl 日志等级必须在 0-5 之间（当前 %d）", c.LogLevel)
	}
	if c.AllPorts && (c.Port != "" || c.PortFile != "") {
		// 两个参数都在描述端口范围，静默按其中一个执行会让用户以为扫了全端口。
		return fmt.Errorf("-apon（全端口）不能与 -p/-pf 同时使用：请二选一")
	}
	if strings.TrimSpace(c.Port) != "" && strings.TrimSpace(c.PortFile) != "" {
		// 早先按 switch 顺序静默取 -p、把 -pf 整个丢掉：用户以为两个来源合并了。
		return fmt.Errorf("-p 与 -pf 不能同时使用：请二选一（-p 写端口，-pf 读端口文件）")
	}
	// 输出路径两两不能相同：-o 与 -json 早先单独判过，-html / -sarif / -assets /
	// -json-summary 指向同一个文件时却是后写的覆盖先写的，而且 exit 0。
	type outPath struct{ flag, path string }
	paths := []outPath{
		{"-o", c.OutputFile},
		{"-json", c.JSONFile},
		{"-html", c.HTMLFile},
		{"-json-summary", c.JSONSummary},
		{"-sarif", c.SARIFFile},
		{"-assets", c.AssetsFile},
	}
	// -db / -resume 同样是"本进程独占写"的文件：和报告撞车时，SQLite 打开会建库、
	// Sink 的 O_TRUNC 会截断、断点写入会追加，最后两个产物都废掉。
	// -no-save-db / -modules / -web 不碰台账，别为没发生的事报错。
	if !c.NoSaveDB && !c.ShowModule && !c.Web {
		paths = append(paths, outPath{"-db", c.DBPath})
	}
	if strings.TrimSpace(c.ResumeFile) != "" {
		paths = append(paths, outPath{"-resume", c.ResumeFile})
	}
	for i := 0; i < len(paths); i++ {
		if strings.TrimSpace(paths[i].path) == "" {
			continue
		}
		for j := i + 1; j < len(paths); j++ {
			if strings.TrimSpace(paths[j].path) == "" {
				continue
			}
			if samePath(paths[i].path, paths[j].path) {
				return fmt.Errorf("%s 与 %s 不能指向同一个文件（%s）：两个写者会互相覆盖",
					paths[i].flag, paths[j].flag, paths[i].path)
			}
		}
	}
	if set["sc"] && strings.TrimSpace(c.Shellcode) != "" {
		if err := validateShellcode(c.Shellcode); err != nil {
			return err
		}
	}
	if set["oob-dns-suffix"] && strings.TrimSpace(c.OOBDNSSuffix) != "" {
		if err := validateDNSSuffix(c.OOBDNSSuffix); err != nil {
			return err
		}
	}
	if c.AliveOnly && c.AttackScan {
		// -ao 是"只看存活"，-satt 是"全量插件"，同时给等于让用户猜哪个生效。
		return fmt.Errorf("-ao（仅存活探测）不能与 -satt（全量插件）同时使用：请二选一")
	}
	if set["num"] && c.Legacy.PocNum < 0 {
		return fmt.Errorf("-num 不能为负（当前 %d；该参数已废弃，仅为兼容保留）", c.Legacy.PocNum)
	}
	return nil
}

// samePath 判断两个输出路径是否指向同一个文件。
//
// 只比字符串是不够的：macOS（APFS 默认）/Windows 上 out.txt 与 OUT.TXT 是同一个
// 文件，字符串/绝对路径都不相等，于是校验放过、两个写者打开同一个 inode
// （一个截断另一个）。这里分三层判断：
//  1. 归一后的字符串相等；
//  2. 两个路径都已存在：直接问文件系统是不是同一个文件（顺带覆盖硬链接/软链接）；
//  3. 都不存在但只差大小写：在大小写不敏感的系统上视为同一个文件。
func samePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if ca == cb {
		return true
	}
	absA, errA := filepath.Abs(ca)
	absB, errB := filepath.Abs(cb)
	if errA != nil || errB != nil {
		return false
	}
	if absA == absB {
		return true
	}
	sa, e1 := os.Stat(absA)
	sb, e2 := os.Stat(absB)
	if e1 == nil && e2 == nil {
		return os.SameFile(sa, sb)
	}
	if strings.EqualFold(absA, absB) && caseInsensitiveFS() {
		return true
	}
	return false
}

// caseInsensitiveFS 当前系统默认文件系统是否大小写不敏感。
//
// 只用来兜「两个路径都还不存在」的场景：Linux 上 a.txt / A.TXT 是两个文件，
// 不能因为大小写一样就拦住用户。
func caseInsensitiveFS() bool {
	return runtime.GOOS == "darwin" || runtime.GOOS == "windows"
}

// validateShellcode 校验 -sc 的取值：bind / add / guest / file:<path> / hex。
// 早先完全不校验，写错的 shellcode 会被一路带到 ms17010exp 才失败（或者更糟：
// 静默什么都不做）。
func validateShellcode(v string) error {
	s := strings.TrimSpace(v)
	switch strings.ToLower(s) {
	case "bind", "add", "guest":
		return nil
	}
	if strings.HasPrefix(strings.ToLower(s), "file:") {
		p := strings.TrimSpace(s[len("file:"):])
		if p == "" {
			return fmt.Errorf("-sc file: 后面必须跟 shellcode 文件路径")
		}
		return nil
	}
	if len(s)%2 == 0 && len(s) > 0 {
		if _, err := hex.DecodeString(s); err == nil {
			return nil
		}
	}
	return fmt.Errorf("-sc 取值非法 %q：支持 bind / add / guest / file:<路径> / 十六进制串", v)
}

// validateDNSSuffix 校验 -oob-dns-suffix：它会被拼成 {{oob.DNS}} 的域名后缀，
// 含空格或非法字符时模板渲染出来的域名一定解析不到，但此前是静默接受。
func validateDNSSuffix(v string) error {
	s := strings.TrimSpace(v)
	if strings.Contains(s, "://") {
		return fmt.Errorf("-oob-dns-suffix 只填域名后缀，不要带协议：%q", v)
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return fmt.Errorf("-oob-dns-suffix 不能以 . 开头或结尾：%q", v)
	}
	if !strings.Contains(s, ".") {
		return fmt.Errorf("-oob-dns-suffix 需要是完整后缀（如 oob.example.com）：%q", v)
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
		default:
			return fmt.Errorf("-oob-dns-suffix 含非法字符 %q：%q", string(r), v)
		}
	}
	// 逐标签校验：空标签（a..b）和首尾连字符（-a.com、a-.com）都会渲染出
	// 解析不到的域名——模板发得出去、命中永远等不到，比直接报错更难查。
	if len(s) > 253 {
		return fmt.Errorf("-oob-dns-suffix 太长（%d 字符，域名上限 253）：%q", len(s), v)
	}
	for _, label := range strings.Split(s, ".") {
		switch {
		case label == "":
			return fmt.Errorf("-oob-dns-suffix 有空标签（连续的点）：%q", v)
		case len(label) > 63:
			return fmt.Errorf("-oob-dns-suffix 的单级标签不能超过 63 字符：%q", v)
		case strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-"):
			return fmt.Errorf("-oob-dns-suffix 的单级标签不能以 - 开头或结尾：%q", v)
		}
	}
	return nil
}

// pocSeverities 允许的 PoC 级别，与 -pocsev 的帮助文案保持一致。
var pocSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

func validatePocSeverities(list []string) error {
	for _, raw := range list {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if !pocSeverities[v] {
			return fmt.Errorf("-pocsev 未知级别 %q（可用 critical,high,medium,low,info）", raw)
		}
	}
	return nil
}

// isLocalIP 判断 IP 是否挂在本机某个网卡上。
//
// 只看格式会放过 8.8.8.8 这类地址，随后所有 dial 都绑到一个不存在的源地址，
// 表现成"扫完了 0 命中"，日志还写着"已绑定本地出口 IP"。
func isLocalIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // 取不到网卡信息时不做拦截，交给拨号层报错
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// NormalizeNTLMHash 校验并归一化一个 NTLM hash。
//
// 接受两种写法：32 位 hex（NT hash），或 LM:NT 的 64 位形式（取后 32 位 NT 段）。
// 内网里导出来的 hash 基本都是 "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
// 这种 dump 原样贴过来的格式，让用户自己切一半太不友好。
func NormalizeNTLMHash(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", nil
	}
	if i := strings.LastIndex(h, ":"); i >= 0 {
		h = strings.TrimSpace(h[i+1:])
	}
	h = strings.TrimPrefix(strings.TrimPrefix(h, "0x"), "0X")
	if len(h) != 32 {
		return "", fmt.Errorf("NTLM hash 长度应为 32 位 hex（当前 %d 位：%q）", len(h), h)
	}
	for _, r := range h {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return "", fmt.Errorf("NTLM hash 含非 hex 字符: %q", raw)
		}
	}
	return strings.ToLower(h), nil
}

// ValidatePortExpr 只做语法与取值校验，不展开端口（展开在 internal/target，那里负责去重排序）。
//
// 单独放在 config 里是因为 target 反过来 import config：这里必须能独立回答
// "这个 -p 表达式是不是用户写错了"，而不引入循环依赖。
func ValidatePortExpr(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return fmt.Errorf("端口表达式 %q 里有空的项（检查多余的逗号）", raw)
		}
		if i := strings.Index(part, "-"); i >= 0 {
			loStr, hiStr := strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
			if loStr == "" || hiStr == "" || strings.Contains(hiStr, "-") {
				return fmt.Errorf("端口区间格式非法: %q（应为 8000-8010）", part)
			}
			lo, err1 := strconv.Atoi(loStr)
			hi, err2 := strconv.Atoi(hiStr)
			if err1 != nil || err2 != nil {
				return fmt.Errorf("端口区间格式非法: %q（应为 8000-8010）", part)
			}
			if lo < 1 || hi > 65535 {
				return fmt.Errorf("端口区间 %q 越界（合法范围 1-65535）", part)
			}
			if lo > hi {
				// 反向区间过去会被静默交换成 lo-hi，扫出来的端口和用户写的完全不是一回事
				return fmt.Errorf("端口区间左右颠倒: %q（应为 %d-%d）", part, hi, lo)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return fmt.Errorf("端口非法: %q（应为数字或 a-b 区间）", part)
		}
		if p < 1 || p > 65535 {
			return fmt.Errorf("端口 %d 越界（合法范围 1-65535）", p)
		}
	}
	return nil
}

func (c *Config) normalize() error {
	// 模式判定：-m 优先，其次 -satt，最后默认信息收集
	switch {
	case c.Module != "":
		c.Mode = ModeSingle
	case c.AttackScan:
		c.Mode = ModeAttack
	default:
		c.Mode = ModeInfo
	}

	if c.PortThreads < 1 {
		c.PortThreads = 1
	}
	if c.BruteThreads < 1 {
		c.BruteThreads = 1
	}
	if c.WebThreads < 1 {
		c.WebThreads = 1
	}
	if len(c.Passwords) == 0 && len(c.PassFiles) == 0 {
		c.Passwords = DefaultPasswords
	}
	if c.Retries < 0 {
		c.Retries = 0
	}
	if c.Timeout <= 0 {
		c.Timeout = 2 * time.Second
	}
	if c.WebTimeout <= 0 {
		c.WebTimeout = 3 * time.Second
	}
	if c.LogLevel < 0 {
		c.LogLevel = 0
	}
	if c.LogLevel > 5 {
		c.LogLevel = 5
	}
	if c.PocThreads < 1 {
		c.PocThreads = 1
	}
	if c.PocThreads > 64 {
		c.PocThreads = 64
	}
	if c.PocMax < 0 {
		c.PocMax = 0
	}
	switch strings.ToLower(strings.TrimSpace(c.LinkProfile)) {
	case "", "auto":
		c.LinkProfile = "auto"
	case "lan", "metro", "wan":
		c.LinkProfile = strings.ToLower(strings.TrimSpace(c.LinkProfile))
	default:
		return fmt.Errorf("未知链路档位 %q（可用 auto|lan|metro|wan）", c.LinkProfile)
	}
	if c.FPAssets < 0 {
		c.FPAssets = 0
	}
	if c.FPAssets > 50 {
		c.FPAssets = 50
	}
	if c.OOBWait < 0 {
		c.OOBWait = 0
	}
	if c.OOBWait > 60*time.Second {
		c.OOBWait = 60 * time.Second
	}
	// 自动反连：-satt / -m poc 这类会用到盲打模板的模式，默认就把本地 mock 收集器起起来。
	//
	// 为什么要默认开：语料里 89 条模板靠反连判定（SSRF、盲 RCE、Log4j2/JNDI、XXE 外带…），
	// 收集器没起来时它们会在加载期被整批跳过——用户看到的是"工具有反连能力，但跑 -satt
	// 从来没生效过"。默认开、显式关（-oob-auto=false）比默认关、要用户猜要靠谱。
	if c.OOBAuto && c.OOBServer == "" && c.OOBListen == "" && c.wantsPoc() {
		c.OOBListen = DefaultOOBListenAddr
		c.OOBListenAuto = true
		// 这里**不**推导 OOBServer：监听可能是通配地址，真正能拨的那一栏要等
		// 引擎按目标探测出本机出口 IP 才知道（见 engine.initOOB）。
	}
	if c.OOBServer == "" && c.OOBListen != "" && !c.OOBListenAuto {
		// 用户显式起了 mock 反连服务，默认就打自己。
		// 监听在通配地址（0.0.0.0 / ::）时改成回环地址：客户端要"拨"这个地址，
		// 而 0.0.0.0 作为目的地址在不同平台上行为不一致（Linux 走回环、
		// 部分环境直接失败），用 127.0.0.1 是唯一确定的写法。
		c.OOBServer = "http://" + loopbackForListen(c.OOBListen)
	}
	if c.OOBServer != "" && !strings.Contains(c.OOBServer, "://") {
		c.OOBServer = "http://" + c.OOBServer
	}
	if c.Socks5 != "" && !strings.Contains(c.Socks5, "://") {
		c.Socks5 = "socks5://" + c.Socks5
	}
	if c.WebAddr == "" {
		c.WebAddr = "127.0.0.1:8899"
	}
	if c.DBPath == "" {
		c.DBPath = "lscan.db"
	}
	if c.FlushEvery < 0 {
		c.FlushEvery = 0
	}
	if c.MaxRedirect < 0 {
		c.MaxRedirect = 0
	}
	c.Iface = strings.TrimSpace(c.Iface)
	c.UserAgent = strings.TrimSpace(c.UserAgent)
	c.Cookie = strings.TrimSpace(c.Cookie)
	c.Domain = strings.TrimSpace(c.Domain)
	c.SSHKeyPath = strings.TrimSpace(c.SSHKeyPath)
	if (c.Host == "" && c.HostFile == "" && c.URL == "" && c.URLFile == "") && !c.ShowModule && !c.Web && !c.ShowVersion {
		return ErrNoTarget
	}
	return nil
}

// loopbackForListen 把监听地址里的通配主机换成本机回环地址，端口保持原样。
func loopbackForListen(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// 没有端口的写法（或 IPv6 字面量没加括号）原样返回，交给拨号层报错
		return addr
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]", "[::0]":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// HasTargets 是否包含主机目标（不含纯 URL）
func (c *Config) HasTargets() bool {
	return c.Host != "" || c.HostFile != ""
}

// UsageText 帮助文本
func UsageText() string {
	return `Lscan - 内网快速打点扫描器（插件化）

常用示例:
    Lscan -h 192.168.1.0/24                        信息收集（存活/端口/指纹）
    Lscan -h 192.168.1.0/24 -satt                  信息收集 + 口令/漏洞探测
    Lscan -h 192.168.1.0/24 -m ssh,redis           只跑指定插件
    Lscan -h 192.168.1.0/24 -satt -nm ssh -t 16    排除插件、调整爆破并发
    Lscan -hf hosts.txt -p 1-65535 -json r.jsonl   从文件读目标，输出 JSONL
    Lscan -modules                                 列出全部插件

参数:
    -h, -host string   扫描目标：192.168.1.1 | 192.168.1.1-255 | 192.168.1.0/24 | a.com
                       写 host:port 时扫「默认端口表 + 该端口」；只想扫一个端口请用 -p
    -hf string         目标文件（每行一个 IP/CIDR/host:port；写成 host:port 的行
                       只扫该主机的这个端口，其余主机仍扫 -p/默认端口表）
    -p string          端口：22 | 1-65535 | 22,80,3306
    -pf string         端口文件
    -eh string         排除主机：10.0.0.1,10.0.1.0/24,10.0.2.1-100
    -ehf string        排除主机文件（每行一个，支持 # 注释）
    -ep string         排除端口：22,8000-8010
    -u / -uf           直接给 URL 列表 / URL 文件（跳过主机探测）
                       带路径的 URL（如 http://h/app/index.php）会把 /app/ 作为
                       PoC 的基路径；同 origin 的不同路径是不同目标
    -m string          只运行指定插件，逗号分隔
    -nm string         排除插件，逗号分隔
    -ifms              信息收集模式（默认）
    -satt              扫描探测模式（全量插件）
    -modules           列出已注册插件
    -apon              全端口扫描（与 -p/-pf 互斥）
    -np                跳过存活探测

  阶段开关（只做一半的扫描）:
    -ao                仅存活探测（摸底用，不扫端口不跑插件）
    -nobr              禁用全部口令类插件（只做信息收集与未授权/漏洞检测）
    -ntp               存活探测禁用 TCP 补充探测（只信 ICMP）
    -nsp               禁用子网预筛（默认对 >1024 个目标按 /24 抽样跳过空段）

  性能:
    -tps int           端口扫描并发（默认 1000）
    -t int             单目标口令爆破并发（默认 8）
    -wt int            web 并发（默认 200）
    -time duration     TCP 超时（默认 2s，支持 3 / 3s / 500ms）
    -wto duration      web 超时（默认 3s）
    -retry int         超时端口重试次数（默认 1）
    -rate int          全局每秒请求上限（0 不限）
    -gt duration       全局超时（默认 0 不限；到点中止扫描并写完已有报告）
    -no-adaptive       关闭按主机 RTT 折算的自适应超时
    -link-profile str  链路档位 auto|lan|metro|wan（默认 auto，决定全端口预算）
    -resume string     断点文件：存在则跳过已完成主机续扫，运行中持续写进度
                       （签名覆盖「主机集合 + 端口集合 + 目标顺序」，改了任一项就要换文件；
                         文件里含完整内网目标集，泄漏等同于资产清单）
    -states            逐条上报 closed/filtered 端口判定（默认只给汇总；打开即 Info 可见）

  凭据:
    -user/-userf       用户名 / 用户名字典
    -pwd/-pwdf         密码 / 密码字典
    -upf string        用户:密码对文件（每行 user:pass）。给了它就不再跑笛卡尔积
    -hashf string      NTLM hash 文件（SMB/WMI pass-the-hash，每行 32 位 hex）
    -hash string       单个 NTLM hash（也接受 LM:NT 形式，自动取 NT 段）
    -sshkey string     SSH 私钥文件路径（启动时解析，非法/加密私钥直接报错）
    -domain string     域（SMB/LDAP 认证使用）
    （密码字典里写 {user}123 会按每个账号派生成 <user>123 的变体）

  输出:
    -o string          文本报告（默认 outcome.txt，每次运行覆盖）
    -json string       JSONL 结果文件（Result 原样编码）
    -ndjson            命中以扁平 NDJSON 打到 stdout（供 agent / jq 消费）
    -flush int         每多少条结果 flush 落盘（默认 1 = 每条，0 = 只在结束时）
    -logl int          日志等级 0-5（默认 3；ERROR 不受等级限制，始终输出）
    -q                 静默：只输出命中（ERROR 仍会输出）
    -no-color          关闭颜色
    -socks5 string     socks5 代理
    -proxy string      http 代理
    -iface string      绑定本地出口 IP（多网卡/多 VPN 场景；非本机地址直接报错）
    -ua string         自定义 User-Agent
    -cookie string     全局 Cookie（带认证的 PoC / 指纹抓取需要）
    -max-redirect int  HTTP 最大重定向次数（默认 10；0 = 不跟随）
    -sc string         MS17-010 shellcode
    -nosp              关闭服务 banner 指纹（非标准端口的服务识别）
    -fprules string    外部 Web 技术指纹规则（wappalyzer YAML，替换内置库）
    -nofp              关闭内置 Web 技术指纹库（默认启用，约 1.6 万条规则）
    -fpassets int      抓取几个同源 JS/CSS 做内容指纹（默认 10，0 关闭）

  Redis 利用链（默认只检测未授权，给了下面任一参数才动手）:
    -redis-file string         本地公钥文件（写入目标 ~/.ssh/authorized_keys）
    -redis-shell string        写 webshell 的绝对路径
    -redis-write-path string   任意文件写入的目标路径
    -redis-write-content str   写入内容
    -redis-write-file string   从本地文件读内容写入
    -noredis                   只检测未授权，不做任何写入

  OOB 反连（盲打验证，离线可用）:
    -oob-auto          扫描探测模式（-satt / -m poc）下自动起本地收集器（默认开）
    -oob-listen string 本进程起 mock 反连服务，如 0.0.0.0:9999
    -oob-server string 反连平台地址，如 http://10.0.0.5:9999
    -oob-advertise string  自动模式写进模板的反连主机（空 = 按目标探测本机出口 IP）
    -oob-wait duration 命中等待时间（默认 3s）
    -oob-dns-suffix str 反连域名后缀（如 oob.example.com）
    -vuln-budget duration 单目标漏洞类插件执行预算（默认 10m）

  PoC 漏洞模板（xray v2 兼容，自动识别 nuclei / afrog 格式）:
    -poc string        PoC 文件或目录（独占，优先于 -pocdir）
    -pocdir string     模板目录（默认 ./pocs）
    -pocsev string     只跑指定级别：critical,high,medium,low,info
    -poctag string     只跑带指定标签的模板，逗号分隔
    -pockw string      关键字过滤（匹配 id/name/tags）
    -pocmax int        最多加载多少条模板（0 不限）
    -poct int          单目标内 PoC 并发（默认 8）
    -poc-cache         同目标内对相同 GET 请求做短 TTL 复用（默认关）

  报告:
    -html string       生成自包含 HTML 报告
    -json-summary string  生成汇总 JSON 报告
    -sarif string      生成 SARIF 2.1.0 报告（CI / 代码扫描平台可直接读）
    -assets string     生成资产清单 CSV（host,port,service,title,tech,url）

  本地台账 / Web 控制台:
    -db string         台账 SQLite 文件（默认 lscan.db）
    -no-save-db        测试扫描：命中不写台账
    -web               启动 Web 控制台（浏览器里建任务、看进度、管台账）
    -web-addr string   控制台监听地址（默认 127.0.0.1:8899）
    -web-pass string   控制台访问密码（空 = 随机生成，启动时打印）

  其它:
    -plugdir string    外部工具插件目录（默认 ./plugins；放 nuclei/curl 之类清单）
    -version           打印版本号并退出
`
}
