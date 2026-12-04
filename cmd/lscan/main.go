// Lscan 入口。
//
// 只做四件事：解析参数 → 打开台账 → 构造引擎 → 跑（或起控制台）。
// 业务全在 internal/ 下，插件在 internal/plugins。
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"Lscan/internal/assetmeta"
	"Lscan/internal/config"
	"Lscan/internal/console"
	"Lscan/internal/engine"
	"Lscan/internal/ledger"
	"Lscan/internal/logging"
	"Lscan/internal/plugin"
	"Lscan/internal/target"
	"Lscan/internal/version"
	"Lscan/pkg/portdb"
	"Lscan/pkg/webtech"

	// 注册内置插件（插件通过 init() 自行注册到 registry）
	_ "Lscan/internal/plugins"
)

// 版本号统一在 internal/version 维护

// bannerLines 是启动横幅的本体：5 行 "LSCAN" + 一行副标题。
//
// 字体是 figlet "standard" 风格的手写版。历史版本这里画成了 "LSCHAN"
// （L/S/C/H/A/N 六个字形），读起来像 lsshan——ASCII art 也要校对，
// 工具名都被画错了，第一印象直接崩。
//
// 用 []string + 双引号而不是反引号原样串：N 的字形里有反引号（`| . ` |`），
// 塞进 Go 的 raw string 会把字符串提前截断，旧代码靠 `+ "`" +` 拼进去，
// 维护起来是个坑。
var bannerLines = []string{
	" _       ____     ___      _       _   _ ",
	"| |     / ___|   / __|    / \\     | \\ | |",
	"| |     \\___ \\  | |      / _ \\    |  \\| |",
	"| |__    ___) | | |___  / ___ \\   | . ` |",
	"|____   |____/   \\___|  /_/   \\_\\ |_| \\_|",
	"",
	"  内网快速打点扫描器  v" + version.Version,
}

// banner 返回带前后空行的横幅文本（日志与直接输出共用）。
func banner() string {
	return "\n" + strings.Join(bannerLines, "\n") + "\n"
}

func main() {
	os.Exit(run())
}

// writeUsageError 参数错误的唯一出口：一行错误 + **恰一份**用法。
//
// 用法只打印一次是硬约束，不是风格问题：flag 包在解析失败时会自己打一遍错误
// 并调用一次 Usage（config.newFlagSet 已把它的输出丢弃），这里再打就是 248 行
// ——同一段错误出现两次、124 行用法出现两遍。抽成函数是为了能用测试锁住。
func writeUsageError(w io.Writer, err error) {
	fmt.Fprintf(w, "参数错误: %s\n", err)
	io.WriteString(w, config.UsageText())
}

// exitCodeFor 把引擎的返回值翻译成退出码。
//
// 0 = 正常扫完；1 = 扫描异常（断点文件坏、目标解析失败…）；3 = 被中断，
// 结果不完整（-gt 到点、Ctrl-C、控制台停止）。3 与 2（产物没写出来）分开，
// 是为了让脚本能一句话判断"这份结果能不能直接当全量报告用"。
func exitCodeFor(runErr error) int {
	switch {
	case runErr == nil:
		return 0
	case errors.Is(runErr, engine.ErrAborted):
		return 3
	default:
		return 1
	}
}

func run() int {
	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		// -help：flag 包自己的输出已被 config.newFlagSet 关掉，这里打印唯一一份用法。
		if errors.Is(err, config.ErrHelp) {
			os.Stderr.WriteString(config.UsageText())
			return 0
		}
		if errors.Is(err, config.ErrNoTarget) {
			os.Stderr.WriteString(banner())
			os.Stderr.WriteString(config.UsageText())
			// 完全不带参数 = 用户在问“怎么用”，与 -help 一样退出 0；
			// 带了参数却漏目标（如 lscan -p 80）仍按失败退出。
			if len(os.Args) == 1 {
				return 0
			}
			return 1
		}
		writeUsageError(os.Stderr, err)
		return 2
	}

	// -version：只打印版本号，不碰台账、不加载规则
	if cfg.ShowVersion {
		fmt.Fprintf(os.Stdout, "Lscan %s\n", version.Version)
		return 0
	}

	// -web：起控制台，不扫描
	if cfg.Web {
		return runWeb(cfg)
	}

	// -eh 是参数：写错的排除项在开扫前就按"参数错误"退出（rc=2），
	// 而不是打完横幅、进引擎准备阶段才报"扫描异常"（rc=1）。
	// -ehf 的文件内容仍在解析目标时校验，与 -hf/-pf 的非法行保持一致。
	if !cfg.ShowModule {
		if err := target.ValidateExcludeExprs(cfg.ExcludeHosts); err != nil {
			os.Stderr.WriteString("参数错误: " + err.Error() + "\n")
			os.Stderr.WriteString(config.UsageText())
			return 2
		}
	}

	log := logging.New(cfg.LogLevel, cfg.NoColor, cfg.Quiet)
	defer log.Close()
	// -ndjson：stdout 要留给纯 JSON 行（agent / jq 直接消费），
	// 横幅、日志、人类可读的结果行全部改走 stderr。
	if cfg.NDJSON {
		log.SetOutput(os.Stderr)
	}
	// -o 是「文本报告」，由 output.Sink 独占写入（结果行 + 截断旧文件）。
	// 这里不再把 logger 也挂到同一个文件上：两个写者会让每条结果重复两次，
	// 还会把横幅和 INFO 日志混进报告。日志只走 stdout（-ndjson 时走 stderr）。

	log.Raw("%s", banner())

	// 内置 Web 指纹库预加载：把 1.6 万条规则的解析/编译成本（约 0.2s）放到启动阶段，
	// 避免第一个目标承担它；同时把「库里有多少条、从哪来」写进日志，便于核对版本。
	// -nofp 或本次扫描根本用不到 webtitle 时跳过，纯端口扫描不为它付任何代价。
	// -fprules 会替换内置库：此时预加载内置库既没意义，日志里那句"已加载内置"
	// 也会让人误以为走的是内置规则。
	if !cfg.Web && usesWebFingerprint(cfg) {
		if path := strings.TrimSpace(cfg.FingerprintRules); path != "" {
			log.Info("已指定外部 Web 指纹库 %s（替换内置库）", path)
		} else if !cfg.NoBuiltinFP {
			if n, cost, err := webtech.BuiltinInfo(); err != nil {
				log.Warning("内置 Web 指纹库不可用: %v（可用 -fprules 指定外部库）", err)
			} else {
				log.Info("已加载内置 Web 指纹库 %d 条（%s，耗时 %s）", n, webtech.BuiltinSource, cost.Round(time.Millisecond))
			}
		}
	}

	// 台账：默认每次扫描都记账；-no-save-db 时跳过（测试扫描不污染台账）。
	// -modules 只是打印插件清单，不碰台账，避免顺手在仓库里留一个 lscan.db。
	var led *ledger.DB
	if !cfg.ShowModule {
		led = openLedger(cfg, log, true)
		if led != nil {
			defer led.Close()
		}
	}

	eng, err := engine.New(cfg, log)
	if err != nil {
		log.Error("%v", err)
		return 2
	}
	defer eng.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// -gt 全局超时：给整轮扫描一个硬上界。
	//
	// 与 -vuln-budget（单插件预算）是两层不同的保护：那个防"一条模板卡死"，
	// 这个防"整轮扫描没有上界"。1697 条模板 × N 个目标，最坏路径是
	// 每目标 10 分钟，没有 -gt 时唯一能停下它的手段是 Ctrl-C。
	//
	// 到点后 ctx 取消，引擎会正常走 finish()，已产生的报告/台账照样落盘——
	// 这是"掐断"，不是"崩掉"。
	if cfg.GlobalTimeout > 0 {
		var cancelGT context.CancelFunc
		ctx, cancelGT = context.WithTimeout(ctx, cfg.GlobalTimeout)
		defer cancelGT()
		log.Info("已启用全局超时 -gt %s：到点后中止扫描并写完已有报告", cfg.GlobalTimeout)
	}

	// 命令行的每次扫描 = 台账里的一条任务
	var taskID int64
	if led != nil {
		command := "lscan " + strings.Join(os.Args[1:], " ")
		task, terr := led.CreateTask(cliTaskName(cfg), command, cfg.Host, cfg.Mode.String())
		if terr != nil {
			log.Warning("创建台账任务失败: %v", terr)
		} else {
			taskID = task.ID
			_ = led.StartTask(taskID)
			eng.SetResultHook(func(r plugin.Result) {
				if _, _, err := led.Record(taskID, r); err != nil {
					log.Debug("写入台账失败: %v", err)
				}
				// 命中说明端口是开的：顺带补资产的服务名与标题，
				// 与控制台任务保持同一套字段口径。
				if host, port, ok := assetmeta.HostPort(r.Target, r.Port); ok {
					service := assetmeta.Service(r)
					if service == "" {
						service = portdb.PortDefaultProtocol(port)
					}
					if err := led.RecordAsset(taskID, host, port, service, assetmeta.Title(r)); err != nil {
						log.Debug("写入资产失败: %v", err)
					}
				}
			})
			// 端口扫描是资产发现的权威来源：没有插件命中的开放端口也要留档，
			// 否则 CLI 扫完打开控制台，资产页会缺端口。
			eng.SetAssetHook(func(host string, port int) {
				if err := led.RecordAsset(taskID, host, port, portdb.PortDefaultProtocol(port), ""); err != nil {
					log.Debug("写入资产失败: %v", err)
				}
			})
			log.Info("本次扫描记入台账 #%d（%s）", taskID, led.Path())
		}
	}

	runErr := eng.Run(ctx)
	if led != nil && taskID > 0 {
		p := eng.Progress()
		status, errMsg := ledger.TaskDone, ""
		switch {
		// 中止 ≠ 失败：台账记 TaskStopped（"这次没扫完"），不是 TaskFailed（"出错了"）。
		// 顺序也很重要——引擎现在会把中止包成 ErrAborted，若先判 runErr != nil
		// 就会被记成失败，报表里一堆红色告警其实是自己按了 Ctrl-C。
		case errors.Is(runErr, engine.ErrAborted) && errors.Is(ctx.Err(), context.DeadlineExceeded):
			status, errMsg = ledger.TaskStopped, "全局超时 -gt 到点中止"
		case errors.Is(runErr, engine.ErrAborted) || ctx.Err() != nil:
			status, errMsg = ledger.TaskStopped, "收到中断信号"
		case runErr != nil:
			status, errMsg = ledger.TaskFailed, runErr.Error()
		}
		if err := led.FinishTask(taskID, status, errMsg, p.Hosts, p.Alive, p.Ports, p.Findings); err != nil {
			log.Warning("收尾写台账失败: %v", err)
		}
	}

	// 退出码：0 正常 / 1 扫描异常 / 3 被中断（结果不完整）。
	// 早先 -gt 到点与 Ctrl-C 都返回 0，脚本分不出"扫干净了"和"只扫了一半"。
	if code := exitCodeFor(runErr); code != 0 {
		if errors.Is(runErr, engine.ErrAborted) {
			// 中止不是错误：原因已由引擎逐阶段打过，这里只补一句结论。
			log.Warning("扫描被中止：已完成部分已落盘，结果不完整（退出码 %d）", code)
		} else {
			log.Error("扫描异常: %v", runErr)
		}
		return code
	}
	// 扫描本身成功，但显式要求生成的产物没写出来（目录不存在、只读盘……）：
	// 这些错误已经各自打过 ERROR，这里把它反映到退出码上，否则 CI 会以为
	// 报告已生成。退出码与参数错误一致用 2（"这次没按预期产出"）。
	if repErrs := eng.ReportErrors(); len(repErrs) > 0 {
		log.Error("有 %d 个报告产物没有写出来（见上方错误），本次按失败退出", len(repErrs))
		return 2
	}
	// ctx 在引擎收尾之后才取消（中止信号与收尾撞在一起）：引擎已经打了「扫描完成」，
	// 这里仍按"结果不完整"给退出码，别让一次被打断的扫描以 rc=0 收场。
	if ctx.Err() != nil {
		reason := "收到中断信号"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = "全局超时 -gt 到点"
		}
		log.Warning("扫描被中止（%s）：已完成部分已落盘，结果不完整（退出码 3）", reason)
		return 3
	}
	return 0
}

// runWeb 启动本地控制台
func runWeb(cfg *config.Config) int {
	log := logging.New(cfg.LogLevel, cfg.NoColor, false)
	defer log.Close()
	log.Raw("%s", banner())

	led, err := ledger.Open(cfg.DBPath)
	if err != nil {
		log.Error("台账不可用: %v", err)
		log.Info("提示：控制台依赖本地台账，可用 -db 指定路径")
		return 2
	}
	defer led.Close()

	// 上次进程没跑完的任务收尾，避免页面永远显示"运行中"
	if n, err := led.CloseStale("上一个控制台进程退出，任务已终止"); err == nil && n > 0 {
		log.Info("已把 %d 个遗留任务标记为 stopped", n)
	}

	srv, err := console.New(console.Options{
		Ledger:   led,
		Addr:     cfg.WebAddr,
		Log:      log,
		Password: cfg.WebPass,
		PocDir:   cfg.PocDir,
	})
	if err != nil {
		log.Error("%v", err)
		return 2
	}
	defer srv.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx); err != nil {
		log.Error("控制台异常退出: %v", err)
		return 1
	}
	log.Info("控制台已停止")
	return 0
}

// openLedger 打开台账；失败时只告警不中断（台账是增强，不是扫描的前提）。
func openLedger(cfg *config.Config, log *logging.Logger, quietFail bool) *ledger.DB {
	if cfg.NoSaveDB {
		log.Info("已禁用台账（-no-save-db）")
		return nil
	}
	led, err := ledger.Open(cfg.DBPath)
	if err != nil {
		if errors.Is(err, ledger.ErrNoDriver) {
			log.Warning("台账不可用：%v（扫描继续，结果仍写入报告文件）", err)
			return nil
		}
		log.Warning("打开台账失败：%v（扫描继续）", err)
		return nil
	}
	if n, err := led.CloseStale("上一个进程退出，任务已终止"); err == nil && n > 0 {
		log.Debug("清理了 %d 个遗留任务", n)
	}
	return led
}

// usesWebFingerprint 判断本次运行是否会用到 Web 指纹：
// 默认模式（info/attack）一定经过 webtitle；单插件模式下只有 webtitle / poc 需要。
// -modules 也算：它是"这台机器上有什么能力"的自检命令，指纹库条数正是其中一项。
func usesWebFingerprint(cfg *config.Config) bool {
	if cfg.ShowModule {
		// -modules 只是打印插件清单：1.6 万条指纹装配要 0.2s / 150MB，
		// 跟清单内容毫无关系，不值得为它付。
		return false
	}
	if cfg.Mode != config.ModeSingle {
		return true
	}
	for _, m := range strings.Split(strings.ToLower(cfg.Module), ",") {
		switch strings.TrimSpace(m) {
		case "webtitle", "web", "poc":
			return true
		}
	}
	return false
}

// cliTaskName 给命令行任务起名：优先用目标，其次模式
func cliTaskName(cfg *config.Config) string {
	name := strings.TrimSpace(cfg.Host)
	if name == "" {
		name = strings.TrimSpace(cfg.URL)
	}
	if name == "" {
		name = "CLI " + cfg.Mode.String()
	}
	if r := []rune(name); len(r) > 60 {
		name = string(r[:60]) + "…"
	}
	return name
}
