package webtech

import (
	_ "embed"
	"fmt"
	"sync"
	"time"
)

// 内置 Web 技术指纹库。
//
// 为什么现在要内嵌（老版本刻意不内嵌）：
//   - 老版本的理由是「内网更需要用自己的规则库」，于是做成 -fprules 外部加载、
//     默认不带任何规则。代价是开箱即用性归零：不额外准备一份规则文件，
//     webtitle 只认得 241 条手写特征，SPA / 现代中间件基本识别不出来；
//   - 一条命令丢进隔离网的扫描器，最需要的是「什么都不配也能认出 nginx/ThinkPHP/
//     宝塔/若依」。规则库 2.7 MB，压进二进制 +2.7 MB，换掉一个能力缺口，很划算；
//   - 外部加载没有被取消：-fprules 依旧可用，语义变成「替换内置库」，
//     想只跑自己的规则（比如只留内网自研系统的特征）时仍然成立。
//
// 两个来源合并的原则：afrog 手工整理的 rules.yaml 优先，wappalyzer 的大目录兜底。
// 实测 rules.yaml 10,529 条、wappalyzer.json 5,965 条，合并去重后约 1.64 万条。
//
//go:embed data/afrog-rules.yaml
var builtinRulesYAML []byte

//go:embed data/wappalyzer.json
var builtinWappalyzerJSON []byte

// BuiltinSource 内置库的数据来源说明（写进日志，便于核对版本）
const BuiltinSource = "afrog rules.yaml + wappalyzer.json"

var (
	builtinOnce sync.Once
	builtinDB   *DB
	builtinErr  error
	builtinCost time.Duration
)

// Builtin 返回内置规则库。首次调用解析并编译全部正则（约 100~300 ms），
// 之后所有调用复用同一份只读数据，可以并发使用。
func Builtin() (*DB, error) {
	builtinOnce.Do(func() {
		start := time.Now()
		builtinDB, builtinErr = Merge(builtinRulesYAML, builtinWappalyzerJSON)
		builtinCost = time.Since(start)
	})
	if builtinErr != nil {
		return nil, fmt.Errorf("内置 Web 指纹库不可用: %w", builtinErr)
	}
	return builtinDB, nil
}

// BuiltinInfo 返回内置库的规则数与首次加载耗时（未加载过会触发加载）。
func BuiltinInfo() (rules int, load time.Duration, err error) {
	db, err := Builtin()
	if err != nil {
		return 0, builtinCost, err
	}
	return len(db.Rules), builtinCost, nil
}

// Stats 返回规则库的规模统计，供 -modules / 日志展示。
func (db *DB) Stats() (rules int, sources map[string]int) {
	if db == nil {
		return 0, nil
	}
	out := make(map[string]int, len(db.source))
	for k, v := range db.source {
		out[k] = v
	}
	return len(db.Rules), out
}
