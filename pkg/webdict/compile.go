package webdict

import (
	"regexp"
	"sync"
)

// 指纹规则缓存。
//
// 老版本对每条规则、每次响应都调用 regexp.MatchString，等于每条响应要重新编译
// 300+ 个正则（单次 HTTP 指纹识别 CPU 里几乎全在这里）。这里按规则串缓存编译结果，
// 首次调用后后续都是纯匹配。
var ruleCache sync.Map // string -> *regexp.Regexp

// compiled 返回缓存的正则
func compiled(rule string) *regexp.Regexp {
	if v, ok := ruleCache.Load(rule); ok {
		return v.(*regexp.Regexp)
	}
	re, err := regexp.Compile(rule)
	if err != nil {
		// 编译失败缓存 nil 化的空正则，避免反复重试
		re = regexp.MustCompile(`$.^`)
	}
	ruleCache.Store(rule, re)
	return re
}

// Precompile 预热全部规则（可选，启动时调用一次可让首包更快）
func Precompile() {
	for _, r := range RuleDatas {
		compiled(r.Rule)
	}
}
