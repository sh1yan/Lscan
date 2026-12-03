package webtech

import (
	"regexp"
	"sync"
)

// maxRuleRegexCache 规则正则的编译缓存上限。
//
// 为什么需要缓存：内置库 16,425 条规则 / 20,539 个正则，装配阶段全部编译要占
// 约 40 MB 活堆；而一次匹配真正命中的候选（AC 预筛之后）通常只有几十条。
// 改成「首次用到才编译 + 环形淘汰」后，装配只做语法校验，内存随实际扫描的
// 规则面增长，并有一个固定上界。
//
// 4096 条正则约 8 MB：足够覆盖一次扫描里会反复用到的规则，又不会把内存
// 重新推回装配期编译的水平。
const maxRuleRegexCache = 4096

// ruleRegexCacheT 以 pattern 为键的正则缓存。
//
// 同一个 pattern 可能在多条规则里出现（合并去重后仍有重复），按 pattern 缓存
// 比按 (规则, 匹配式) 缓存命中率更高。
// 值为 nil 表示该 pattern 编译失败——加载期已经用 regexp.Compile 校验过，
// 正常不会出现，这里只是兜底，避免每次匹配都重试一次注定失败的编译。
type ruleRegexCacheT struct {
	mu   sync.Mutex
	m    map[string]*regexp.Regexp
	keys []string // 淘汰顺序（环形），长度不超过 maxRuleRegexCache
	next int
}

var ruleRegexCache = &ruleRegexCacheT{m: make(map[string]*regexp.Regexp, 512)}

// get 取（必要时编译）pattern 对应的正则；编译失败返回 nil。
func (c *ruleRegexCacheT) get(pattern string) *regexp.Regexp {
	c.mu.Lock()
	defer c.mu.Unlock()
	if re, ok := c.m[pattern]; ok {
		return re
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = nil
	}
	if len(c.keys) < maxRuleRegexCache {
		c.keys = append(c.keys, pattern)
	} else {
		delete(c.m, c.keys[c.next])
		c.keys[c.next] = pattern
		c.next = (c.next + 1) % maxRuleRegexCache
	}
	c.m[pattern] = re
	return re
}

// len 当前缓存条数（含编译失败的占位），供测试与日志使用。
func (c *ruleRegexCacheT) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}
