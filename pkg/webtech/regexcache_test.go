package webtech

import (
	"fmt"
	"regexp"
	"testing"
)

func TestRuleRegexCacheReuse(t *testing.T) {
	const pat = `(?i)nginx/(?<version>[\d.]+)`
	a := ruleRegexCache.get(pat)
	if a == nil {
		t.Fatal("合法正则编译失败")
	}
	if b := ruleRegexCache.get(pat); a != b {
		t.Fatal("同一 pattern 没有命中缓存（返回了不同的 *regexp.Regexp）")
	}
	// 缓存命中不能影响匹配语义
	if got := a.FindStringSubmatch("Server: nginx/1.24.0"); len(got) == 0 || got[1] != "1.24.0" {
		t.Fatalf("匹配结果异常: %v", got)
	}
}

func TestRuleRegexCacheInvalidPattern(t *testing.T) {
	const bad = `(?P<`
	if re := ruleRegexCache.get(bad); re != nil {
		t.Fatal("非法正则应返回 nil")
	}
	// 再取一次仍然是 nil，且不 panic（失败结果也被缓存）
	if re := ruleRegexCache.get(bad); re != nil {
		t.Fatal("非法正则第二次仍应为 nil")
	}
}

// TestRuleRegexCacheCap 缓存必须有上界，且淘汰按环形推进。
func TestRuleRegexCacheCap(t *testing.T) {
	c := &ruleRegexCacheT{m: make(map[string]*regexp.Regexp, 8)}
	for i := 0; i < maxRuleRegexCache+64; i++ {
		c.get(fmt.Sprintf("x%d", i))
	}
	if n := c.len(); n != maxRuleRegexCache {
		t.Fatalf("缓存条数 %d，期望 %d", n, maxRuleRegexCache)
	}
	if len(c.keys) != maxRuleRegexCache {
		t.Fatalf("淘汰队列长度 %d，期望 %d", len(c.keys), maxRuleRegexCache)
	}
	// 最早写入的 64 条应已被淘汰
	for i := 0; i < 64; i++ {
		if _, ok := c.m[fmt.Sprintf("x%d", i)]; ok {
			t.Fatalf("x%d 应被淘汰", i)
		}
	}
}
