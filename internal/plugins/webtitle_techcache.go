package plugins

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"Lscan/pkg/webtech"
)

// Web 技术指纹的结果缓存。
//
// 一次 `-u host/a.html,host/b.html` 扫描里，同一个站点的不同页面往往返回同一套
// HTML 外壳（SPA 尤其明显），每条 URL 都跑一遍 1.6 万条规则是纯重复劳动：
// 20 KB 页面约 37 ms，几十个 URL 就是秒级浪费。
//
// key 取「origin + 素材摘要」，**刻意不带 URL 路径**：
//   - 命中率来自"同一套页面壳被不同路径复用"；
//   - 代价是 91 条 `source: url` 的匹配式（占 21,318 个匹配式的 0.4%）在缓存命中时
//     以首次计算为准——对同一 origin 的技术栈判断没有实际影响。
//
// 素材摘要包含 header / title / body / favicon 哈希 / 同源资源正文，任一变化都会
// 重新匹配，不会把不同页面的结果串在一起。
const (
	techCacheTTL = 10 * time.Minute
	techCacheMax = 512
)

type techCacheEntry struct {
	at   time.Time
	tech []webtech.Technology
}

type techCacheT struct {
	mu    sync.Mutex
	items map[string]techCacheEntry
	order []string
}

var techCache = &techCacheT{items: make(map[string]techCacheEntry, 64)}

func (c *techCacheT) get(key string) ([]webtech.Technology, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.items[key]
	if !ok {
		return nil, false
	}
	if time.Since(ent.at) > techCacheTTL {
		delete(c.items, key)
		return nil, false
	}
	return ent.tech, true
}

func (c *techCacheT) put(key string, tech []webtech.Technology) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.items[key]; !exists {
		if len(c.order) >= techCacheMax {
			delete(c.items, c.order[0])
			c.order = c.order[1:]
		}
		c.order = append(c.order, key)
	}
	c.items[key] = techCacheEntry{at: time.Now(), tech: tech}
}

// techCacheKey 计算素材摘要（不含 URL 路径）。
func techCacheKey(origin string, m webtech.Material) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\n%d\n", origin, m.FaviconHash)
	_, _ = h.Write([]byte(m.HeaderBlock))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(m.Title))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(m.Body)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(m.ScriptSrc))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(m.Scripts))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(m.CSS))
	// header / cookies / meta 是 map，按 key 排序保证摘要稳定
	writeSortedMap(h, m.Header)
	writeSortedMap(h, m.Cookies)
	writeSortedMap(h, m.Meta)
	return hex.EncodeToString(h.Sum(nil))
}

func writeSortedMap(h interface{ Write([]byte) (int, error) }, m map[string]string) {
	if len(m) == 0 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(strings.ToLower(k)))
		_, _ = h.Write([]byte("="))
		_, _ = h.Write([]byte(m[k]))
	}
}

// matchTechCached 带缓存地跑一次技术指纹匹配。
func matchTechCached(db *webtech.DB, origin string, m webtech.Material) []webtech.Technology {
	key := techCacheKey(origin, m)
	if tech, ok := techCache.get(key); ok {
		return tech
	}
	tech := db.Match(m)
	techCache.put(key, tech)
	return tech
}
