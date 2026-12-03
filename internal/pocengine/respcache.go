package pocengine

import (
	"sync"
	"time"

	"Lscan/internal/netx"
)

// respCache 同一目标内的短 TTL 响应缓存（-poc-cache）。
//
// 为什么需要：内置语料 1,697 条模板里，静态 GET 请求有 1,090 个，其中 267 个
// 落在重复路径上（`GET /` 55 次、`/solr/admin/cores` 6 次、`/jmx-console/` 6 次…），
// 同一目标上完全相同的 GET 会被不同模板重复打一遍。开这个开关后，5 秒内的
// 相同请求直接复用上一次的响应，单目标能省下约 170 次请求。
//
// 为什么默认关：缓存会改变模板语义（依赖服务端副作用的模板、以及需要“多次请求
// 看差异”的检测都会受影响），所以要显式打开。
//
// 只缓存 GET（无 body）请求；key 含方法、完整 URL 与请求头，避免把带不同 Cookie /
// Host 覆盖的请求混在一起。
const defaultRespCacheTTL = 5 * time.Second

type respCacheEntry struct {
	expires time.Time
	resp    *netx.RichResponse
}

type respCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	items map[string]respCacheEntry
	max   int
}

func newRespCache(ttl time.Duration) *respCache {
	if ttl <= 0 {
		ttl = defaultRespCacheTTL
	}
	return &respCache{ttl: ttl, items: make(map[string]respCacheEntry, 256), max: 2048}
}

func (c *respCache) get(key string) (*netx.RichResponse, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.items[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(ent.expires) {
		delete(c.items, key)
		return nil, false
	}
	return ent.resp, true
}

func (c *respCache) put(key string, resp *netx.RichResponse) {
	if c == nil || resp == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= c.max {
		// 简单粗暴的清理：过期项 + 任意一条，避免大目标把内存顶穿
		now := time.Now()
		for k, v := range c.items {
			if now.After(v.expires) {
				delete(c.items, k)
			}
		}
		if len(c.items) >= c.max {
			for k := range c.items {
				delete(c.items, k)
				break
			}
		}
	}
	c.items[key] = respCacheEntry{expires: time.Now().Add(c.ttl), resp: resp}
}

// cloneResp 返回响应副本：调用方只读，但证据快照会改动 RequestRaw 等字段，
// 共享同一个结构体容易串味。
func cloneResp(in *netx.RichResponse) *netx.RichResponse {
	if in == nil {
		return nil
	}
	out := *in
	out.Body = append([]byte(nil), in.Body...)
	return &out
}
