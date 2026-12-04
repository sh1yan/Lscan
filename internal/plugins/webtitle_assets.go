package plugins

import (
	"net/url"
	"regexp"
	"strings"
	"sync"

	"Lscan/internal/netx"
	"Lscan/internal/plugin"
	"Lscan/pkg/webtech"
)

// 同源静态资源指纹（-fpassets）
//
// 为什么需要它：wappalyzer 生态里约 1/4 的规则看的是 <script src> 里的路径/版本号
// （/static/js/jquery-3.7.1.min.js）或脚本正文里的特征串（webpack chunk、Vue 全局变量、
// 组件库名）。SPA 站点的首页 HTML 往往只有一个 <div id="app">，不抓资源的话
// 「识别不出 React/Vue/Element Plus」是必然结果，而不是规则库不够大。
//
// 边界控制（内网扫描不能因为指纹把站点打挂）：
//   - 只抓同源（host 相同）资源，不碰第三方 CDN；
//   - 数量由 -fpassets 控制（默认 10，0 关闭），并发 4；
//   - 单个资源读 256 KB 封顶，JS 正文合计 1 MB、CSS 合计 512 KB 封顶；
//   - 任何一个资源失败都静默跳过，不影响主流程。
const (
	assetMaxBytes   = 256 << 10
	assetJSCap      = 1 << 20
	assetCSSCap     = 512 << 10
	assetFetchLimit = 4 // 并发
)

var (
	scriptSrcRe = regexp.MustCompile(`(?is)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	linkTagRe   = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	linkHrefRe  = regexp.MustCompile(`(?is)href\s*=\s*["']([^"']+)["']`)
	linkCssRe   = regexp.MustCompile(`(?is)rel\s*=\s*["'][^"']*stylesheet`)
)

// assetSet 抓取结果：三份素材 + 统计（统计只进 debug 日志）
type assetSet struct {
	src     string // 脚本地址，一行一个
	js      string // 脚本正文
	css     string // 样式表正文
	want    int
	fetched int
	bytes   int
}

// techDB 选择本次使用的技术指纹库：
//   - -fprules 指定外部库 → 用它（替换内置库，语义与老版本一致）；
//   - 否则默认内置库；
//   - -nofp → 不用任何技术指纹库（省 CPU）。
func techDB(c *plugin.Context) *webtech.DB {
	if path := strings.TrimSpace(c.Cfg.FingerprintRules); path != "" {
		db, err := webtech.LoadCached(path)
		if err != nil {
			// 用户显式指定了规则库却加载失败：不能只在 Debug 里留一句，
			// 否则技术指纹整段失效、页面上只是"tech 字段没了"，很难归因。
			c.Miss("外部技术指纹库加载失败 %s: %v", path, err)
			c.Log.Warning("外部技术指纹库加载失败 %s: %v（本次不做技术指纹）", path, err)
			return nil
		}
		// 解析成功但一条规则都没有（例如内容是 `[]`）：同样是"技术指纹静默消失"，
		// 而且不会有任何报错。这里补一条告警，和加载失败保持一致的可见性。
		if db == nil || len(db.Rules) == 0 {
			c.Log.Warning("外部技术指纹库 %s 里没有任何规则（本次不做技术指纹）", path)
			return nil
		}
		return db
	}
	if c.Cfg.NoBuiltinFP {
		return nil
	}
	db, err := webtech.Builtin()
	if err != nil {
		c.Miss("内置技术指纹库不可用: %v", err)
		return nil
	}
	return db
}

// collectAssets 从首页 HTML 里挑同源 JS/CSS 抓回来当指纹素材。
// body 为空、-fpassets 0、或首页没有任何资源引用时返回零值。
func collectAssets(c *plugin.Context, baseURL string, body []byte, want int) assetSet {
	out := assetSet{want: want}
	if want <= 0 || len(body) == 0 {
		return out
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Host == "" {
		return out
	}

	// 脚本优先：用 scriptSrc 判定的规则数量是 CSS 的几十倍
	var targets []assetRef
	seen := map[string]struct{}{}
	addRef := func(raw, kind string) {
		u, ok := resolveSameOrigin(base, raw)
		if !ok {
			return
		}
		if _, dup := seen[u]; dup {
			return
		}
		seen[u] = struct{}{}
		targets = append(targets, assetRef{url: u, kind: kind})
	}
	for _, m := range scriptSrcRe.FindAllSubmatch(body, -1) {
		addRef(string(m[1]), "js")
		if len(targets) >= want {
			break
		}
	}
	if len(targets) < want {
		for _, tag := range linkTagRe.FindAll(body, -1) {
			if !linkCssRe.Match(tag) {
				continue
			}
			if m := linkHrefRe.FindSubmatch(tag); len(m) == 2 {
				addRef(string(m[1]), "css")
			}
			if len(targets) >= want {
				break
			}
		}
	}
	if len(targets) == 0 {
		return out
	}

	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		sem   = make(chan struct{}, assetFetchLimit)
		srcs  []string
		jsBuf strings.Builder
		csses strings.Builder
	)
	for _, t := range targets {
		srcs = append(srcs, t.url)
		wg.Add(1)
		go func(t assetRef) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-c.Ctx.Done():
				return
			}
			resp, err := c.HTTP.Get(c.Ctx, t.url, netx.FetchOptions{Timeout: c.Cfg.WebTimeout})
			if err != nil || resp == nil || resp.Code >= 400 || len(resp.Body) == 0 {
				return
			}
			data := resp.Body
			if len(data) > assetMaxBytes {
				data = data[:assetMaxBytes]
			}
			mu.Lock()
			defer mu.Unlock()
			if t.kind == "css" {
				if csses.Len() < assetCSSCap {
					csses.Write(data)
					csses.WriteByte('\n')
				}
			} else if jsBuf.Len() < assetJSCap {
				jsBuf.Write(data)
				jsBuf.WriteByte('\n')
			}
			out.fetched++
			out.bytes += len(data)
		}(t)
	}
	wg.Wait()
	out.src = strings.Join(srcs, "\n")
	out.js = jsBuf.String()
	out.css = csses.String()
	return out
}

type assetRef struct {
	url  string
	kind string // js / css
}

// resolveSameOrigin 把 HTML 里的相对地址解析成绝对地址，非 http(s) 或跨源返回 false。
func resolveSameOrigin(base *url.URL, raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "javascript:") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	resolved := base.ResolveReference(u)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return "", false
	}
	if !strings.EqualFold(resolved.Host, base.Host) {
		return "", false // 跨源不抓：既降噪也不越界
	}
	return resolved.String(), true
}
