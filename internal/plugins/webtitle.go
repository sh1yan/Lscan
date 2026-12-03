package plugins

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"Lscan/internal/netx"
	"Lscan/internal/plugin"
	"Lscan/pkg/mmh3"
	"Lscan/pkg/webdict"
	"Lscan/pkg/webtech"
)

// webtitlePlugin Web 标题 + 指纹识别。
//
// 与老版本 webtitle 的差异：
//  1. 老版本用包级 baseinfo/Charsets 存中间态，并发扫多个 web 时结果会串；
//     这里全部走函数内局部变量；
//  2. 老版本 favicon 的 MD5 指纹与 header/body 规则混在一个大循环里反复编译正则，
//     现在指纹规则正则在 webdict 内按规则串缓存，单次识别不再重复编译；
//  3. 老版本 400 重试 https、302 跟进的逻辑保留，但收敛成显式的几步；
//  4. 增加了对 https 的自适应判定，避免对 8443/9443 之类端口误判协议；
//  5. 技术指纹默认用内嵌的 1.6 万条规则库（-fprules 可替换、-nofp 可关闭），
//     并按 -fpassets 抓同源 JS/CSS 做内容指纹——SPA 时代，只看首页 HTML
//     会漏掉一大半技术栈。
type webtitlePlugin struct{}

// Meta 插件元信息
func (webtitlePlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:        "webtitle",
		Aliases:     []string{"web"},
		Kind:        plugin.KindDiscovery,
		Description: "Web 标题 / 状态码 / 指纹识别（含 favicon mmh3）",
		// 不声明固定端口：所有没有专属插件的开放端口都会被当作 web 来识别
		DefaultInfo:   true,
		DefaultAttack: true,
		RequiresPort:  false,
		Tags:          []string{"web", "fingerprint"},
	}
}

// Run 执行识别
func (webtitlePlugin) Run(c *plugin.Context) error {
	rawURL := c.Target.URL
	if rawURL == "" {
		scheme := "http"
		if c.Target.Port != 0 {
			scheme = c.Dialer.GuessScheme(c.Target.Host, c.Target.Port, c.Timeout())
		}
		rawURL = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(c.Target.Host, fmt.Sprint(c.Target.Port)))
	} else if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}

	origin := rawURL
	res, err := c.HTTP.Get(c.Ctx, rawURL, netx.FetchOptions{NoRedirect: true, Timeout: c.Cfg.WebTimeout})
	if err != nil {
		// http 失败且当前是 http，尝试升级 https
		if strings.HasPrefix(rawURL, "http://") {
			alt := strings.Replace(rawURL, "http://", "https://", 1)
			if r2, err2 := c.HTTP.Get(c.Ctx, alt, netx.FetchOptions{NoRedirect: true, Timeout: c.Cfg.WebTimeout}); err2 == nil {
				rawURL, res = alt, r2
			}
		}
		if res == nil {
			return err
		}
	}

	// 跟随一次跳转
	finalURL := rawURL
	if res.Code >= 300 && res.Code < 400 {
		if loc := res.Header.Get("Location"); loc != "" {
			if u, err := url.Parse(loc); err == nil {
				next := u.String()
				if !u.IsAbs() {
					base, _ := url.Parse(rawURL)
					next = base.ResolveReference(u).String()
				}
				if r2, err2 := c.HTTP.Get(c.Ctx, next, netx.FetchOptions{Timeout: c.Cfg.WebTimeout}); err2 == nil {
					res = r2
					finalURL = next
				}
			}
		}
	}
	// 400 且是 http：部分服务只在 https 上正常响应
	if res.Code == 400 && strings.HasPrefix(finalURL, "http://") {
		alt := strings.Replace(finalURL, "http://", "https://", 1)
		if r2, err2 := c.HTTP.Get(c.Ctx, alt, netx.FetchOptions{Timeout: c.Cfg.WebTimeout}); err2 == nil && r2.Code != 400 {
			res, finalURL = r2, alt
		}
	}

	title := netx.PageTitle(res.Body, res.Header)
	checkData := []webdict.CheckDatas{
		{Body: res.Body, Headers: res.HeaderText()},
	}

	// favicon 指纹（失败不影响主流程）。同一 origin 只抓一次：
	// `-u host/a.html,host/b.html` 这种多 URL 场景下，每个 URL 都去拉一次 favicon
	// 是纯浪费（同一套站点图标不会因为路径不同而变化）。
	faviconHash, hasFavicon, favBody, favHeader := fetchFavicon(c, finalURL)
	if hasFavicon {
		checkData = append(checkData, webdict.CheckDatas{Body: favBody, Headers: favHeader})
	}

	fingerprints := webdict.WebAppTypeCheck(checkData)

	data := map[string]any{
		"url":   finalURL,
		"code":  res.Code,
		"len":   res.Length(),
		"title": title,
	}
	if len(fingerprints) > 0 {
		data["banner"] = strings.Join(fingerprints, ",")
	}
	if server := res.Header.Get("Server"); server != "" {
		data["server"] = server
	}
	if hasFavicon {
		data["favicon"] = faviconHash
	}

	// 技术栈指纹：内置库（默认）/ 外部库（-fprules 替换）/ -nofp 关闭
	if db := techDB(c); db != nil {
		assets := collectAssets(c, finalURL, res.Body, c.Cfg.FPAssets)
		techs := matchTechCached(db, faviconOrigin(finalURL), webtech.Material{
			Header:      lowerHeader(res.Header),
			HeaderBlock: res.HeaderText(),
			Body:        res.Body,
			Title:       title,
			Cookies:     cookieMap(res.Header),
			Meta:        metaMap(res.Body),
			URL:         finalURL,
			FaviconHash: faviconHash,
			HasFavicon:  hasFavicon,
			ScriptSrc:   assets.src,
			Scripts:     assets.js,
			CSS:         assets.css,
		})
		if len(techs) > 0 {
			data["tech"] = strings.Join(webtech.Names(techs), ",")
		}
		if assets.fetched > 0 {
			c.Miss("指纹资源：%d/%d 个同源 JS/CSS（%d 字节）", assets.fetched, assets.want, assets.bytes)
		}
	}
	if finalURL != origin {
		data["source"] = origin
	}
	c.Success("WebTitle", "", data)
	return nil
}

func init() { plugin.Register(webtitlePlugin{}) }

// lowerHeader 把响应头转成小写键的 map（指纹规则的 header 名按小写约定）
func lowerHeader(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		out[strings.ToLower(k)] = strings.Join(vs, "; ")
	}
	return out
}

var cookiePairRe = regexp.MustCompile(`^\s*([^=;,\s]+)=([^;,]*)`)

// cookieMap 从 Set-Cookie 提取「名字 → 值」
func cookieMap(h http.Header) map[string]string {
	out := map[string]string{}
	for _, line := range h.Values("Set-Cookie") {
		if m := cookiePairRe.FindStringSubmatch(line); len(m) == 3 {
			if _, exists := out[m[1]]; !exists {
				out[m[1]] = m[2]
			}
		}
	}
	return out
}

var metaTagRe = regexp.MustCompile(`(?is)<meta\s+[^>]*>`)
var metaNameRe = regexp.MustCompile(`(?is)(?:name|property|http-equiv)\s*=\s*["']([^"']+)["']`)
var metaContentRe = regexp.MustCompile(`(?is)content\s*=\s*["']([^"']*)["']`)

// metaMap 提取 <meta name/property/http-equiv, content>
func metaMap(body []byte) map[string]string {
	out := map[string]string{}
	for _, tag := range metaTagRe.FindAll(body, -1) {
		n := metaNameRe.FindSubmatch(tag)
		c := metaContentRe.FindSubmatch(tag)
		if len(n) < 2 || len(c) < 2 {
			continue
		}
		out[strings.ToLower(string(n[1]))] = string(c[1])
	}
	return out
}

// faviconCacheTTL favicon 指纹缓存有效期。
//
// 同一次扫描里同一 origin 可能被多个 URL 重复命中（-u 多路径、跳转后的地址等），
// favicon 不会因为路径不同而变，缓存 10 分钟足够覆盖一次扫描，又不会把
// 长时间运行的控制台进程里的图标钉死太久。
const faviconCacheTTL = 10 * time.Minute

type faviconEntry struct {
	at     time.Time
	ok     bool
	hash   int64
	body   []byte
	header string
}

var faviconCache sync.Map // origin -> faviconEntry

func faviconOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// fetchFavicon 取并缓存 favicon 指纹（mmh3 与 shodan 对齐）。
//
// 返回 (hash, 是否取到, body, headerText)。失败不报错：favicon 只是加分项，
// 取不到不影响标题与技术栈识别。
func fetchFavicon(c *plugin.Context, rawURL string) (int64, bool, []byte, string) {
	origin := faviconOrigin(rawURL)
	if origin != "" {
		if v, ok := faviconCache.Load(origin); ok {
			ent := v.(faviconEntry)
			if time.Since(ent.at) < faviconCacheTTL {
				return ent.hash, ent.ok, ent.body, ent.header
			}
			faviconCache.Delete(origin)
		}
	}
	fav, err := c.HTTP.Get(c.Ctx, rawURL, netx.FetchOptions{Path: "/favicon.ico", Timeout: c.Cfg.WebTimeout})
	ent := faviconEntry{at: time.Now()}
	if err == nil && fav.Code == 200 && len(fav.Body) > 0 {
		ent.ok = true
		ent.hash = mmh3.FaviconHash(fav.Body)
		ent.body = append([]byte(nil), fav.Body...)
		ent.header = fav.HeaderText()
	}
	if origin != "" {
		faviconCache.Store(origin, ent)
	}
	return ent.hash, ent.ok, ent.body, ent.header
}
