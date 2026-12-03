// Package webtech 加载并匹配「Web 技术指纹规则库」。
//
// 规则格式与 wappalyzer 的 YAML 对齐：
//
//   - id: nginx
//     name: nginx
//     category: web-server
//     cpe: cpe:/a:igor_sysoev:nginx
//     match:
//   - source: header
//     header: server
//     pattern: '(?i)\bnginx(?:/(?<version>[\d.]+))?'
//     version: ${version}
//
// 规则怎么来（历史 + 现状）：
//   - v1 刻意不内嵌，走 -fprules 外部加载，代价是开箱即用性为零：什么都不配时
//     webtitle 只认得 webdict 里 241 条手写特征，SPA / 现代中间件基本识别不出来；
//   - v2 改为内嵌（见 embedded.go，数据 2.74 MiB、16,425 条），-fprules 的语义变成
//     「替换内置库」，-nofp 才是关闭；
//   - 解析、合并、Aho-Corasick 预筛、匹配都在本包，数据在 data/ 子目录由 go:embed 带进二进制。
package webtech

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// fpMaxBody 参与指纹匹配的响应体上限。
//
// 指纹匹配的成本 ≈ 候选规则数 × 正文长度（Go 正则不命中时必须扫完全文）。实测：
// 1 MB 的密集标记页面候选约 800 条、耗时 1.5 s；把正文压到 256 KB 后降到 0.4 s，
// 而 95% 以上的真实页面本来就在 256 KB 以内（更大的通常是下载/媒体响应，
// 对技术栈识别毫无帮助）。截断只丢「页面后半段」的特征，是需要完整正文做判定的
// PoC 表达式不受这里影响。
const fpMaxBody = 256 << 10

// Confidence 判定强度
type Confidence int

const (
	ConfidenceProbable Confidence = 2
	ConfidenceCertain  Confidence = 3
)

// Rule 一条技术规则。
//
// 同时带 yaml / json 两种标签：内置库有两个来源，afrog 整理过的 rules.yaml
// 和自己维护的 wappalyzer.json，后者用 encoding/json 解析更快（1MB 的 JSON 走
// YAML 解析器要多花几十毫秒，而它其实是标准 JSON）。
type Rule struct {
	ID       string      `yaml:"id" json:"id"`
	Name     string      `yaml:"name" json:"name"`
	Category string      `yaml:"category" json:"category"`
	CPE      string      `yaml:"cpe" json:"cpe"`
	Soft     bool        `yaml:"softmatch" json:"softmatch"`
	Match    []MatchRule `yaml:"match" json:"match"`

	order int
}

// MatchRule 单条匹配条件
type MatchRule struct {
	Source     string `yaml:"source" json:"source"`
	Header     string `yaml:"header" json:"header"`
	Key        string `yaml:"key" json:"key"`
	Pattern    string `yaml:"pattern" json:"pattern"`
	Confidence string `yaml:"confidence" json:"confidence"`
	Version    string `yaml:"version" json:"version"`
	CPE        string `yaml:"cpe" json:"cpe"`

	// hasPattern 区分「有 pattern 的正则匹配」与「无 pattern 的存在性判据」。
	// 正则本身不在这里预编译：1.6 万条规则在装配阶段编译完要占约 40 MB 活堆，
	// 而一次匹配真正会用到的只是候选集里的几十条 —— 见 regexCache。
	hasPattern bool

	literal  string
	foldCase bool
	hasLit   bool
}

// Material 一次响应里可供匹配的素材。
//
// ScriptSrc / Scripts / CSS 来自「同源静态资源指纹」（-fpassets）：wappalyzer 生态
// 里约四分之一的规则靠 scriptSrc（脚本地址里的版本号、CDN 域名）和 scripts（脚本
// 正文里的特征串）判定，SPA 场景下只抓首页几乎什么都识别不出来。不抓资源时这三项
// 留空，对应规则自然不命中，不会产生误报。
type Material struct {
	Header      map[string]string
	HeaderBlock string
	Body        []byte
	Title       string
	Cookies     map[string]string
	Meta        map[string]string
	URL         string
	FaviconHash int64
	HasFavicon  bool
	ScriptSrc   string // 同源脚本地址，一行一个
	Scripts     string // 同源脚本正文（拼接、有总长上限）
	CSS         string // 同源样式表正文（拼接、有总长上限）

	// bodyStr 是 Body 的只读字符串视图，由 Match 内部填一次。
	// 不填会导致每条候选规则都把整页 []byte 转成 string——1MB 页面 × 上百条候选
	// 就是上百 MB 的纯拷贝，实测能占掉单页耗时的九成。
	bodyStr string
}

// Technology 命中的技术
type Technology struct {
	Name       string
	Version    string
	Category   string
	CPE        string
	Confidence Confidence
	RuleID     string
	Evidence   string
}

// DB 规则库
type DB struct {
	Rules  []*Rule
	byID   map[string]*Rule
	source map[string]int
	pf     *prefilter
}

// LoadFile 从 YAML 文件加载规则库。
func LoadFile(path string) (*DB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse 解析 YAML（或 JSON）规则。
func Parse(data []byte) (*DB, error) {
	rules, err := parseEntries(data)
	if err != nil {
		return nil, err
	}
	return newDB(rules, false), nil
}

// Merge 解析多份规则并合并。
//
// 内置库就是这样拼的：afrog 手工整理的 rules.yaml 在前面，wappalyzer 的大目录在后。
// 同 id 时的处理是「保留先出现那条的元信息（name/category/cpe/softmatch），
// 把后者的 match 条目并进来」——不是简单丢弃：
//
//   - 丢弃会让能力凭空缩水。比如手工的 vue 规则只从 body 里抓版本号，
//     而 wappalyzer 的 vue 规则看的是 <script src>；丢掉后者，SPA 站点就认不出 Vue。
//   - 反过来，全量覆盖（拿 wappalyzer 的 name/category 顶掉手工的）也不对：
//     wappalyzer 的分类更粗、有大量 softmatch 弱规则，会把 curated 的精度冲掉。
//
// 规则内部的 match 本来就是「或」语义，所以并进去等价于扩大识别面，不会造成误报
// 之外的行为变化（每条 match 自己带 confidence）。实测同 id 冲突只有 69 组。
func Merge(parts ...[]byte) (*DB, error) {
	var all []*Rule
	for i, part := range parts {
		rules, err := parseEntries(part)
		if err != nil {
			return nil, fmt.Errorf("第 %d 份规则解析失败: %w", i+1, err)
		}
		all = append(all, rules...)
	}
	return newDB(all, true), nil
}

// parseEntries 只做「解析 + 逐条编译」，不处理 id 去重（去重策略由 newDB 决定）。
func parseEntries(data []byte) ([]*Rule, error) {
	var rules []*Rule
	trimmed := bytes.TrimSpace(data)
	switch {
	case len(trimmed) > 0 && trimmed[0] == '[':
		// 标准 JSON 库：wappalyzer.json 是 1MB 的纯 JSON，比 YAML 解析器快一个量级
		if err := json.Unmarshal(trimmed, &rules); err != nil {
			return nil, fmt.Errorf("解析 JSON 指纹规则失败: %w", err)
		}
	default:
		if err := yaml.Unmarshal(data, &rules); err != nil {
			return nil, fmt.Errorf("解析指纹规则失败: %w", err)
		}
	}

	out := make([]*Rule, 0, len(rules))
	for i, r := range rules {
		if r == nil || strings.TrimSpace(r.Name) == "" || len(r.Match) == 0 {
			continue
		}
		r.order = i
		if r.ID == "" {
			r.ID = strings.ToLower(strings.ReplaceAll(r.Name, " ", "-"))
		}
		ok := false
		for j := range r.Match {
			m := &r.Match[j]
			m.Source = strings.ToLower(strings.TrimSpace(m.Source))
			if m.Source == "" {
				m.Source = "body"
			}
			pat := strings.TrimSpace(m.Pattern)
			if pat == "" {
				// 无 pattern 的 match 表示“存在即命中”（如 cookie 名、header 名）
				m.hasLit = false
				ok = true
				continue
			}
			// 只做语法检查（顺便把非法正则挡在加载期），不保留编译结果：
			// 真正编译发生在第一次匹配时，由 regexCache 按 pattern 复用。
			if _, err := regexp.Compile(pat); err != nil {
				continue
			}
			m.hasPattern = true
			m.literal, m.foldCase, m.hasLit = literalHint(pat)
			ok = true
		}
		if !ok {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// newDB 把规则列表装配成库：去重 + 建预筛索引。
//
// firstWins 为真时保留先出现的规则（Merge 语义），为假时后者覆盖前者
// （Parse 的单文件语义，保持与历史行为一致）。
func newDB(rules []*Rule, firstWins bool) *DB {
	db := &DB{
		Rules:  make([]*Rule, 0, len(rules)),
		byID:   make(map[string]*Rule, len(rules)),
		source: make(map[string]int),
	}
	for _, r := range rules {
		key := strings.ToLower(r.ID)
		if old, dup := db.byID[key]; dup {
			if firstWins {
				mergeMatches(old, r)
				continue
			}
			db.Rules = removeRule(db.Rules, old)
		}
		db.byID[key] = r
		db.Rules = append(db.Rules, r)
		db.source[r.Match[0].Source]++
	}
	db.pf = buildPrefilter(db.Rules)
	return db
}

// mergeMatches 把 extra 的 match 条目并进 dst（按 source/header/key/pattern 去重）。
func mergeMatches(dst, extra *Rule) {
	if dst == nil || extra == nil {
		return
	}
	seen := make(map[string]struct{}, len(dst.Match))
	key := func(m *MatchRule) string {
		return m.Source + "\x00" + m.Header + "\x00" + m.Key + "\x00" + m.Pattern
	}
	for i := range dst.Match {
		seen[key(&dst.Match[i])] = struct{}{}
	}
	for i := range extra.Match {
		m := extra.Match[i]
		if _, dup := seen[key(&m)]; dup {
			continue
		}
		dst.Match = append(dst.Match, m)
	}
}

func removeRule(rules []*Rule, target *Rule) []*Rule {
	out := rules[:0]
	for _, r := range rules {
		if r != target {
			out = append(out, r)
		}
	}
	return out
}

// literalHint 从正则里抽一个“必现”的字面量用于预筛。
// 抽不出来（例如以字符类开头）就放弃预筛，宁可慢一点也不漏报。
func literalHint(pattern string) (lit string, fold bool, ok bool) {
	p := pattern
	if strings.HasPrefix(p, "(?i)") {
		fold = true
		p = p[4:]
	} else if strings.HasPrefix(p, "(?i:") {
		fold = true
	}
	// 去掉包住整条规则的分组壳
	p = strings.TrimPrefix(p, "^(?:")
	p = strings.TrimPrefix(p, "(?:")
	p = strings.TrimPrefix(p, "^")
	var b strings.Builder
	escaped := false
	for _, r := range p {
		if escaped {
			// \b \B \A \z 是零宽断言：跳过，继续抽后面的字面量
			if strings.ContainsRune("bBAzZ", r) {
				escaped = false
				continue
			}
			// \d \s \w 等字符类：前面的字面量仍然必现，停止抽取即可
			if strings.ContainsRune("dDsSwWnrtfv0123456789", r) {
				break
			}
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if strings.ContainsRune(`.|?*+()[]{}^$`, r) {
			break
		}
		b.WriteRune(r)
	}
	lit = b.String()
	if len(lit) < 3 {
		return "", fold, false
	}
	return lit, fold, true
}

// Match 用素材匹配整个规则库，返回命中的技术列表。
// 结果按可信度降序、规则顺序稳定排序。
func (db *DB) Match(m Material) []Technology {
	if db == nil || len(db.Rules) == 0 {
		return nil
	}
	if len(m.Body) > fpMaxBody {
		m.Body = m.Body[:fpMaxBody]
	}
	if len(m.Body) > 0 {
		m.bodyStr = string(m.Body)
	}
	// 预筛：先算「可能命中」的候选集，只对候选跑正则（详见 prefilter.go）。
	// pf 为 nil 表示不做预筛（测试会构造这种库来对比两条路径的结果一致性）。
	var cand []bool
	if db.pf != nil {
		cand = db.pf.candidates(db.blob(m), len(db.Rules))
		defer putCandidateBuf(cand)
	}

	var out []Technology
	seen := map[string]int{}
	for i, r := range db.Rules {
		if cand != nil && !cand[i] {
			continue
		}
		tech, ok := matchRule(r, m)
		if !ok {
			continue
		}
		key := strings.ToLower(tech.Name) + "\x00" + tech.Version
		if idx, dup := seen[key]; dup {
			if tech.Confidence > out[idx].Confidence {
				out[idx] = tech
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, tech)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func matchRule(r *Rule, m Material) (Technology, bool) {
	for i := range r.Match {
		mr := &r.Match[i]
		text, ok := sourceText(mr, m)
		if !ok {
			continue
		}
		// 存在性判据（无 pattern）
		if !mr.hasPattern {
			return Technology{
				Name: r.Name, Category: r.Category, CPE: r.CPE,
				Confidence: confidenceOf(r, mr), RuleID: r.ID,
				Evidence: fmt.Sprintf("%s %s: 存在", mr.Source, mr.Key),
			}, true
		}
		if mr.hasLit {
			hay := text
			needle := mr.literal
			if mr.foldCase {
				hay = strings.ToLower(hay)
				needle = strings.ToLower(needle)
			}
			if !strings.Contains(hay, needle) {
				continue
			}
		}
		re := ruleRegexCache.get(mr.Pattern)
		if re == nil { // 加载期已挡住非法正则，这里只是兜底
			continue
		}
		sub := re.FindStringSubmatch(text)
		if sub == nil {
			continue
		}
		tech := Technology{
			Name: r.Name, Category: r.Category, CPE: firstNonEmpty(mr.CPE, r.CPE),
			Confidence: confidenceOf(r, mr), RuleID: r.ID,
			Evidence: evidenceOf(mr, sub),
		}
		if mr.Version != "" {
			tech.Version = expandVersion(mr.Version, re.SubexpNames(), sub)
		} else if idx := namedGroupIndex(re.SubexpNames(), "version"); idx > 0 && idx < len(sub) {
			tech.Version = sub[idx]
		}
		return tech, true
	}
	return Technology{}, false
}

func confidenceOf(r *Rule, m *MatchRule) Confidence {
	switch strings.ToLower(strings.TrimSpace(m.Confidence)) {
	case "certain":
		return ConfidenceCertain
	case "probable":
		return ConfidenceProbable
	}
	if r.Soft {
		return ConfidenceProbable
	}
	return ConfidenceCertain
}

func evidenceOf(m *MatchRule, sub []string) string {
	sample := ""
	if len(sub) > 0 {
		sample = sub[0]
	}
	sample = strings.Join(strings.Fields(sample), " ")
	if len(sample) > 120 {
		sample = sample[:120] + "…"
	}
	if m.Key != "" {
		return fmt.Sprintf("%s %s: %s", m.Source, m.Key, sample)
	}
	return fmt.Sprintf("%s: %s", m.Source, sample)
}

// expandVersion 把版本模板展开成实际版本号。
//
// 两种写法都要支持，因为内置库的两个来源用法不同：
//   - afrog 手工库：${version} / ${name}（具名分组）；
//   - wappalyzer 目录：$1 / $2（位置分组）。
//
// 只替换能对上的部分，剩下的原样保留——把 "$1" 直接写进结果（就出现过
// "Python/$1" 这种）比解析失败更糟，看起来像真的版本号。
func expandVersion(tpl string, names []string, sub []string) string {
	out := tpl
	for i, name := range names {
		if i == 0 || name == "" || i >= len(sub) || sub[i] == "" {
			continue
		}
		out = strings.ReplaceAll(out, "${"+name+"}", sub[i])
	}
	out = strings.ReplaceAll(out, "${version}", firstVersion(sub))
	for i := 1; i <= 9 && i < len(sub); i++ {
		if sub[i] == "" {
			continue
		}
		out = strings.ReplaceAll(out, "$"+strconv.Itoa(i), sub[i])
	}
	if strings.Contains(out, "$") {
		// 还有没展开的占位符：说明分组对不上，宁可返回空也别把模板当版本号写出去
		return ""
	}
	return strings.TrimSpace(out)
}

func namedGroupIndex(names []string, want string) int {
	for i, n := range names {
		if n == want {
			return i
		}
	}
	return -1
}

func firstVersion(sub []string) string {
	for i := 1; i < len(sub); i++ {
		if sub[i] != "" {
			return sub[i]
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func sourceText(m *MatchRule, mat Material) (string, bool) {
	switch m.Source {
	case "header", "headers":
		if m.Header != "" {
			v, ok := mat.Header[strings.ToLower(m.Header)]
			if !ok {
				// HeaderBlock 是 "Key: Value" 文本，兜底按行找
				for k, val := range mat.Header {
					if strings.EqualFold(k, m.Header) {
						return val, true
					}
				}
				return "", false
			}
			return v, true
		}
		if mat.HeaderBlock == "" {
			return "", false
		}
		return mat.HeaderBlock, true
	case "body", "html", "text":
		if mat.bodyStr != "" {
			return mat.bodyStr, true
		}
		if len(mat.Body) == 0 {
			return "", false
		}
		return string(mat.Body), true
	case "title":
		if mat.Title == "" {
			return "", false
		}
		return mat.Title, true
	case "favicon":
		if !mat.HasFavicon {
			return "", false
		}
		return strconv.FormatInt(mat.FaviconHash, 10), true
	case "cookies", "cookie":
		if m.Key == "" {
			return "", false
		}
		v, ok := mat.Cookies[m.Key]
		if !ok {
			for k, val := range mat.Cookies {
				if strings.EqualFold(k, m.Key) {
					return val, true
				}
			}
			return "", false
		}
		return v, true
	case "meta":
		if m.Key == "" {
			return "", false
		}
		v, ok := mat.Meta[m.Key]
		if !ok {
			for k, val := range mat.Meta {
				if strings.EqualFold(k, m.Key) {
					return val, true
				}
			}
			return "", false
		}
		return v, true
	case "url":
		if mat.URL == "" {
			return "", false
		}
		return mat.URL, true
	case "scriptsrc":
		if mat.ScriptSrc == "" {
			return "", false
		}
		return mat.ScriptSrc, true
	case "scripts":
		if mat.Scripts == "" {
			return "", false
		}
		return mat.Scripts, true
	case "css":
		if mat.CSS == "" {
			return "", false
		}
		return mat.CSS, true
	default:
		return "", false
	}
}

// ---- 进程内缓存：同一路径只解析一次 ----

var cache sync.Map // path -> *DB

// LoadCached 带缓存地加载规则库（适合被高频调用的插件使用）。
func LoadCached(path string) (*DB, error) {
	if v, ok := cache.Load(path); ok {
		return v.(*DB), nil
	}
	db, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	cache.Store(path, db)
	return db, nil
}

// Names 返回技术名（含版本）列表，便于直接写进结果字段。
func Names(techs []Technology) []string {
	out := make([]string, 0, len(techs))
	for _, t := range techs {
		if t.Version != "" {
			out = append(out, t.Name+"/"+t.Version)
			continue
		}
		out = append(out, t.Name)
	}
	return out
}
