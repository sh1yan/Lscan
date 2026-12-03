package console

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"

	"Lscan/pkg/poc"
)

// 漏洞库：把 -poc 目录（默认 ./pocs）下的 PoC 模板读成清单，页面只读不写。
// 与扫描用的是同一个加载器（pkg/poc.LoadPath），所以页面上看到的条数就是能跑的数量。
// 结果缓存在内存里（pocOnce），进程内只加载一次。

type pocItem struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Author      []string `json:"author,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Created     string   `json:"created,omitempty"`
	Description string   `json:"description,omitempty"`
	Reference   []string `json:"reference,omitempty"`
	Verified    bool     `json:"verified,omitempty"`
	Requires    []string `json:"requires,omitempty"`
	Path        string   `json:"path,omitempty"`
	// OOB 该模板依赖反连平台（盲打类漏洞），需要扫描时带 -oob-server 才可能命中
	OOB bool `json:"oob,omitempty"`
}

// pocList 加载并缓存 PoC 清单（失败时返回空表并告警一次）
func (s *Server) pocList() []pocItem {
	s.pocOnce.Do(func() {
		// AllowOOB：漏洞库页要看到全部模板。带 -oob-server 跑扫描时这些模板是可用的，
		// 页面上一律隐藏它们，反而会让人以为库里没有 Log4j/SSRF 这类模板。
		// 依赖反连的模板在清单里带 oob 标记，前端据此提示。
		col, err := poc.LoadPath(s.pocDir, poc.LoadOptions{AllowOOB: true})
		if err != nil {
			s.log.Warning("加载 PoC 库失败（漏洞库页将为空）: %v", err)
			return
		}
		items := make([]pocItem, 0, len(col.Pocs))
		for _, p := range col.Pocs {
			items = append(items, pocItem{
				ID:          p.ID,
				Name:        p.Info.Name,
				Severity:    strings.ToLower(p.Info.Severity),
				Author:      splitList(p.Info.Author),
				Tags:        splitList(strings.ReplaceAll(p.Info.Tags, " ", ",")),
				Created:     p.Info.Created,
				Description: p.Info.Description,
				Reference:   p.Info.Reference,
				Verified:    p.Info.Verified,
				Requires:    p.Info.Requires,
				Path:        p.File,
				OOB:         p.RequiresOOB,
			})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
		s.pocCache = items
		s.pocIndex = make(map[string]pocItem, len(items))
		for _, it := range items {
			s.pocIndex[it.ID] = it
		}
	})
	return s.pocCache
}

func (s *Server) pocByID(id string) (pocItem, bool) {
	s.pocList()
	it, ok := s.pocIndex[id]
	return it, ok
}

// splitList 把逗号/空格/分号分隔的字段切成切片（PoC 元信息里这些写法都有）
func splitList(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\n', '\r', '\t', '/':
			return true
		}
		return false
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// containsFold 大小写不敏感的存在性判断
func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// newServerID 生成实例标识（设置页展示，用来区分多个实例）
func newServerID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
