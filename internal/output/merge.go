package output

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"Lscan/internal/plugin"
)

// mergeResult 把新到的记录并进已有记录，返回合并结果与"是否新增了信息"。
//
// 调用前提：两条记录的 Result.Key() 完全相同。也就是说 target/port/plugin/
// title/detail/url 都一样，只有 Data 与 Severity 可能不同——这正是"同一条发现、
// 后到的那条更完整"的形态（例如 webtitle 先报标题、后补上技术栈指纹）。
//
// 合并规则（保守，只填不改）：
//   - Title / Detail 为空才填（Key 相同时通常已经相同，这里只是兜底）；
//   - Data 只补充新键；同键不覆盖，除非旧值为空串而新值非空（不降级）；
//   - Severity 取更高的那个（同一处发现后来被判定为更严重，应该升级）。
func mergeResult(old, add plugin.Result) (plugin.Result, bool) {
	merged := old
	gained := false

	if strings.TrimSpace(merged.Title) == "" && strings.TrimSpace(add.Title) != "" {
		merged.Title = add.Title
		gained = true
	}
	if strings.TrimSpace(merged.Detail) == "" && strings.TrimSpace(add.Detail) != "" {
		merged.Detail = add.Detail
		gained = true
	}
	if len(add.Data) > 0 {
		// 先复制再写。merged 是 old 的结构体浅拷贝，merged.Data 与
		// s.records[idx].Data、以及 Records() 交出去的快照共用同一个 map；
		// 就地补键等于改别人正在读的数据结构——报告生成与台账落库都在锁外
		// 遍历/序列化 Data，-race 直接报 DATA RACE，最坏是
		// fatal error: concurrent map read and map write（不可 recover）。
		cloned := make(map[string]any, len(merged.Data)+len(add.Data))
		for k, v := range merged.Data {
			cloned[k] = v
		}
		merged.Data = cloned
		for k, v := range add.Data {
			cur, exists := merged.Data[k]
			if !exists {
				merged.Data[k] = v
				gained = true
				continue
			}
			// 旧值是空串、新值非空：补上，也是"新增信息"
			if isEmptyValue(cur) && !isEmptyValue(v) {
				merged.Data[k] = v
				gained = true
			}
		}
	}
	if severityRank(add.Severity) > severityRank(merged.Severity) {
		merged.Severity = add.Severity
		gained = true
	}
	return merged, gained
}

func isEmptyValue(v any) bool {
	if v == nil {
		return true
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s) == ""
	}
	return false
}

// severityRank 严重级别排序，用于"取更高者"
func severityRank(s plugin.Severity) int {
	switch s {
	case plugin.SeverityCritical:
		return 5
	case plugin.SeverityHigh:
		return 4
	case plugin.SeverityMedium:
		return 3
	case plugin.SeverityLow:
		return 2
	case plugin.SeverityInfo:
		return 1
	default:
		return 0
	}
}

// renderSupplement 生成"补充信息"行。
//
// 与 render 的区别：整行以 "+" 开头，表示这是同一条发现的增量信息，
// 而不是一条新的发现。这样 txt 里既不会丢信息，也不会出现两条几乎相同的行。
func renderSupplement(r plugin.Result) string {
	var parts []string
	if t := strings.TrimSpace(r.Title); t != "" {
		parts = append(parts, "+"+t)
	}
	if d := strings.TrimSpace(r.Detail); d != "" {
		parts = append(parts, d)
	}
	if len(r.Data) > 0 {
		keys := make([]string, 0, len(r.Data))
		for k := range r.Data {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%s", k, shortValue(k, r.Data[k])))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("[%s] %-22s plugin=%-10s sev=%-8s %s",
		time.Now().Format("2006.1.2 15:04:05"), r.Target, r.Plugin, string(r.Severity),
		strings.Join(parts, "  "))
}

// ndjsonRecord 扁平化的单条命中，供 agent / jq 消费。
//
// 刻意不做嵌套：`jq 'select(.type=="vuln")'` 这种用法要求字段在第一层。
// 与 -json 的区别就在于此——-json 是 Result 原样编码，Data 是嵌套对象。
type ndjsonRecord struct {
	Time     string `json:"time"`
	Type     string `json:"type"`
	Target   string `json:"target"`
	Port     int    `json:"port,omitempty"`
	Plugin   string `json:"plugin"`
	Severity string `json:"severity"`
	Title    string `json:"title,omitempty"`
	Detail   string `json:"detail,omitempty"`

	Service string `json:"service,omitempty"`
	URL     string `json:"url,omitempty"`
	User    string `json:"username,omitempty"`
	Pass    string `json:"password,omitempty"`
	Banner  string `json:"banner,omitempty"`
	Extra   string `json:"extra,omitempty"`
}

// flatten 把 Result 压成扁平结构。
func flatten(r plugin.Result) ndjsonRecord {
	rec := ndjsonRecord{
		Time:     r.Time.Format(time.RFC3339),
		Type:     string(r.Kind),
		Target:   r.Target,
		Port:     r.Port,
		Plugin:   r.Plugin,
		Severity: string(r.Severity),
		Title:    r.Title,
		Detail:   r.Detail,
	}
	if rec.Time == "0001-01-01T00:00:00Z" {
		rec.Time = time.Now().Format(time.RFC3339)
	}
	if len(r.Data) == 0 {
		return rec
	}
	// 有几个高频字段单独提出来（agent 侧最常按它们过滤），其余压成 extra。
	str := func(k string) string {
		if v, ok := r.Data[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
			if v != nil {
				return fmt.Sprintf("%v", v)
			}
		}
		return ""
	}
	rec.Service = firstNotEmpty(str("service"), str("protocol"))
	rec.URL = str("url")
	rec.User = firstNotEmpty(str("user"), str("username"))
	rec.Pass = firstNotEmpty(str("pass"), str("password"))
	rec.Banner = str("banner")

	skip := map[string]struct{}{
		"service": {}, "protocol": {}, "url": {}, "user": {}, "username": {},
		"pass": {}, "password": {}, "banner": {},
	}
	rest := make(map[string]any, len(r.Data))
	for k, v := range r.Data {
		if _, ok := skip[k]; ok {
			continue
		}
		rest[k] = v
	}
	if len(rest) > 0 {
		if b, err := json.Marshal(rest); err == nil {
			rec.Extra = string(b)
		}
	}
	return rec
}

func firstNotEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
