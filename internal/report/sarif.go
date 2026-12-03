package report

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"Lscan/internal/plugin"
)

// SARIF 2.1.0 输出。
//
// 目的：把扫描结果接进 CI / 代码扫描平台（GitHub Code Scanning、DefectDojo、
// SonarQube 之类）时，大家认的是 SARIF，而不是自家 JSON。这里只做最小可用子集：
// tool.driver + rules + results，不追求覆盖 SARIF 的全部可选字段。
//
// 字段取舍：
//   - ruleId 用「插件/标题」，同一类问题在多次扫描里保持稳定，便于平台做"新增/已修复"；
//   - level 按级别映射（critical/high→error，medium→warning，low/info→note）；
//   - location 用 target（host:port 或 URL），没有文件行号，region 固定第 1 行；
//   - partialFingerprints 带上 plugin.Result.Key()，平台据此做跨扫描去重。

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name,omitempty"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// 允许 Unicode 字母/数字：模板标题大量是中文，只保留 ASCII 会把不同标题压成同一个 ruleId。
var sarifUnsafe = regexp.MustCompile(`[^\p{L}\p{N}._/-]+`)

// sarifRuleID 生成稳定的 ruleId：插件名 + 规范化后的标题。
func sarifRuleID(pluginName, title string) string {
	id := strings.TrimSpace(pluginName) + "/" + strings.TrimSpace(title)
	id = sarifUnsafe.ReplaceAllString(id, "-")
	id = strings.Trim(id, "-")
	if id == "" {
		id = "lscan/unknown"
	}
	return id
}

// sarifLevel 把内部级别映射成 SARIF level。
func sarifLevel(s plugin.Severity) string {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case string(plugin.SeverityCritical), string(plugin.SeverityHigh), "crit":
		return "error"
	case string(plugin.SeverityMedium):
		return "warning"
	default:
		return "note"
	}
}

// targetURI 把结果目标转成 SARIF 的 artifactLocation.uri。
func targetURI(r plugin.Result) string {
	target := strings.TrimSpace(r.Target)
	if target == "" {
		return "unknown"
	}
	if !strings.Contains(target, "://") && r.Port > 0 && !strings.Contains(target, ":") {
		return fmt.Sprintf("%s:%d", target, r.Port)
	}
	return target
}

// BuildSARIF 把结果转成 SARIF 文档（便于测试，不落盘）。
func BuildSARIF(recs []plugin.Result, meta Meta) sarifDoc {
	ordered := sortedResults(recs)
	doc := sarifDoc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
	}
	driver := sarifDriver{
		Name:           "Lscan",
		Version:        meta.Version,
		InformationURI: "https://github.com/sh1yan/Lscan",
	}
	rules := map[string]sarifRule{}
	results := make([]sarifResult, 0, len(ordered))
	for _, r := range ordered {
		id := sarifRuleID(r.Plugin, r.Title)
		level := sarifLevel(r.Severity)
		if _, ok := rules[id]; !ok {
			rules[id] = sarifRule{
				ID:               id,
				Name:             r.Title,
				ShortDescription: sarifMessage{Text: firstNonEmptyStr(r.Title, r.Plugin)},
				DefaultConfig:    sarifRuleConfig{Level: level},
			}
		}
		msg := firstNonEmptyStr(r.Title, r.Plugin)
		if detail := strings.TrimSpace(r.Detail); detail != "" {
			msg += "：" + detail
		}
		results = append(results, sarifResult{
			RuleID:  id,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: targetURI(r)},
					Region:           sarifRegion{StartLine: 1},
				},
			}},
			PartialFingerprints: map[string]string{"lscan/v1": r.Key()},
		})
	}
	// 规则按 id 排序，保证同一批结果产出的报告可 diff
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		driver.Rules = append(driver.Rules, rules[id])
	}
	doc.Runs = []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}}
	return doc
}

// WriteSARIF 生成 SARIF 报告文件（-sarif）。
func WriteSARIF(path string, recs []plugin.Result, meta Meta) error {
	doc := BuildSARIF(recs, meta)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
