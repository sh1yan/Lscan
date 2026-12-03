package poc

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"Lscan/pkg/expr"
)

// TestCompileCorpus 用内置的 PoC 语料做兼容性回归：
// 加载全部模板，并编译其中每一条表达式。
//
// 目的不是“100% 兼容所有上游模板”，而是及时发现表达式解析器的能力退化——
// 一旦某个 CEL 语法（比如原始字符串 r"..."）没实现，这里会立刻报出来。
func TestCompileCorpus(t *testing.T) {
	dir := "../../pocs"
	if _, err := os.Stat(dir); err != nil {
		t.Skip("本地没有 PoC 语料，跳过兼容性回归")
	}
	// 连反连（OOB）模板一起编译：它们同样要过表达式解析，语料里现在就有 89 条，
	// 只测"无反连口径"会让这部分模板长期没有回归覆盖。
	col, err := LoadPath(dir, LoadOptions{AllowOOB: true})
	if err != nil {
		t.Fatalf("加载 PoC 语料失败: %v", err)
	}
	if len(col.Pocs) < 1000 {
		t.Fatalf("只加载到 %d 条模板，兼容性异常", len(col.Pocs))
	}

	total, bad := 0, 0
	var samples []string
	for _, p := range col.Pocs {
		exprs := []string{p.Expression}
		for _, r := range p.Rules {
			exprs = append(exprs, r.Expression)
			exprs = append(exprs, r.Expressions...)
			for _, e := range append(append([]Extractor{}, r.Output...), r.Extractors...) {
				if strings.EqualFold(e.Type, "cel") {
					exprs = append(exprs, e.Value)
				}
			}
		}
		for _, s := range exprs {
			if strings.TrimSpace(s) == "" || strings.Contains(s, "{{") {
				continue
			}
			total++
			if _, err := expr.Compile(s); err != nil {
				bad++
				if len(samples) < 5 {
					samples = append(samples, fmt.Sprintf("%s: %v", p.ID, err))
				}
			}
		}
	}
	rate := float64(bad) * 100 / float64(total)
	t.Logf("PoC 语料：模板 %d 条、表达式 %d 条，编译失败 %d 条（%.2f%%）", len(col.Pocs), total, bad, rate)
	for _, s := range samples {
		t.Logf("失败样例：%s", s)
	}
	// 允许极少数上游模板本身写错（例如引号嵌套），但整体必须保持 99.5% 以上
	if rate > 0.5 {
		t.Fatalf("表达式兼容率过低：%.2f%% 失败", rate)
	}
}
