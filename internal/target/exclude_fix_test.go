package target

import "testing"

// TestExcludeRejectsNumericNonIP 回归：999.0.0.1 这类写错的 IP 会被当成域名收下，
// 结果排除规则永远匹配不到任何目标，用户却以为整段被跳过了。
func TestExcludeRejectsNumericNonIP(t *testing.T) {
	bad := []string{"999.0.0.1", "10.0.0.300", "1.2.3.4.5"}
	for _, e := range bad {
		if _, err := BuildExclude([]string{e}, ""); err == nil {
			t.Fatalf("%s 应该报错", e)
		}
	}
	// 合法写法不受影响
	// 注：排除项只认短区间写法（10.0.0.1-9），10.0.0.1-10.0.0.9 这种全写形式
	// 在本轮之前就不支持，与本次修复无关，这里不把它列进用例。
	good := []string{"10.0.0.1", "10.0.0.0/24", "10.0.0.1-9", "example.com", "*.internal"}
	for _, e := range good {
		if _, err := BuildExclude([]string{e}, ""); err != nil {
			t.Fatalf("%s 不该报错: %v", e, err)
		}
	}
}
