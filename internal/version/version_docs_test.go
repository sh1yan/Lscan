package version

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestVersionMatchesDocs 版本号只有一个来源：version.go。
// README 徽标、「版本与更新」表格、CHANGELOG 最新条目、docs/ 下的版本引用
// 都必须是它——否则会出现"文档写 v2.4、二进制 -version 打 2.3.3"这种自相矛盾。
func TestVersionMatchesDocs(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(Version) {
		t.Fatalf("版本号格式应为 x.y.z，实际 %q", Version)
	}
	cur := parseVersion(Version)

	// 1) README 顶部徽标（`vX.Y.Z` · Go 1.20+ · MIT …）
	readme := string(mustRead(t, filepath.Join("..", "..", "README.md")))
	badge := ""
	for _, line := range strings.Split(readme, "\n") {
		if strings.Contains(line, "· Go 1.20+ ·") {
			badge = line
			break
		}
	}
	if badge == "" {
		t.Fatal("README 里找不到版本徽标行（含 `· Go 1.20+ ·`）")
	}
	if !strings.Contains(badge, "`v"+Version+"`") {
		t.Fatalf("README 徽标不是当前版本 v%s：%s", Version, strings.TrimSpace(badge))
	}

	// 2) README「版本与更新」里的当前版本与表格
	if !strings.Contains(readme, "当前版本 **v"+Version+"**") {
		t.Fatalf("README「版本与更新」没写 当前版本 **v%s**", Version)
	}
	rowRe := regexp.MustCompile(`(?m)^\|\s*版本\s*\|\s*` + "`v" + regexp.QuoteMeta(Version) + "`")
	if !rowRe.MatchString(readme) {
		t.Fatalf("README 版本表里的「版本」行不是 `v%s`", Version)
	}

	// 3) CHANGELOG 第一条版本条目
	changelog := string(mustRead(t, filepath.Join("..", "..", "CHANGELOG.md")))
	m := regexp.MustCompile(`(?m)^## v(\d+\.\d+\.\d+)`).FindStringSubmatch(changelog)
	if m == nil {
		t.Fatal("CHANGELOG 里找不到 `## vX.Y.Z` 形式的版本条目")
	}
	if m[1] != Version {
		t.Fatalf("CHANGELOG 最新条目是 v%s，但 version.go 是 %s", m[1], Version)
	}

	// 4) README 与 docs/ 不得出现比当前更"新"的版本
	//    （典型错误：文档写「v2.4 起新增」，代码还在 2.3.x）
	files := []string{filepath.Join("..", "..", "README.md")}
	docs, err := filepath.Glob(filepath.Join("..", "..", "docs", "*.md"))
	if err != nil {
		t.Fatalf("列举 docs: %v", err)
	}
	files = append(files, docs...)
	for _, f := range files {
		body := string(mustRead(t, f))
		for _, v := range versionsIn(body) {
			if newerThan(v, cur) {
				t.Fatalf("%s 提到 v%s，比当前版本 v%s 还新（文档与代码不一致）",
					filepath.Base(f), joinVersion(v), Version)
			}
		}
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读取 %s: %v", p, err)
	}
	return b
}

var versionToken = regexp.MustCompile(`\bv(\d+)\.(\d+)(?:\.(\d+))?\b`)

// versionsIn 取出文本里所有 `vX.Y[.Z]` 形式的版本号。
func versionsIn(s string) [][3]int {
	var out [][3]int
	for _, m := range versionToken.FindAllStringSubmatch(s, -1) {
		ma, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		pa := 0
		if m[3] != "" {
			pa, _ = strconv.Atoi(m[3])
		}
		out = append(out, [3]int{ma, mi, pa})
	}
	return out
}

func newerThan(a, b [3]int) bool {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

func joinVersion(v [3]int) string {
	return strconv.Itoa(v[0]) + "." + strconv.Itoa(v[1]) + "." + strconv.Itoa(v[2])
}

func parseVersion(s string) [3]int {
	var out [3]int
	for i, part := range strings.SplitN(s, ".", 3) {
		n, _ := strconv.Atoi(part)
		out[i] = n
	}
	return out
}
