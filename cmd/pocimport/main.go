// Command pocimport 把外部 PoC 语料（xray v2 / 通用 YAML 模板库）导入到本地目录。
//
// 做的事：
//  1. 用 Lscan 自己的加载器解析源目录（校验、去重、识别不支持的能力）；
//  2. 只复制「引擎确实能执行」的模板，保持原有分类目录结构；
//  3. 生成 IMPORT.md，列出复制了多少、跳过了哪些、为什么跳过。
//
// 已经导入过的目录可以用 -manifest-only 就地重算清单（不复制、不联网）：
// 语料被手工增删后，清单不会长期与目录内容脱节。
//
// 这样“移植语料”是可复现的动作，而不是手工 Ctrl-C/Ctrl-V：
// 换一版语料，重跑一条命令即可。
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"Lscan/pkg/poc"
)

func main() {
	var (
		src      = flag.String("src", "", "源 PoC 目录（如 ../afrog/pocs/afrog-pocs）")
		dst      = flag.String("dst", "", "目标目录（如 pocs）")
		dryRun   = flag.Bool("dry-run", false, "只打印计划，不写文件")
		manifest = flag.String("manifest", "IMPORT.md", "清单文件名（写在目标目录下）")
		only     = flag.Bool("manifest-only", false, "只按 -dst 目录就地重算清单，不复制文件（-src 可省）")
		// 反连模板只有在扫描侧配了 -oob-server 才有意义，导入侧用同名开关保持语义一致：
		// 打开后清单里就能看到“这 89 条在启用 OOB 后可导入”。
		allowOOB = flag.Bool("allow-oob", false, "允许导入依赖反连（OOB）的模板（需配合扫描时 -oob-server）")
	)
	flag.Parse()
	if *only {
		if *dst == "" {
			*dst = "pocs"
		}
		if err := manifestOnlyWith(*src, *dst, *manifest, *allowOOB); err != nil {
			fmt.Fprintln(os.Stderr, "生成清单失败:", err)
			os.Exit(1)
		}
		return
	}
	if *src == "" || *dst == "" {
		fmt.Fprintln(os.Stderr, "用法: pocimport -src <源目录> -dst <目标目录> [-dry-run] [-allow-oob]\n      pocimport -dst <已导入目录> -manifest-only [-allow-oob]")
		os.Exit(2)
	}
	if err := runWith(*src, *dst, *dryRun, *manifest, *allowOOB); err != nil {
		fmt.Fprintln(os.Stderr, "导入失败:", err)
		os.Exit(1)
	}
}

// manifestOnlyWith 是带反连开关的版本；保留 manifestOnly 老签名，避免调用方
// 被迫改动（本包测试与外部脚本都用老签名）。
func manifestOnlyWith(src, dst, manifestName string, allowOOB bool) error {
	// 导入工具是“语料搬运”，不按本机收集器能力裁剪：-allow-oob 时
	// DNS 反连模板同样要收进来（用户可能对着自建权威 DNS 收集器用）。
	col, err := poc.LoadPath(dst, poc.LoadOptions{AllowOOB: allowOOB, AllowDNSOOB: allowOOB})
	if err != nil {
		return err
	}
	if len(col.Pocs) == 0 {
		return fmt.Errorf("目录里没有可用模板: %s", dst)
	}
	path := filepath.Join(dst, manifestName)
	if err := os.WriteFile(path, []byte(buildManifest(src, dst, col, len(col.Pocs), nil)), 0o644); err != nil {
		return err
	}
	fmt.Printf("目录: %s\n", dst)
	fmt.Printf("扫描文件: %d，可用模板: %d，跳过: %d\n", col.Files, len(col.Pocs), len(col.Skipped))
	if len(col.Skipped) > 0 {
		fmt.Printf("跳过原因: %s\n", col.ReasonSummary())
	}
	fmt.Printf("清单: %s\n", path)
	return nil
}

func run(src, dst string, dryRun bool, manifestName string) error {
	return runWith(src, dst, dryRun, manifestName, false)
}

// runWith 是带反连开关的导入实现。
func runWith(src, dst string, dryRun bool, manifestName string, allowOOB bool) error {
	col, err := poc.LoadPath(src, poc.LoadOptions{AllowOOB: allowOOB, AllowDNSOOB: allowOOB})
	if err != nil {
		return err
	}
	if len(col.Pocs) == 0 {
		return fmt.Errorf("源目录里没有可用模板: %s", src)
	}
	if !dryRun {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
	}

	copied := 0
	var copyErrs []string
	for _, p := range col.Pocs {
		rel, err := filepath.Rel(src, p.File)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel = filepath.Base(p.File)
		}
		// 上游有个别文件名带前导/尾随空格（例如 afrog 的
		// vulnerability/ yonyou-ksoa-previewkpqt-sqli.yaml）。直接落盘会生成
		// 一个肉眼看不出来、却又和正常文件同 id 的副本，还会在 Windows 上引发
		// 各种诡异问题——落盘前把每段路径的空格去掉。
		rel = cleanRel(rel)
		dstFile := filepath.Join(dst, rel)
		if !dryRun {
			if err := copyFile(p.File, dstFile); err != nil {
				copyErrs = append(copyErrs, fmt.Sprintf("%s: %v", rel, err))
				continue
			}
		}
		copied++
	}

	if !dryRun {
		if err := os.WriteFile(filepath.Join(dst, manifestName), []byte(buildManifest(src, dst, col, copied, copyErrs)), 0o644); err != nil {
			return err
		}
	}

	fmt.Printf("源目录: %s\n", src)
	fmt.Printf("扫描文件: %d，可用模板: %d，已复制: %d，跳过: %d\n",
		col.Files, len(col.Pocs), copied, len(col.Skipped))
	if len(col.Skipped) > 0 {
		fmt.Printf("跳过原因: %s\n", col.ReasonSummary())
	}
	if len(copyErrs) > 0 {
		fmt.Printf("复制失败 %d 个（详见清单）\n", len(copyErrs))
	}
	if dryRun {
		fmt.Println("（dry-run，未写入任何文件）")
	} else {
		fmt.Printf("清单: %s\n", filepath.Join(dst, manifestName))
	}
	return nil
}

// cleanRel 去掉路径每段首尾的空白，并丢弃空段。
//
// 只做这一点点规整：分类目录结构与文件名其余部分原样保留，导入仍然可比对。
func cleanRel(rel string) string {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	out := parts[:0]
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		out = append(out, seg)
	}
	return filepath.Join(out...)
}

// buildManifest 生成导入清单：可复核“哪些模板没进来、为什么”。
func buildManifest(src, dst string, col *poc.Collection, copied int, copyErrs []string) string {
	var b strings.Builder
	b.WriteString("# PoC 语料导入清单\n\n")
	if src == "" {
		b.WriteString("- 源目录：未提供（本清单由 `-manifest-only` 按当前目录就地重算）\n")
	} else {
		b.WriteString(fmt.Sprintf("- 源目录：`%s`\n", src))
	}
	b.WriteString(fmt.Sprintf("- 扫描文件：%d\n", col.Files))
	b.WriteString(fmt.Sprintf("- 可用模板：%d\n", len(col.Pocs)))
	b.WriteString(fmt.Sprintf("- 已复制：%d\n", copied))
	b.WriteString(fmt.Sprintf("- 跳过：%d\n\n", len(col.Skipped)))

	if len(col.Skipped) > 0 {
		b.WriteString("## 跳过的模板\n\n")
		b.WriteString("| 文件 | id | 原因 |\n|---|---|---|\n")
		skipped := append([]poc.Skip(nil), col.Skipped...)
		sort.SliceStable(skipped, func(i, j int) bool { return skipped[i].File < skipped[j].File })
		for _, s := range skipped {
			rel, err := filepath.Rel(src, s.File)
			if err != nil {
				rel = s.File
			}
			id := s.ID
			if id == "" {
				id = "-"
			}
			b.WriteString(fmt.Sprintf("| %s | %s | %s |\n", code(rel), code(id), s.Reason))
		}
		b.WriteString("\n")
	}

	b.WriteString("## 说明\n\n")
	b.WriteString("- 只有能被 Lscan 引擎执行的模板才会被复制；跳过的模板（OOB 反连、javascript、gopoc、校验失败）不会写进本目录。\n")
	if src != "" {
		b.WriteString("- 重新导入：`go run ./cmd/pocimport -src " + src + " -dst " + dst + "`。\n")
	}
	b.WriteString("- 就地重算清单：`go run ./cmd/pocimport -dst " + dst + " -manifest-only`。\n")
	if len(copyErrs) > 0 {
		b.WriteString("\n## 复制失败\n\n")
		for _, e := range copyErrs {
			b.WriteString("- " + code(e) + "\n")
		}
	}
	return b.String()
}

func code(s string) string {
	return "`" + strings.ReplaceAll(s, "`", "'") + "`"
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
