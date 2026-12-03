// Package external 提供"外部工具插件"能力：用一份 YAML 描述就能把任意命令行
// 扫描工具（nuclei、httpx、fscan、naabu、自研脚本……）接入 Lscan 的调度与结果体系。
//
// 约定：
//   - 工具输出 JSONL（每行一个 JSON 对象）时，字段会被映射成统一 Result；
//   - 工具只输出纯文本时（output: lines），每一行视为一条命中；
//   - 参数模板支持 {{host}} {{port}} {{target}} {{url}}，执行时按目标替换；
//   - 传入 input: json 时，会把目标信息以 JSON 写到工具 stdin。
//
// 这样"把别的工具优化为己用"只需要写 10 行 YAML，不用改 Lscan 源码。
package external

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/plugin"
	"gopkg.in/yaml.v3"
)

// Manifest 外部插件清单
type Manifest struct {
	Name          string   `yaml:"name"`
	Aliases       []string `yaml:"aliases"`
	Description   string   `yaml:"description"`
	Kind          string   `yaml:"kind"` // discovery | auth | vuln
	Ports         []int    `yaml:"ports"`
	DefaultInfo   bool     `yaml:"default_info"`
	DefaultAttack bool     `yaml:"default_attack"`
	Dangerous     bool     `yaml:"dangerous"`
	Tags          []string `yaml:"tags"`
	// Command 命令与参数模板，第一个元素是可执行文件
	Command []string `yaml:"command"`
	// Timeout 单目标超时（秒），默认 120
	Timeout int `yaml:"timeout"`
	// Input args（默认，参数替换）| json（目标 JSON 写入 stdin）
	Input string `yaml:"input"`
	// Output jsonl（默认）| lines
	Output string `yaml:"output"`
	// Severity lines 模式下的统一等级
	Severity string `yaml:"severity"`
}

// wrapper 把 Manifest 适配成 plugin.Plugin
type wrapper struct {
	m    Manifest
	meta plugin.Metadata
}

// Load 从目录加载全部 *.yaml/*.yml 外部插件并注册
func Load(dir string) ([]plugin.Plugin, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("读取外部插件目录失败 %s: %w", dir, err)
	}
	var out []plugin.Plugin
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		full := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(full)
		if err != nil {
			return nil, err
		}
		var m Manifest
		if err := yaml.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("解析外部插件 %s 失败: %w", full, err)
		}
		if err := m.validate(); err != nil {
			return nil, fmt.Errorf("外部插件 %s 非法: %w", full, err)
		}
		p := &wrapper{m: m, meta: m.toMetadata()}
		plugin.Register(p)
		out = append(out, p)
	}
	return out, nil
}

func (m *Manifest) validate() error {
	if m.Name == "" {
		return fmt.Errorf("缺少 name")
	}
	if len(m.Command) == 0 {
		return fmt.Errorf("缺少 command")
	}
	switch m.Kind {
	case "", "discovery", "auth", "vuln":
	default:
		return fmt.Errorf("kind 只能是 discovery/auth/vuln，当前 %q", m.Kind)
	}
	switch m.Output {
	case "", "jsonl", "lines":
	default:
		return fmt.Errorf("output 只能是 jsonl/lines，当前 %q", m.Output)
	}
	if m.Timeout <= 0 {
		m.Timeout = 120
	}
	if m.Input == "" {
		m.Input = "args"
	}
	if m.Output == "" {
		m.Output = "jsonl"
	}
	if m.Severity == "" {
		m.Severity = "info"
	}
	if m.Kind == "" {
		m.Kind = "discovery"
	}
	return nil
}

func (m *Manifest) toMetadata() plugin.Metadata {
	kind := plugin.Kind(m.Kind)
	return plugin.Metadata{
		Name:          m.Name,
		Aliases:       m.Aliases,
		Description:   firstNonEmpty(m.Description, "外部工具: "+m.Name),
		Kind:          kind,
		Ports:         m.Ports,
		DefaultInfo:   m.DefaultInfo,
		DefaultAttack: m.DefaultAttack,
		Dangerous:     m.Dangerous,
		RequiresPort:  len(m.Ports) > 0,
		Tags:          append([]string{"external"}, m.Tags...),
		Timeout:       time.Duration(m.Timeout) * time.Second,
	}
}

func (w *wrapper) Meta() plugin.Metadata { return w.meta }

// Run 执行外部命令并按 output 约定解析
func (w *wrapper) Run(c *plugin.Context) error {
	ctx := c.Ctx
	timeout := time.Duration(w.m.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := make([]string, 0, len(w.m.Command))
	args = append(args, w.m.Command[0])
	for _, a := range w.m.Command[1:] {
		args = append(args, w.expand(a, c))
	}

	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	if w.m.Input == "json" {
		payload, _ := json.Marshal(map[string]any{
			"target": c.Target.Addr(),
			"host":   c.Target.Host,
			"port":   c.Target.Port,
			"url":    c.Target.URL,
		})
		cmd.Stdin = bytes.NewReader(payload)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			c.Miss("[%s] %s 执行超时", w.m.Name, c.Target.Addr())
			return nil
		}
		c.Log.Debug("[%s] %s 执行失败: %v (%s)", w.m.Name, c.Target.Addr(), err, strings.TrimSpace(stderr.String()))
		return nil
	}
	w.parse(c, out)
	return nil
}

func (w *wrapper) expand(tpl string, c *plugin.Context) string {
	repl := strings.NewReplacer(
		"{{host}}", c.Target.Host,
		"{{port}}", strconv.Itoa(c.Target.Port),
		"{{target}}", c.Target.Addr(),
		"{{url}}", firstNonEmpty(c.Target.URL, defaultURL(c)),
	)
	return repl.Replace(tpl)
}

func defaultURL(c *plugin.Context) string {
	if c.Target.Port == 0 {
		return ""
	}
	return fmt.Sprintf("http://%s", c.Target.Addr())
}

func (w *wrapper) parse(c *plugin.Context, out []byte) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if w.m.Output == "lines" {
			c.Emit(plugin.Result{
				Target:   c.Target.Addr(),
				Plugin:   w.m.Name,
				Kind:     plugin.Kind(w.m.Kind),
				Severity: plugin.Severity(w.m.Severity),
				Title:    line,
			})
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			// 不是 JSON：当成纯文本命中处理，不丢数据
			c.Emit(plugin.Result{
				Target: c.Target.Addr(), Plugin: w.m.Name,
				Kind: plugin.Kind(w.m.Kind), Severity: plugin.Severity(w.m.Severity),
				Title: line,
			})
			continue
		}
		r := plugin.Result{
			Target:   firstAny(rec, "target", "host", "url", "matched-at"),
			Plugin:   w.m.Name, // 统一用插件名，具体模板/规则名保留在 Data 里
			Kind:     plugin.Kind(firstAny(rec, "kind", "type")),
			Severity: plugin.Severity(firstAny(rec, "severity", "level", "info.severity")),
			Title:    firstAny(rec, "title", "info.name", "name", "matcher"),
			Detail:   firstAny(rec, "detail", "description", "info.description", "matched-at", "error"),
			Data:     rec,
		}
		if r.Target == "" {
			r.Target = c.Target.Addr()
		}
		if r.Plugin == "" {
			r.Plugin = w.m.Name
		}
		if r.Kind == "" {
			r.Kind = plugin.Kind(w.m.Kind)
		}
		if r.Severity == "" {
			r.Severity = plugin.Severity(w.m.Severity)
		}
		if r.Title == "" {
			r.Title = w.m.Name + " 命中"
		}
		c.Emit(r)
	}
}

// firstAny 从 map 里按候选键取值，支持 "info.severity" 形式的嵌套路径
func firstAny(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := lookupPath(m, k)
		if !ok {
			continue
		}
		switch t := v.(type) {
		case string:
			if t != "" {
				return t
			}
		case map[string]any:
			if n, ok := t["name"].(string); ok && n != "" {
				return n
			}
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		}
	}
	return ""
}

// lookupPath 按点分路径取值
func lookupPath(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, seg := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = mm[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
