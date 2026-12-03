package plugin

import (
	"fmt"
	"sort"
	"strings"
)

var (
	registry = make(map[string]Plugin)
	ordered  []Plugin
)

// Register 注册插件。通常在插件文件的 init() 中调用。
// 同一个 Name 重复注册会覆盖（便于外部插件替换内置实现），并打印警告由调用方决定是否处理。
func Register(p Plugin) {
	if p == nil {
		panic("plugin: nil plugin")
	}
	m := p.Meta()
	if m.Name == "" {
		panic("plugin: empty name")
	}
	name := strings.ToLower(m.Name)

	registerMu.Lock()
	defer registerMu.Unlock()
	if _, exists := registry[name]; exists {
		// 覆盖同名插件：保留注册顺序，替换实现
		for i, old := range ordered {
			if strings.ToLower(old.Meta().Name) == name {
				ordered[i] = p
				break
			}
		}
		registry[name] = p
		return
	}
	registry[name] = p
	ordered = append(ordered, p)
}

// MustReplace 注册并强制替换同名插件，返回是否发生了替换
func MustReplace(p Plugin) bool {
	name := strings.ToLower(p.Meta().Name)
	registerMu.RLock()
	_, exists := registry[name]
	registerMu.RUnlock()
	Register(p)
	return exists
}

// Lookup 按名称或别名查找插件
func Lookup(name string) (Plugin, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	registerMu.RLock()
	defer registerMu.RUnlock()
	if p, ok := registry[name]; ok {
		return p, true
	}
	for _, p := range ordered {
		if p.Meta().Matches(name) {
			return p, true
		}
	}
	return nil, false
}

// All 返回全部插件（按注册顺序）
func All() []Plugin {
	registerMu.RLock()
	defer registerMu.RUnlock()
	out := make([]Plugin, len(ordered))
	copy(out, ordered)
	return out
}

// Names 返回全部插件名（排序后）
func Names() []string {
	all := All()
	names := make([]string, 0, len(all))
	for _, p := range all {
		names = append(names, p.Meta().Name)
	}
	sort.Strings(names)
	return names
}

// ByPort 返回关心该端口的所有插件，保持注册顺序
func ByPort(port int) []Plugin {
	all := All()
	var out []Plugin
	for _, p := range all {
		m := p.Meta()
		if m.Kind == KindSurvival || m.Kind == KindPortscan {
			continue
		}
		for _, pp := range m.Ports {
			if pp == port {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// ByUDPPort 返回关心该 UDP 端口的插件
func ByUDPPort(port int) []Plugin {
	all := All()
	var out []Plugin
	for _, p := range all {
		for _, pp := range p.Meta().UDPPorts {
			if pp == port {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// Defaults 返回指定模式下默认启用的插件
func Defaults(mode string) []Plugin {
	all := All()
	var out []Plugin
	for _, p := range all {
		m := p.Meta()
		if m.Kind == KindSurvival || m.Kind == KindPortscan {
			continue
		}
		if m.Dangerous {
			continue
		}
		switch mode {
		case "info":
			if m.DefaultInfo {
				out = append(out, p)
			}
		case "attack":
			if m.DefaultAttack {
				out = append(out, p)
			}
		default:
			out = append(out, p)
		}
	}
	return out
}

// Resolve 把 -m 传入的插件名列表解析为插件集合，遇到未知名称报错
func Resolve(names []string) ([]Plugin, error) {
	var out []Plugin
	seen := make(map[string]struct{}, len(names))
	var unknown []string
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		p, ok := Lookup(n)
		if !ok {
			unknown = append(unknown, n)
			continue
		}
		key := strings.ToLower(p.Meta().Name)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("未知插件: %s（可用 -modules 查看）", strings.Join(unknown, ", "))
	}
	return out, nil
}

// Exclude 从插件集合中剔除指定名称
func Exclude(plugins []Plugin, names []string) []Plugin {
	if len(names) == 0 {
		return plugins
	}
	drop := make(map[string]struct{}, len(names))
	for _, n := range names {
		if p, ok := Lookup(n); ok {
			drop[strings.ToLower(p.Meta().Name)] = struct{}{}
		} else {
			drop[strings.ToLower(strings.TrimSpace(n))] = struct{}{}
		}
	}
	out := make([]Plugin, 0, len(plugins))
	for _, p := range plugins {
		if _, ok := drop[strings.ToLower(p.Meta().Name)]; ok {
			continue
		}
		out = append(out, p)
	}
	return out
}

// PortMap 生成 端口→插件 的分发表
func PortMap(plugins []Plugin) map[int][]Plugin {
	m := make(map[int][]Plugin)
	for _, p := range plugins {
		for _, port := range p.Meta().Ports {
			m[port] = append(m[port], p)
		}
	}
	return m
}
