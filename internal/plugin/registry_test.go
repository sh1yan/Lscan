package plugin

import (
	"context"
	"testing"
)

type fakePlugin struct {
	name  string
	ports []int
	kind  Kind
}

func (f fakePlugin) Meta() Metadata {
	return Metadata{Name: f.name, Kind: f.kind, Ports: f.ports, RequiresPort: true}
}

func (f fakePlugin) Run(*Context) error { return nil }

func TestRegisterAndLookup(t *testing.T) {
	resetForTest()
	a := fakePlugin{name: "aaa", ports: []int{1}, kind: KindAuth}
	b := fakePlugin{name: "bbb", ports: []int{1, 2}, kind: KindVuln}
	Register(a)
	Register(b)

	if _, ok := Lookup("aaa"); !ok {
		t.Fatal("aaa 未注册成功")
	}
	if _, ok := Lookup("AAA"); !ok {
		t.Fatal("查找应大小写不敏感")
	}
	if _, ok := Lookup("nope"); ok {
		t.Fatal("不存在的插件被找到")
	}
	if got := len(All()); got != 2 {
		t.Fatalf("All() = %d", got)
	}
	if got := len(ByPort(1)); got != 2 {
		t.Fatalf("ByPort(1) = %d", got)
	}
	if got := len(ByPort(3)); got != 0 {
		t.Fatalf("ByPort(3) = %d", got)
	}
}

func TestRegisterReplace(t *testing.T) {
	resetForTest()
	Register(fakePlugin{name: "x", ports: []int{1}})
	Register(fakePlugin{name: "x", ports: []int{2}})
	if len(All()) != 1 {
		t.Fatal("同名插件应覆盖而不是追加")
	}
	if p, _ := Lookup("x"); p.Meta().Ports[0] != 2 {
		t.Fatal("覆盖后应使用新实现")
	}
}

func TestResolveAndExclude(t *testing.T) {
	resetForTest()
	Register(fakePlugin{name: "aaa"})
	Register(fakePlugin{name: "bbb"})
	if _, err := Resolve([]string{"aaa", "zzz"}); err == nil {
		t.Fatal("未知插件应报错")
	}
	got, err := Resolve([]string{"aaa", "bbb", "aaa"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("去重失败: %d", len(got))
	}
	if len(Exclude(got, []string{"aaa"})) != 1 {
		t.Fatal("Exclude 失败")
	}
}

func TestPortMap(t *testing.T) {
	resetForTest()
	Register(fakePlugin{name: "p1", ports: []int{80, 443}})
	Register(fakePlugin{name: "p2", ports: []int{80}})
	m := PortMap(All())
	if len(m[80]) != 2 || len(m[443]) != 1 {
		t.Fatalf("PortMap = %v", m)
	}
}

// 验证 Context 的便捷方法会把插件名/目标补全
func TestContextEmit(t *testing.T) {
	var got []Result
	c := &Context{emit: func(r Result) { got = append(got, r) }}
	cc := c.Clone(Metadata{Name: "demo"}, Target{Host: "1.2.3.4", Port: 80})
	cc.Auth("hit", "detail", map[string]any{"k": "v"})
	if len(got) != 1 {
		t.Fatal("Emit 未触发")
	}
	r := got[0]
	if r.Plugin != "demo" || r.Target != "1.2.3.4:80" || r.Kind != KindAuth || r.Severity != SeverityHigh {
		t.Fatalf("结果字段不正确: %+v", r)
	}
	if r.Key() == "" {
		t.Fatal("Key 为空")
	}
	_ = context.Background()
}
