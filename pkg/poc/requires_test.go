package poc

import "testing"

func parseOne(t *testing.T, src string) *Poc {
	t.Helper()
	p, err := Parse([]byte(src), "x.yaml")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	return p
}

func TestRequiresParsing(t *testing.T) {
	p := parseOne(t, `id: a
info:
  name: A
  severity: high
  requires: "Spring, jQuery<3.5"
rules:
  r0:
    request: {method: GET, path: /}
    expression: "true"
expression: r0()
`)
	if len(p.Info.Requires) != 2 || p.Info.Requires[0] != "spring" || p.Info.Requires[1] != "jquery<3.5" {
		t.Fatalf("requires 解析错误: %v", p.Info.Requires)
	}

	p = parseOne(t, `id: b
info:
  name: B
  severity: low
  requires: [thinkphp, nginx]
  requires-mode: opportunistic
rules:
  r0:
    request: {method: GET, path: /}
    expression: "true"
expression: r0()
`)
	if len(p.Info.Requires) != 2 || p.Info.RequiresMode != "opportunistic" {
		t.Fatalf("requires 列表/模式解析错误: %v %q", p.Info.Requires, p.Info.RequiresMode)
	}
}

func TestRequireContext(t *testing.T) {
	p := parseOne(t, `id: gate
info:
  name: Gate
  severity: high
  requires: spring
rules:
  r0:
    request: {method: GET, path: /}
    expression: "true"
expression: r0()
`)
	cases := []struct {
		name  string
		techs []string
		want  bool
	}{
		{"未知技术栈放行", nil, true},
		{"命中", []string{"Spring Boot/2.7", "Nginx"}, true},
		{"明确不匹配则跳过", []string{"Nginx/1.25"}, false},
	}
	for _, c := range cases {
		if got, _ := p.RequireContext(c.techs); got != c.want {
			t.Fatalf("%s: RequireContext(%v) = %v, 期望 %v", c.name, c.techs, got, c.want)
		}
	}

	// opportunistic 模式不因不匹配而跳过
	p.Info.RequiresMode = "opportunistic"
	if ok, _ := p.RequireContext([]string{"Nginx"}); !ok {
		t.Fatal("opportunistic 模式应放行")
	}
}

func TestSplitRequire(t *testing.T) {
	cases := []struct {
		in            string
		name, op, ver string
	}{
		{"spring", "spring", "", ""},
		{"jquery<3.5", "jquery", "<", "3.5"},
		{"thinkphp>=5.0", "thinkphp", ">=", "5.0"},
		{"nginx==1.2", "nginx", "==", "1.2"},
	}
	for _, c := range cases {
		n, o, v := SplitRequire(c.in)
		if n != c.name || o != c.op || v != c.ver {
			t.Fatalf("SplitRequire(%q) = %q,%q,%q", c.in, n, o, v)
		}
	}
}
