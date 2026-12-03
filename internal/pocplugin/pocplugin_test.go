package pocplugin

import (
	"testing"

	"Lscan/pkg/poc"
)

func newTestPlugin(pocs ...*poc.Poc) *Plugin {
	return &Plugin{col: &poc.Collection{Pocs: pocs}}
}

func mkPoc(id string, reqs ...string) *poc.Poc {
	return &poc.Poc{ID: id, Info: poc.Info{Name: id, Severity: "high", Requires: reqs}}
}

func TestGatedPocs(t *testing.T) {
	p := newTestPlugin(
		mkPoc("any"),
		mkPoc("spring", "spring"),
		mkPoc("nginx", "nginx"),
	)
	if got := len(p.gatedPocs(nil)); got != 3 {
		t.Fatalf("无技术栈时应全量放行，实际 %d", got)
	}
	got := p.gatedPocs([]string{"Spring Boot/2.7"})
	if len(got) != 2 {
		t.Fatalf("命中 spring 时应保留 2 条（无 requires + spring），实际 %d", len(got))
	}
	ids := map[string]bool{}
	for _, pc := range got {
		ids[pc.ID] = true
	}
	if !ids["any"] || !ids["spring"] || ids["nginx"] {
		t.Fatalf("门控结果错误: %v", ids)
	}
}

func TestSetTechIndexAndLookup(t *testing.T) {
	p := newTestPlugin(mkPoc("x"))
	p.SetTechIndex(map[string][]string{
		"http://127.0.0.1:80": {"nginx"},
	})
	if got := p.techsFor("http://127.0.0.1"); len(got) != 1 || got[0] != "nginx" {
		t.Fatalf("techsFor 默认端口归一化失败: %v", got)
	}
	if got := p.techsFor("https://127.0.0.1:443/"); len(got) != 0 {
		t.Fatalf("未命中应返回空: %v", got)
	}
	if p.Gated() != 0 {
		t.Fatalf("Gated 统计错误")
	}
}
