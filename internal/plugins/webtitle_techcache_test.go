package plugins

import (
	"testing"

	"Lscan/pkg/webtech"
)

func TestTechCacheReuse(t *testing.T) {
	m := webtech.Material{
		HeaderBlock: "Server: nginx/1.24.0\r\n",
		Title:       "test",
		Body:        []byte("<html>wp-content</html>"),
		Header:      map[string]string{"server": "nginx/1.24.0"},
	}
	k1 := techCacheKey("http://10.0.0.5:80", m)
	k2 := techCacheKey("http://10.0.0.5:80", m)
	if k1 != k2 {
		t.Fatal("相同素材的摘要必须稳定")
	}
	// 正文变化必须换 key
	m2 := m
	m2.Body = []byte("<html>changed</html>")
	if techCacheKey("http://10.0.0.5:80", m2) == k1 {
		t.Fatal("正文变化后摘要应变化")
	}
	// 不同 origin 必须分开
	if techCacheKey("http://10.0.0.6:80", m) == k1 {
		t.Fatal("不同 origin 的摘要应不同")
	}

	db, err := webtech.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	first := matchTechCached(db, "http://10.0.0.5:80", m)
	if len(first) == 0 {
		t.Fatal("测试素材应命中至少一条指纹规则")
	}
	second := matchTechCached(db, "http://10.0.0.5:80", m)
	if len(second) != len(first) {
		t.Fatalf("缓存命中后结果不一致: %d vs %d", len(first), len(second))
	}
}
