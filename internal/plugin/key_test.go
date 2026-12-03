package plugin

import "testing"

// Key 是结果去重的唯一依据：不同命中绝不允许撞 key。
//
// 旧实现用 fmt.Sprintf("%s|%d|%s|%s|%s") 直接拼字段，Title/Detail 里带 "|"
// 就能让两条完全不同的命中算成同一条，其中一条被 Sink 静默丢弃。
func TestKeyIsInjective(t *testing.T) {
	a := Result{Target: "10.0.0.1:80", Port: 80, Plugin: "webtitle",
		Title: "a|b", Detail: "c"}
	b := Result{Target: "10.0.0.1:80", Port: 80, Plugin: "webtitle",
		Title: "a", Detail: "b|c"}
	if a.Key() == b.Key() {
		t.Fatalf("不同命中撞了同一个 key: %q", a.Key())
	}

	// 引号/换行同样不能造出相同的 key
	c := Result{Target: `10.0.0.1:80"`, Port: 80, Plugin: "p", Title: "t"}
	d := Result{Target: `10.0.0.1:80`, Port: 80, Plugin: "p", Title: `t"`}
	if c.Key() == d.Key() {
		t.Fatalf("引号位置不同却撞 key: %q", c.Key())
	}
}

func TestKeyStableForSameResult(t *testing.T) {
	r := Result{Target: "h:1", Port: 1, Plugin: "p", Title: "t", Detail: "d"}
	first := r.Key()
	if first == "" {
		t.Fatal("Key 为空")
	}
	// 同内容的不同实例必须给出同一个 key（去重靠它，不是靠指针）
	r2 := Result{Target: "h:1", Port: 1, Plugin: "p", Title: "t", Detail: "d"}
	if r2.Key() != first {
		t.Fatalf("同内容结果 key 不一致: %q vs %q", r2.Key(), first)
	}
	// 带 url 的结果与不带 url 的不能相同
	r3 := r
	r3.Data = map[string]any{"url": "http://h/" + "a"}
	if r3.Key() == first {
		t.Fatal("带 url 的 key 与不带 url 的相同，URL 模式会互相吞掉")
	}
}
