package brute

import (
	"context"
	"testing"

	"Lscan/internal/netx"
)

// 回归：Run 不再预展开 users×passes，必须仍然覆盖全部组合且不重不漏。
func TestRunCoversCartesian(t *testing.T) {
	l := netx.NewLimiter(1000)
	defer l.Close()
	e := New(l)

	users := []string{"u1", "u2", "u3"}
	passes := []string{"p1", "p2", "p3", "p4"}
	seen := map[Credential]int{}
	res := e.Run(context.Background(), users, passes, Options{Threads: 1}, func(_ context.Context, c Credential) (bool, map[string]any, error) {
		seen[c]++
		return false, nil, nil
	})
	if res.Tried != len(users)*len(passes) {
		t.Fatalf("Tried=%d, want %d", res.Tried, len(users)*len(passes))
	}
	if len(seen) != len(users)*len(passes) {
		t.Fatalf("覆盖 %d 组，want %d", len(seen), len(users)*len(passes))
	}
	for _, u := range users {
		for _, p := range passes {
			if seen[Credential{User: u, Pass: p}] != 1 {
				t.Fatalf("组合 %s/%s 没有恰好尝试一次", u, p)
			}
		}
	}
}
