package netx

import (
	"strings"
	"testing"
	"time"
)

// TestTargetsArePrivate 私网/回环/链路本地判定（含 IPv6 与 host:port 形式）
func TestTargetsArePrivate(t *testing.T) {
	private := [][]string{
		{"10.0.0.1"},
		{"10.1.2.3", "172.16.5.4", "172.31.255.254", "192.168.1.1"},
		{"127.0.0.1", "::1", "169.254.1.1", "fc00::1", "fd12:3456::1"},
		{"10.0.0.5:8080"}, // 带端口也要能剥掉再判断
	}
	for _, hosts := range private {
		if !targetsArePrivate(hosts) {
			t.Fatalf("%v 应判定为私网", hosts)
		}
	}
	public := [][]string{
		{"8.8.8.8"},
		{"192.168.1.1", "1.1.1.1"},
		{"2001:db8::1"},
		{"example.com"},
		{"172.32.0.1"}, // 172.32 不在 172.16/12 内
	}
	for _, hosts := range public {
		if targetsArePrivate(hosts) {
			t.Fatalf("%v 不应判定为私网", hosts)
		}
	}
}

// TestDeriveSpeedProfileClass 档位判定：auto 按目标性质、显式值优先。
func TestDeriveSpeedProfileClass(t *testing.T) {
	cases := []struct {
		name    string
		profile string
		hosts   []string
		want    string
		budget  time.Duration
	}{
		{"auto-私网", "auto", []string{"10.0.0.1", "192.168.1.2"}, "lan", 120 * time.Second},
		{"auto-公网", "auto", []string{"8.8.8.8"}, "wan", 300 * time.Second},
		{"显式 metro", "metro", []string{"10.0.0.1"}, "metro", 180 * time.Second},
		{"显式 WAN 大小写", "WAN", []string{"10.0.0.1"}, "wan", 300 * time.Second},
		{"空值按 auto", "", []string{"127.0.0.1"}, "lan", 120 * time.Second},
	}
	for _, c := range cases {
		p := deriveSpeedProfile(c.profile, c.hosts, 1000, 1000, 2*time.Second, 0)
		if p.Class != c.want {
			t.Fatalf("%s: class=%s, want %s", c.name, p.Class, c.want)
		}
		if p.Budget != c.budget {
			t.Fatalf("%s: budget=%s, want %s", c.name, p.Budget, c.budget)
		}
	}
}

// TestDeriveSpeedProfileRateAndConcurrency 速率由「探测数 ÷ 预算」反推并夹到档位区间，
// 并发 = 速率×超时×1.2+32，且受 -tps 与 8192 硬上限约束。
func TestDeriveSpeedProfileRateAndConcurrency(t *testing.T) {
	hosts := []string{"10.0.0.1"}
	cases := []struct {
		name       string
		profile    string
		probes     int64
		threads    int
		timeout    time.Duration
		userRate   int
		wantCPS    int
		wantRate   int
		wantConc   int
		wantPacing bool
	}{
		{"lan 全端口", "auto", 65535, 1000, 2 * time.Second, 0, 547, 547, 1000, true},
		{"lan 速率上限", "lan", 10_000_000, 20000, 2 * time.Second, 0, 4000, 4000, 8192, true},
		{"wan 全端口", "wan", 65535, 1000, 2 * time.Second, 0, 219, 219, 557, true},
		{"metro 少量端口取下界", "metro", 10, 500, 2 * time.Second, 0, 200, 200, 500, true},
		{"用户 -tps 是天花板", "lan", 1000, 10, 2 * time.Second, 0, 300, 300, 10, true},
		{"用户 -rate 优先", "lan", 65535, 1000, 2 * time.Second, 500, 547, 500, 1000, false},
		{"timeout 未设按 1s", "lan", 1000, 1000, 0, 0, 300, 300, 392, true},
	}
	for _, c := range cases {
		p := deriveSpeedProfile(c.profile, hosts, c.probes, c.threads, c.timeout, c.userRate)
		if p.CPS != c.wantCPS {
			t.Fatalf("%s: cps=%d, want %d", c.name, p.CPS, c.wantCPS)
		}
		if p.Rate != c.wantRate {
			t.Fatalf("%s: rate=%d, want %d", c.name, p.Rate, c.wantRate)
		}
		if p.Concurrency != c.wantConc {
			t.Fatalf("%s: concurrency=%d, want %d", c.name, p.Concurrency, c.wantConc)
		}
		if p.Pacing != c.wantPacing {
			t.Fatalf("%s: pacing=%v, want %v", c.name, p.Pacing, c.wantPacing)
		}
	}
}

// TestSpeedProfileString 启动日志要求一行打印档位、预算、速率、并发。
func TestSpeedProfileString(t *testing.T) {
	p := deriveSpeedProfile("auto", []string{"10.0.0.1"}, 1000, 100, 2*time.Second, 0)
	s := p.String()
	for _, want := range []string{"档位 lan", "预算 2m0s", "速率 300/s", "并发 100"} {
		if !strings.Contains(s, want) {
			t.Fatalf("档位日志缺少 %q: %s", want, s)
		}
	}
}
