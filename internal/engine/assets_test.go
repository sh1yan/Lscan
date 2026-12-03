package engine

import (
	"testing"

	"Lscan/internal/plugin"
)

func TestAssetHostPort(t *testing.T) {
	cases := []struct {
		target string
		port   int
		host   string
		wantP  int
	}{
		{"10.0.0.5:8080", 8080, "10.0.0.5", 8080},
		{"10.0.0.5", 22, "10.0.0.5", 22},
		{"http://10.0.0.6", 0, "10.0.0.6", 80},
		{"https://10.0.0.7", 0, "10.0.0.7", 443},
		{"http://10.0.0.8:9090", 0, "10.0.0.8", 9090},
		{"", 0, "", 0},
	}
	for _, c := range cases {
		host, port := assetHostPort(plugin.Result{Target: c.target, Port: c.port})
		if host != c.host || port != c.wantP {
			t.Fatalf("target=%q port=%d -> (%q,%d)，期望 (%q,%d)", c.target, c.port, host, port, c.host, c.wantP)
		}
	}
}
