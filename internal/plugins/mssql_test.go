package plugins

import (
	"testing"
	"time"
)

// TestMssqlConfigHasProtocols 防止回归：msdsn.Config 直接构造时必须显式给
// Protocols，否则 go-mssqldb 的 dialConnection 会返回 (nil, nil)，随后
// newTimeoutConn(nil) 在第一次写包时空指针崩溃（整进程 SIGSEGV）。
func TestMssqlConfigHasProtocols(t *testing.T) {
	cfg := mssqlConfig("127.0.0.1", 1433, "sa", "Passw0rd!", 3*time.Second)
	if len(cfg.Protocols) == 0 {
		t.Fatal("msdsn.Config.Protocols 不能为空：缺省会让驱动返回 nil conn 并 panic")
	}
	if cfg.Protocols[0] != "tcp" {
		t.Fatalf("默认协议应为 tcp，实际 %v", cfg.Protocols)
	}
	if cfg.DialTimeout != 3*time.Second || cfg.ConnTimeout != 3*time.Second {
		t.Fatalf("超时未透传: dial=%s conn=%s", cfg.DialTimeout, cfg.ConnTimeout)
	}
}
