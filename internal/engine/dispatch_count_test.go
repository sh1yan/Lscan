package engine

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	// 注册内置插件（本包含有 engine 的测试需要真实的插件表来验证服务路由）
	_ "Lscan/internal/plugins"
)

// TestServiceRouteCountsPluginOnce 服务指纹把非标准端口路由到插件时，插件只能
// 被计一次。早期版本在 routeByService 里先 incPlugin，进 runPlugin 又加一次，
// 于是"插件执行 N 次"与报告 meta 都虚高（实测单个 SSH 端口报 2 次）。
func TestServiceRouteCountsPluginOnce(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.5\r\n"))
				_ = c.Close()
			}()
		}
	}()

	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	eng := newTestEngine(t,
		"-h", "127.0.0.1", "-p", port, "-np", "-satt",
		"-pocdir", t.TempDir(), "-oob-auto=false")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := eng.Run(ctx); err != nil {
		t.Fatalf("扫描失败: %v", err)
	}

	p := eng.Progress()
	if p.Plugins != 1 {
		t.Fatalf("端口 %s 被路由到一个插件，PluginsRan=%d（应为 1；服务路由重复计数会得到 2）", port, p.Plugins)
	}
}
