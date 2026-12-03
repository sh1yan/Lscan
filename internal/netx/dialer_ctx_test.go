package netx

import (
	"context"
	"testing"
	"time"
)

// 回归：Dial/DialUDP 过去用 context.Background()，调用方取消后拨号不会被中断。
func TestDialCtxHonorsCancellation(t *testing.T) {
	d, err := NewDialer(2*time.Second, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 已取消：不等 2s 超时就必须返回

	start := time.Now()
	if _, err := d.DialCtx(ctx, "192.0.2.1:80", 2*time.Second); err == nil {
		t.Fatal("已取消的 ctx 不应拨号成功")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("取消没有被及时响应，耗时 %s", elapsed)
	}

	start = time.Now()
	if _, err := d.DialUDPCtx(ctx, "192.0.2.1:161", 2*time.Second); err == nil {
		t.Fatal("已取消的 ctx 不应 UDP 拨号成功")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("UDP 取消没有被及时响应，耗时 %s", elapsed)
	}
}
