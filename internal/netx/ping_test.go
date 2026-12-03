package netx

import (
	"net"
	"net/http"
	"testing"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// 回归：只按 Seq 匹配、不校验 ICMP ID 时，同机其它进程的回包会把死主机判成存活。
func TestPingerIgnoresForeignID(t *testing.T) {
	p := &Pinger{network: "ip4:icmp", id: 4242, waiters: make(map[int]chan net.IP)}
	ch := make(chan net.IP, 1)
	p.waiters[7] = ch

	// 别的进程（ID 不同）的 echo reply，Seq 撞上也不能消费 waiter
	p.handlePacket(echoReply(t, 999, 7), &net.IPAddr{IP: net.ParseIP("10.0.0.1")})
	select {
	case ip := <-ch:
		t.Fatalf("ID 不匹配的回包被当成了命中: %v", ip)
	default:
	}
	if _, ok := p.waiters[7]; !ok {
		t.Fatal("ID 不匹配不应删除 waiter")
	}

	// 自己的回包正常投递
	p.handlePacket(echoReply(t, 4242, 7), &net.IPAddr{IP: net.ParseIP("10.0.0.9")})
	select {
	case ip := <-ch:
		if !ip.Equal(net.ParseIP("10.0.0.9")) {
			t.Fatalf("投递的来源地址错误: %v", ip)
		}
	default:
		t.Fatal("自己的回包没有被投递")
	}
	if _, ok := p.waiters[7]; ok {
		t.Fatal("命中后 waiter 应被清理")
	}
}

func echoReply(t *testing.T, id, seq int) []byte {
	t.Helper()
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEchoReply,
		Code: 0,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("lscan-ping")},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		t.Fatalf("构造 ICMP 报文失败: %v", err)
	}
	return b
}

// 回归：iso-8859-1 分支的 `&& false` 死条件会让 GBK 页面永远不解码。
func TestNeedGBK(t *testing.T) {
	if needGBK("plain ascii", []byte("<title>plain</title>"), nil) {
		t.Fatal("纯 ASCII 不应走 GBK 解码")
	}
	h := http.Header{"Content-Type": {"text/html; charset=gbk"}}
	if !needGBK("中文标题", []byte("<title>中文</title>"), h) {
		t.Fatal("Content-Type 声明 gbk 时应解码")
	}
	if !needGBK("中文", []byte(`<meta charset="gb2312"><title>中文</title>`), nil) {
		t.Fatal("meta charset=gb2312 时应解码")
	}
}
