package plugins

import (
	"context"
	"net"
	"testing"
	"time"

	"Lscan/pkg/gosnmp"

	"Lscan/internal/config"
	"Lscan/internal/logging"
	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

// ---- 极简 BER 读取，仅用于从请求里取 request-id ----

func readTLV(b []byte, off int) (tag byte, val []byte, next int, ok bool) {
	if off+2 > len(b) {
		return 0, nil, 0, false
	}
	tag = b[off]
	off++
	l := int(b[off])
	off++
	if l&0x80 != 0 { // 长格式长度
		n := l & 0x7f
		if n == 0 || off+n > len(b) {
			return 0, nil, 0, false
		}
		l = 0
		for i := 0; i < n; i++ {
			l = l<<8 | int(b[off+i])
		}
		off += n
	}
	if off+l > len(b) {
		return 0, nil, 0, false
	}
	return tag, b[off : off+l], off + l, true
}

// parseSNMPRequestID 从 v2c GetRequest 中取 request-id
func parseSNMPRequestID(pkt []byte) (int, bool) {
	_, msg, _, ok := readTLV(pkt, 0) // 外层 SEQUENCE
	if !ok {
		return 0, false
	}
	off := 0
	_, _, next, ok := readTLV(msg, off) // version
	if !ok {
		return 0, false
	}
	off = next
	_, _, next, ok = readTLV(msg, off) // community
	if !ok {
		return 0, false
	}
	off = next
	tag, pdu, _, ok := readTLV(msg, off) // PDU
	if !ok || tag != 0xa0 {
		return 0, false
	}
	_, v, _, ok := readTLV(pdu, 0) // request-id
	if !ok {
		return 0, false
	}
	id := 0
	for _, c := range v {
		id = id<<8 | int(c)
	}
	return id, true
}

// startSNMPResponder 起一个本地 SNMP v2c 应答器，对任意请求回 sysDescr/sysName
func startSNMPResponder(t *testing.T) (addr string, port int) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			reqID, ok := parseSNMPRequestID(buf[:n])
			if !ok {
				continue
			}
			resp := &gosnmp.SnmpPacket{
				Version:   gosnmp.Version2c,
				Community: "public",
				PDUType:   gosnmp.GetResponse,
				RequestID: uint32(reqID),
				Variables: []gosnmp.SnmpPDU{
					{Name: oidSysDescr, Type: gosnmp.OctetString, Value: "Linux lscan-test 5.10.0"},
					{Name: oidSysName, Type: gosnmp.OctetString, Value: "lscan-test"},
				},
			}
			out, err := resp.MarshalMsg()
			if err != nil {
				continue
			}
			_, _ = conn.WriteToUDP(out, src)
		}
	}()
	udpAddr := conn.LocalAddr().(*net.UDPAddr)
	return udpAddr.String(), udpAddr.Port
}

// TestSNMPProbeUsesInjectedConn 验证 SNMP 探测经 c.Dialer 建立 UDP 连接并正常解析响应
func TestSNMPProbeUsesInjectedConn(t *testing.T) {
	_, port := startSNMPResponder(t)

	log := logging.New(5, true, false)
	dialer, err := netx.NewDialer(time.Second, "", 0) // 直连
	if err != nil {
		t.Fatal(err)
	}
	target := plugin.Target{Host: "127.0.0.1", Port: port}
	c := plugin.NewContext(context.Background(), target, &config.Config{Timeout: time.Second}, log, dialer, nil, nil, nil).
		Clone(plugin.Metadata{Name: "snmp"}, target)

	ok, data, err := snmpProbe(c, port, "public")
	if err != nil {
		t.Fatalf("探测出错: %v", err)
	}
	if !ok {
		t.Fatalf("应判定为命中 (err=%v data=%v)", err, data)
	}
	if got, _ := data["sysdescr"].(string); got != "Linux lscan-test 5.10.0" {
		t.Fatalf("sysDescr 解析错误: %q", got)
	}
	if got, _ := data["sysname"].(string); got != "lscan-test" {
		t.Fatalf("sysName 解析错误: %q", got)
	}
}

// TestSNMPSilentTarget 目标不响应时应超时返回而非挂死
func TestSNMPSilentTarget(t *testing.T) {
	log := logging.New(0, true, true)
	dialer, _ := netx.NewDialer(200*time.Millisecond, "", 0)
	target := plugin.Target{Host: "127.0.0.1", Port: 1}
	c := plugin.NewContext(context.Background(), target, &config.Config{Timeout: 200 * time.Millisecond}, log, dialer, nil, nil, nil).
		Clone(plugin.Metadata{Name: "snmp"}, target)

	start := time.Now()
	ok, _, _ := snmpProbe(c, 1, "public")
	if ok {
		t.Fatal("无响应不应命中")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("超时保护失效: %s", elapsed)
	}
}
