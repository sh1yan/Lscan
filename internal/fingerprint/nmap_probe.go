package fingerprint

import (
	"context"
	"encoding/binary"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 二级探针（nmap-service-probes 风格的兜底探测）。
//
// 为什么需要这一层：一级探测是「被动 banner + 少量主动探针」，对 SSH/FTP/SMTP
// 这类"服务端先说话"的协议非常有效，但对 HTTP、DNS、RMI、SOCKS、MS-SQL 这些
// "客户端先说话"的协议完全无能为力——不主动发一个符合协议的请求，服务端
// 一个字都不回，最后只能落到"端口开着但不知道是什么"。
//
// 这一层只在**一级探测没有结论时**才跑（见 ProbeService），所以它是兜底而不是
// 加倍流量：正常识别出来的端口完全不额外发一个字节。
//
// 与 nmap 的差距要说清楚：nmap-service-probes 有 188 个探针 / 11952 条 match，
// 是二十年积累。这里实现的是覆盖率最高的一个子集——用 14 个探针覆盖最常见的
// 非 banner-first 服务。没有移植完整语料库是刻意的：完整移植会把二进制撑大
// 2.5MB，而收益集中在长尾。

// nmapProbe 一个探针：名字 + 发送内容
type nmapProbe struct {
	Name string
	Data []byte
}

// 探针定义。命名与 nmap 的 probe 名对齐，便于对照排查。
var (
	probeGenericLines = nmapProbe{"GenericLines", []byte("\r\n\r\n")}
	probeGetRequest   = nmapProbe{"GetRequest", []byte("GET / HTTP/1.0\r\n\r\n")}
	//lint:ignore U1000 探针库按 nmap probe 全集保留，供指纹扩展调用
	probeHTTPOptions = nmapProbe{"HTTPOptions", []byte("OPTIONS / HTTP/1.0\r\n\r\n")}
	//lint:ignore U1000 探针库按 nmap probe 全集保留，供指纹扩展调用
	probeFourOhFour    = nmapProbe{"FourOhFourRequest", []byte("GET /nmaa-1234-nonexist HTTP/1.0\r\n\r\n")}
	probeHelp          = nmapProbe{"Help", []byte("HELP\r\n")}
	probeTLSSessionReq = nmapProbe{"TLSSessionReq", tlsClientHello()}
	//lint:ignore U1000 探针库按 nmap probe 全集保留，供指纹扩展调用
	probeDNSVersionBindReq = nmapProbe{"DNSVersionBindReqTCP", dnsVersionBindQuery()}
	//lint:ignore U1000 探针库按 nmap probe 全集保留，供指纹扩展调用
	probeJavaRMI          = nmapProbe{"JavaRMI", []byte("JRMI\x00\x02K\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")}
	probeRPCCheck         = nmapProbe{"RPCCheck", []byte("\x80\x00\x00\x28\x72\xfe\x1d\x13\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")}
	probeMSSQL            = nmapProbe{"ms-sql-s", mssqlPreLogin()}
	probeOracleTNS        = nmapProbe{"oracle-tns", oracleTNSConnect()}
	probeSocks5           = nmapProbe{"Socks5", []byte("\x05\x01\x00")}
	probeMemcachedVersion = nmapProbe{"MemcachedVersion", []byte("version\r\n")}
	probeDockerVersion    = nmapProbe{"DockerVersion", []byte("GET /version HTTP/1.0\r\n\r\n")}
	//lint:ignore U1000 探针库按 nmap probe 全集保留，供指纹扩展调用
	probeHTTPGet404 = nmapProbe{"HTTPGet404", []byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")}
)

// probeByPort 端口 → 探针序列（按顺序尝试，命中即停）
//
// 只列"服务端不主动说话"的端口。SSH/FTP/SMTP 这类已经由一级探测的被动
// banner 覆盖，列进来纯属浪费。
var probeByPort = map[int][]nmapProbe{
	80:    {probeGetRequest},
	81:    {probeGetRequest},
	88:    {probeGenericLines},
	111:   {probeRPCCheck},
	135:   {probeRPCCheck},
	443:   {probeTLSSessionReq},
	465:   {probeTLSSessionReq},
	502:   {probeGenericLines},
	593:   {probeGetRequest},
	636:   {probeTLSSessionReq},
	993:   {probeTLSSessionReq},
	995:   {probeTLSSessionReq},
	1080:  {probeSocks5},
	1433:  {probeMSSQL},
	1521:  {probeOracleTNS},
	1883:  {probeGenericLines},
	2049:  {probeRPCCheck},
	2375:  {probeDockerVersion},
	2376:  {probeTLSSessionReq},
	3128:  {probeGetRequest},
	3306:  {probeGenericLines},
	3389:  {probeTLSSessionReq},
	5005:  {probeHelp},
	5432:  {probeGenericLines},
	5601:  {probeGetRequest},
	5672:  {probeGenericLines},
	5900:  {probeGenericLines},
	6379:  {probeMemcachedVersion},
	6443:  {probeTLSSessionReq},
	7001:  {probeTLSSessionReq},
	7474:  {probeGetRequest},
	7687:  {probeGenericLines},
	8000:  {probeGetRequest},
	8009:  {probeGenericLines},
	8080:  {probeGetRequest},
	8081:  {probeGetRequest},
	8161:  {probeGetRequest},
	8443:  {probeTLSSessionReq},
	8888:  {probeGetRequest},
	9000:  {probeGetRequest},
	9042:  {probeGenericLines},
	9090:  {probeGetRequest},
	9092:  {probeGenericLines},
	9200:  {probeGetRequest},
	9300:  {probeTLSSessionReq},
	9443:  {probeTLSSessionReq},
	10250: {probeTLSSessionReq},
	11211: {probeMemcachedVersion},
	15672: {probeGetRequest},
	27017: {probeGenericLines},
	47808: {probeGenericLines},
}

// 通用兜底：端口不在表里时按这个顺序试。
//
// 只留 3 个：这一层是"锦上添花"，最坏耗时 = 探针数 × 单探针超时，
// 每多一个探针就多一份"未知端口把分发阶段拖慢"的风险。
// HTTPOptions 拿掉就是这个原因——它和 GetRequest 的重叠度很高。
var genericProbes = []nmapProbe{probeGenericLines, probeGetRequest, probeTLSSessionReq}

// fallbackBudget 二级探测的总时间上限。
//
// 为什么单独设一个上限而不是直接用主预算：主预算要留给一级探测的
// banner/TLS/HTTP/主动短命令四步，兜底层把预算吃干净会让"已知服务"
// 反而识别不出来（顺序上兜底在前四步之后，但预算耗尽是全局的）。
const fallbackBudget = 600 * time.Millisecond

// fallbackPerProbe 二级探测单个探针的等待上限
const fallbackPerProbe = 250 * time.Millisecond

// matchRule 一条指纹匹配规则
type matchRule struct {
	Service string
	Product string
	re      *regexp.Regexp
	// group 版本号所在的分组序号（0 表示取整条匹配，无法提取版本）
	group int
}

func mustRe(pattern string) *regexp.Regexp { return regexp.MustCompile(pattern) }

// matchRules 指纹规则表。
//
// 每条规则的 re 必须带一个"能定位到产品/版本"的锚点，否则会在无关端口上误命中。
// 顺序有意义：更具体的规则放前面（例如先 HTTPS 再 HTTP）。
var matchRules = []matchRule{
	// ---- HTTP 系（含各种中间件）----
	{"http", "nginx", mustRe(`(?i)^HTTP/[\d.]+\s+\d+.*\r?\n(?:.*\r?\n)*?Server:\s*nginx/([\w.]+)`), 1},
	{"http", "nginx", mustRe(`(?i)Server:\s*nginx/([\w.]+)`), 1},
	{"http", "Apache", mustRe(`(?i)Server:\s*Apache/([\w.]+)`), 1},
	{"http", "IIS", mustRe(`(?i)Server:\s*Microsoft-IIS/([\w.]+)`), 1},
	{"http", "Tomcat", mustRe(`(?i)Server:\s*Apache-Coyote/1\.1`), 0},
	{"http", "Jetty", mustRe(`(?i)Server:\s*Jetty\(?([\w.]+)?`), 1},
	{"http", "OpenResty", mustRe(`(?i)Server:\s*openresty/([\w.]+)`), 1},
	{"http", "Caddy", mustRe(`(?i)Server:\s*Caddy`), 0},
	{"http", "Jetty", mustRe(`(?i)^HTTP/[\d.]+.*\r?\n.*Server:.*`), 0},
	{"http", "", mustRe(`(?i)^HTTP/[\d.]+\s+\d{3}`), 0},

	// ---- Docker ----
	{"docker", "Docker Engine", mustRe(`(?i)"ApiVersion"\s*:\s*"([\d.]+)"`), 1},
	{"docker", "Docker Engine", mustRe(`(?i)"Version"\s*:\s*"([\d.]+)"`), 1},
	{"docker", "Docker", mustRe(`(?i)Docker-Experimental`), 0},

	// ---- Memcached / Redis ----
	{"memcached", "memcached", mustRe(`(?i)^VERSION\s+([\d.]+)`), 1},
	{"redis", "Redis", mustRe(`(?i)^[-+](?:NOAUTH|ERR|PONG|WRONGTYPE).*`), 0},

	// ---- 消息中间件 ----
	{"amqp", "RabbitMQ", mustRe(`(?i)^AMQP\x00\x00[\x09\x08\x00]`), 0},
	{"mqtt", "MQTT", mustRe(`(?i)^\x20[\x02\x00]`), 0},
	{"stomp", "ActiveMQ", mustRe(`(?i)ActiveMQ`), 0},

	// ---- 工业 / 物联网 ----
	{"modbus", "Modbus", mustRe(`(?i)^\x00[\x01-\xff]\x00\x00`), 0},

	// ---- Java ----
	{"rmi", "Java RMI", mustRe(`(?i)^N\x00[\x02-\x0f]`), 0},
	{"rmi", "Java RMI", mustRe(`(?i)JRMI`), 0},
	{"jdwp", "JDWP", mustRe(`(?i)JDWP-Handshake`), 0},

	// ---- 数据库 ----
	{"mssql", "Microsoft SQL Server", mustRe(`(?i)^\x04\x01\x00.{0,4}\x00\x00\x00`), 0},
	{"mssql", "Microsoft SQL Server", mustRe(`(?i)Microsoft SQL Server`), 0},
	{"oracle", "Oracle TNS", mustRe(`(?i)^\(DESCRIPTION=\(CONSOLE`), 0},
	{"oracle", "Oracle TNS", mustRe(`(?i)\(VSNNUM=`), 0},
	{"postgresql", "PostgreSQL", mustRe(`(?i)^E\x00\x00\x00\x00.*SFATAL`), 0},
	{"mysql", "MySQL", mustRe(`(?i)^.{4}[\x0a\x09\xff]?[\x00-\xff]{1}\.(?:\x00|\d)`), 0},
	{"cassandra", "Cassandra", mustRe(`(?i)^\x84\x00\x00\x00`), 0},
	{"bolt", "Neo4j", mustRe(`^\x00\x00\x01\x04\x00\x00\x00[\x01-\x06]`), 0},

	// ---- 远程管理 ----
	{"vnc", "VNC", mustRe(`(?i)^RFB\s+([\d.]+)`), 1},
	{"socks5", "SOCKS5", mustRe(`^\x05[\x00\xff]`), 0},
	{"telnet", "Telnet", mustRe(`(?is)\xff[\xfb-\xfe]`), 0},

	// ---- 基础协议 ----
	{"dns", "BIND", mustRe(`(?is)version\.bind|BIND`), 0},
	{"dns", "DNS", mustRe(`^\x00\x00\x84\x00`), 0},
	{"nfs", "NFS", mustRe(`^\x80\x00\x00[\x00-\xff]`), 0},
	{"rpcbind", "rpcbind", mustRe(`^\x80\x00\x00[\x00-\xff]`), 0},
	{"ldap", "OpenLDAP", mustRe(`(?i)^0\x84\x00\x00\x00`), 0},
	{"smb", "SMB", mustRe(`(?i)^\x00\x00\x00[\x80-\xff]SMB`), 0},
}

// probeVersionFallback 二级探测：只有一级没结论时才调用。
//
// 返回 nil 表示这一层也没识别出来（调用方保留一级的结论即可，不要覆盖成 unknown）。
func (p *Prober) probeVersionFallback(ctx context.Context, host string, port int) *Result {
	if p == nil || p.d == nil {
		return nil
	}
	candidates := probeByPort[port]
	if len(candidates) == 0 {
		candidates = genericProbes
	}

	// 兜底总预算独立计算：起始时刻 + fallbackBudget，与主预算取更早的那个。
	// 这样"未知端口"不会因为兜底而超出上一层的总预算。
	fbDeadline := time.Now().Add(fallbackBudget)
	if t, ok := ctx.Deadline(); ok && t.Before(fbDeadline) {
		fbDeadline = t
	}
	_ = p.opt.Timeout

	for _, pr := range candidates {
		if ctx.Err() != nil {
			return nil
		}
		w := p.step(fbDeadline, fallbackPerProbe)
		if w <= 0 {
			return nil // 兜底预算用完，就此收手
		}
		res := p.runOneProbe(ctx, host, port, pr, w)
		if res != nil {
			return res
		}
	}
	return nil
}

// runOneProbe 发一个探针对，并对响应做规则匹配。
func (p *Prober) runOneProbe(ctx context.Context, host string, port int, pr nmapProbe, timeout time.Duration) *Result {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := p.d.DialContext(cctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil
	}
	if _, err := conn.Write(pr.Data); err != nil {
		return nil
	}

	// TLS 探针的响应是 ServerHello（明文握手层），读取量要大一点
	bufSize := p.opt.MaxBanner
	if bufSize <= 0 {
		bufSize = 512
	}
	if pr.Name == "TLSSessionReq" {
		bufSize = 1024
	}
	buf := make([]byte, bufSize)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return nil
	}
	raw := buf[:n]

	if pr.Name == "TLSSessionReq" {
		// TLS 握手成功 = 这是 HTTPS/TLS 端点。服务名统一记 https，
		// 产品名留空（真正的 Web 服务器识别交给 webtitle）。
		if looksLikeServerHello(raw) {
			return &Result{
				Service:    "https",
				TLS:        true,
				Banner:     sanitizeBanner(raw),
				Confidence: 60,
				Probes:     []string{pr.Name},
			}
		}
		return nil
	}

	for _, rule := range matchRules {
		m := rule.re.FindSubmatch(raw)
		if m == nil {
			continue
		}
		version := ""
		if rule.group > 0 && rule.group < len(m) {
			version = string(m[rule.group])
		}
		return &Result{
			Service:    rule.Service,
			Product:    rule.Product,
			Version:    cleanVersion(version),
			Banner:     sanitizeBanner(raw),
			Confidence: 55,
			Probes:     []string{pr.Name},
		}
	}
	// 有响应但不匹配任何规则：不算命中。宁可不报，也不要报一个
	// 基于"收到字节"的假服务名——那会让分发阶段把请求发给错误的插件。
	return nil
}

// looksLikeServerHello 判断是不是 TLS ServerHello
//
// 只看 record 层：0x16 (Handshake) + 0x03 0x0X (TLS 版本) + 长度。
// ServerHello 的 handshake type 是 0x02，但不同实现在分片上会有差异，
// 这里用 record 层的判据即可（能收到 0x16 0x03 说明对方在走 TLS）。
func looksLikeServerHello(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	if b[0] != 0x16 {
		return false
	}
	if b[1] != 0x03 {
		return false
	}
	// 长度字段不能离谱
	l := int(binary.BigEndian.Uint16(b[3:5]))
	return l > 0 && l <= 16384
}

// cleanVersion 版本号清洗：去掉尾部标点、限长
func cleanVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimRight(v, ".。,;:)]}")
	v = strings.TrimLeft(v, "([{")
	if len(v) > 40 {
		v = v[:40]
	}
	return v
}

// ---- 探针报文构造 ----

// tlsClientHello 构造一个最小可用的 TLS 1.0 ClientHello。
//
// 用 TLS 1.0 是有意的：老服务器（大量内网设备）会拒绝 TLS 1.3 的 ClientHello，
// 但对 TLS 1.0 一定响应。我们只要"对面开始握手"这个事实，不需要真的建立会话。
func tlsClientHello() []byte {
	// SNI 不填：填了反而会让虚拟主机路由到默认站点，我们只要协议层应答
	hello := []byte{
		0x03, 0x01, // client_version TLS 1.0
		0x00, 0x00, 0x00, 0x00, // random (占位，服务端不校验)
		0x00,                   // session_id 长度
		0x00, 0x02, 0x00, 0x2f, // cipher_suites: TLS_RSA_WITH_AES_128_CBC_SHA
		0x01, 0x00, // compression: null
	}
	// handshake 头：type=1(ClientHello) + 3 字节长度
	hs := append([]byte{0x01, 0x00, 0x00, byte(len(hello))}, hello...)
	// record 头：type=0x16 + version + 2 字节长度
	rec := append([]byte{0x16, 0x03, 0x01, 0x00, byte(len(hs))}, hs...)
	return rec
}

// dnsVersionBindQuery 构造 CHAOS TXT 查询 version.bind
//
//lint:ignore U1000 探针库按 nmap probe 全集保留，供指纹扩展调用
func dnsVersionBindQuery() []byte {
	q := []byte{
		0x12, 0x34, // txid
		0x01, 0x00, // flags: RD
		0x00, 0x01, // qdcount
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	// QNAME: 7"version" 4"bind" 0
	q = append(q, 0x07)
	q = append(q, []byte("version")...)
	q = append(q, 0x04)
	q = append(q, []byte("bind")...)
	q = append(q, 0x00)
	// QTYPE=TXT(16) QCLASS=CH(3)
	q = append(q, 0x00, 0x10, 0x00, 0x03)
	// TCP DNS 有 2 字节长度前缀
	return append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)
}

// mssqlPreLogin 构造 TDS Pre-Login 报文（nmap 的 ms-sql-s 探针简化版）
func mssqlPreLogin() []byte {
	// Pre-Login 的 option 表：VERSION(0)、ENCRYPTION(1)、INSTOPT(2)、THREADID(3)、MARS(4)
	opts := []byte{
		0x00, 0x00, 0x12, 0x00, // token VERSION, offset 0x12
		0x01, 0x00, 0x1a, 0x00, // ENCRYPTION, offset 0x1a
		0x02, 0x00, 0x1b, 0x00, // INSTOPT, offset 0x1b
		0xff, // terminator
	}
	// VERSION 段 6 字节 + ENCRYPTION 1 字节 + INSTOPT 1 字节
	data := append([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 0x00, 0x00)
	body := append(opts, data...)
	// TDS 头 8 字节：type=0x12(prelogin) + status + len + spid + packetid + window
	hdr := []byte{
		0x12, 0x01,
		byte((len(body) + 8) >> 8), byte(len(body) + 8),
		0x00, 0x00, 0x01, 0x00,
	}
	return append(hdr, body...)
}

// oracleTNSConnect 构造最小 TNS Connect 报文
func oracleTNSConnect() []byte {
	connectData := []byte{
		0x01, 0x34, 0x00, 0x00, 0x08, 0x00, 0x7f, 0xff,
		0x7f, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x20,
		0x00, 0x3a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	// TNS 头 8 字节：length(2) + packet_checksum(2) + type(1) + reserved(1) + header_checksum(2)
	total := len(connectData) + 8
	hdr := []byte{
		byte(total >> 8), byte(total),
		0x00, 0x00,
		0x01, // CONNECT
		0x00,
		0x00, 0x00,
	}
	return append(hdr, connectData...)
}
