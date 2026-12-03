package fingerprint

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// 探测标识（写入 Result.Probes）
// ---------------------------------------------------------------------------

const (
	probeBanner = "banner"
	probeTLS    = "tls"
	probeHTTP   = "http"
)

// detection 单条识别结论
type detection struct {
	service    string
	product    string
	version    string
	confidence int
	banner     string // 命中时的原始取证片段（可选）
}

// ---------------------------------------------------------------------------
// 端口 hint 归一化
// ---------------------------------------------------------------------------

// hintAliases 把 portdb 的写法（含 detailedlist 里的长描述）映射到
// 归一化服务名。没有映射的端口一律视为「未知」，不参与端口兜底，
// 避免 eforward / "WAP connectionless session service" 这类噪音进结果。
var hintAliases = map[string]string{
	// 远程登录 / 文件
	"ssh": "ssh", "ssh-alt": "ssh", "secure shell": "ssh",
	"telnet": "telnet",
	"ftp":    "ftp", "ftp-data": "ftp", "ftps": "ftp", "file transfer [control]": "ftp",
	"sftp": "sftp",
	// 邮件
	"smtp": "smtp", "smtps": "smtp", "submission": "smtp", "simple mail transfer": "smtp",
	"pop3": "pop3", "pop3s": "pop3", "post office protocol - version 3": "pop3",
	"imap": "imap", "imap4": "imap", "imaps": "imap",
	"internet message access protocol": "imap",
	// web
	"http": "http", "www": "http", "web": "http", "http-alt": "http",
	"http-proxy": "http", "https-proxy": "http", "webcache": "http", "squid": "http",
	"https": "https", "https-alt": "https", "ssl": "https", "tls": "https",
	// 缓存 / 数据
	"redis":     "redis",
	"memcached": "memcached",
	"mysql":     "mysql", "mariadb": "mysql",
	"mssql": "mssql", "sql server": "mssql", "ms-sql-s": "mssql",
	"microsoft-sql-server": "mssql", "microsoft sql server": "mssql",
	"postgresql": "postgresql", "postgres": "postgresql", "psql": "postgresql",
	"postgres database server": "postgresql",
	"mongodb":                  "mongodb", "mongo": "mongodb",
	"elasticsearch": "elasticsearch", "elastic": "elasticsearch",
	"zookeeper": "zookeeper", "zookeeper client port": "zookeeper",
	// 远程桌面 / 目录
	"rdp": "rdp", "ms-wbt-server": "rdp", "ms terminal server": "rdp",
	"terminal services": "rdp",
	"smb":               "smb", "microsoft-ds": "smb", "netbios-ssn": "smb",
	"netbios": "netbios",
	"ldap":    "ldap", "ldaps": "ldap",
	"lightweight directory access protocol / internet locator service (ils)": "ldap",
	"vnc": "vnc", "vnc server": "vnc", "vnc virtual network computing": "vnc",
	// 其他常见内网服务
	"docker": "docker",
	"rtsp":   "rtsp", "real time stream control protocol": "rtsp",
	"mqtt":   "mqtt",
	"amqp":   "amqp",
	"socks5": "socks5", "socks": "socks5", "socks5 proxy": "socks5",
	"socks / w32.beagle.ab trojan": "socks5",
	"kerberos":                     "kerberos", "dns": "dns", "snmp": "snmp", "nfs": "nfs",
	"rsync": "rsync", "nntp": "nntp", "whois": "whois", "tftp": "tftp",
	"git": "git", "openvpn": "openvpn", "ipsec": "ipsec", "rpc": "rpc",
	"radius": "radius", "vmware": "vmware", "vmware web access": "vmware",
	"teamviewer": "teamviewer", "minecraft": "minecraft",
	"upnp": "upnp", "unpn": "upnp", "cpanel": "cpanel", "tor": "tor", "i2p": "i2p",
}

// normalizeHint 返回归一化服务名，无法识别返回 ""。
func normalizeHint(hint string) string {
	k := strings.ToLower(strings.TrimSpace(hint))
	if k == "" || k == "unknown" {
		return ""
	}
	if v, ok := hintAliases[k]; ok {
		return v
	}
	return ""
}

// bannerfulHintPorts / 协议分类
func isBannerfulHint(svc string) bool {
	switch svc {
	case "ssh", "ftp", "sftp", "smtp", "pop3", "imap", "telnet",
		"mysql", "mssql", "vnc", "rtsp", "mongodb":
		return true
	}
	return false
}

// isOwnProtocolHint 标记「服务端不一定出声、但有自己的短命令握手」的协议：
// 这类端口 banner 为空时直接走主动探测，不再空等 TLS/HTTP。
func isOwnProtocolHint(svc string) bool {
	switch svc {
	case "ssh", "ftp", "sftp", "smtp", "pop3", "imap", "telnet",
		"redis", "memcached", "mysql", "mssql", "postgresql", "mongodb",
		"zookeeper", "rdp", "smb", "ldap", "vnc", "rtsp", "mqtt", "amqp", "socks5":
		return true
	}
	return false
}

func isWebHint(svc string) bool {
	return svc == "http" || svc == "https"
}

func isTLSPort(port int) bool {
	switch port {
	case 443, 8443, 9443, 10443, 4443, 6443, 2376, 636, 993, 995, 465:
		return true
	}
	return false
}

func isWebPort(port int) bool {
	switch port {
	case 80, 81, 443, 3000, 5000, 5601, 7001, 8000, 8008, 8080, 8081, 8088,
		8090, 8161, 8180, 8443, 8880, 8888, 9000, 9080, 9090, 9443, 10000, 10443,
		9200, 9300, 2375, 2376:
		return true
	}
	return false
}

func (p *Prober) shouldTryTLS(hintSvc string, port int, bannerEmpty bool) bool {
	return bannerEmpty || hintSvc == "https" || isTLSPort(port)
}

func (p *Prober) shouldTryHTTP(hintSvc string, port int, tlsOK, bannerEmpty bool) bool {
	return tlsOK || bannerEmpty || isWebHint(hintSvc) || isWebPort(port)
}

// tlsServiceName TLS 握手成功却拿不到 HTTP 响应时，按 hint 给出的服务名。
func tlsServiceName(hintSvc string) string {
	switch hintSvc {
	case "http":
		return "https"
	case "https", "":
		return "https"
	case "ldap":
		return "ldap"
	case "smtp", "pop3", "imap", "ftp", "redis", "mysql", "mssql":
		return hintSvc
	}
	return "https"
}

// ---------------------------------------------------------------------------
// 被动 banner 识别
// ---------------------------------------------------------------------------

// identifyPassive 对服务端主动发来的数据做识别，命中返回结论，否则 nil。
func identifyPassive(raw []byte) *detection {
	if len(raw) == 0 {
		return nil
	}
	s := string(raw)
	lower := strings.ToLower(s)

	switch {
	case strings.HasPrefix(s, "SSH-2.0-"), strings.HasPrefix(s, "SSH-1.99-"), strings.HasPrefix(s, "SSH-1.5-"):
		prod, ver := parseSSH(s)
		return &detection{service: "ssh", product: prod, version: ver, confidence: ConfidenceCertain}
	case strings.HasPrefix(s, "RFB 00"):
		return &detection{service: "vnc", product: "VNC", version: rfbVersion(s), confidence: ConfidenceCertain}
	case strings.HasPrefix(s, "RTSP/1."):
		return &detection{service: "rtsp", confidence: ConfidenceCertain}
	case strings.HasPrefix(s, "+PONG"), strings.HasPrefix(s, "-NOAUTH"):
		return &detection{service: "redis", product: "Redis", confidence: ConfidenceCertain}
	case strings.HasPrefix(s, "-ERR"):
		if strings.Contains(lower, "unknown command") || strings.Contains(lower, "wrong number of arguments") ||
			strings.Contains(lower, "noauth") || strings.Contains(lower, "authentication") {
			return &detection{service: "redis", product: "Redis", confidence: ConfidenceProbable}
		}
	}

	if strings.Contains(s, "maxWireVersion") || strings.Contains(s, "ismaster") ||
		strings.Contains(s, "isWritablePrimary") {
		return &detection{service: "mongodb", product: "MongoDB", confidence: ConfidenceCertain}
	}
	if strings.Contains(s, `"ApiVersion"`) && strings.Contains(s, `"Version"`) {
		return &detection{service: "docker", product: "Docker", version: jsonStringValue(s, "Version"), confidence: ConfidenceCertain}
	}
	if strings.HasPrefix(s, "VERSION ") {
		ver := ""
		if f := strings.Fields(s); len(f) > 1 {
			ver = f[1]
		}
		return &detection{service: "memcached", product: "memcached", version: ver, confidence: ConfidenceCertain}
	}
	if i := strings.Index(s, "Zookeeper version:"); i >= 0 {
		ver := strings.TrimSpace(s[i+len("Zookeeper version:"):])
		if j := strings.IndexAny(ver, "\r\n"); j >= 0 {
			ver = strings.TrimSpace(ver[:j])
		}
		return &detection{service: "zookeeper", product: "ZooKeeper", version: ver, confidence: ConfidenceCertain}
	}
	if ok, prod, ver := matchMySQLHandshake(raw); ok {
		return &detection{service: "mysql", product: prod, version: ver, confidence: ConfidenceCertain}
	}
	// Telnet 选项协商：0xff 后跟 WILL/WONT/DO/DONT
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] >= 0xfb && raw[1] <= 0xfe {
		return &detection{service: "telnet", confidence: ConfidenceCertain}
	}
	if det := matchGreetingBanner(s, lower); det != nil {
		return det
	}
	return nil
}

// matchGreetingBanner 处理 220/+OK/* OK 这类文本欢迎语（SMTP/FTP/POP3/IMAP）。
func matchGreetingBanner(s, lower string) *detection {
	switch {
	case strings.HasPrefix(s, "* OK"), strings.HasPrefix(s, "* PREAUTH"):
		return &detection{service: "imap", product: mailSoftware(lower), confidence: ConfidenceCertain}
	case strings.HasPrefix(s, "+OK"):
		return &detection{service: "pop3", product: mailSoftware(lower), confidence: ConfidenceCertain}
	}
	if !strings.HasPrefix(s, "220") {
		return nil
	}
	switch {
	case strings.Contains(lower, "esmtp") || strings.Contains(lower, "smtp"):
		return &detection{service: "smtp", product: mailSoftware(lower), version: firstVersion(s), confidence: ConfidenceCertain}
	case strings.Contains(lower, "ftp"):
		return &detection{service: "ftp", product: ftpSoftware(lower), version: firstVersion(s), confidence: ConfidenceCertain}
	case strings.HasPrefix(s, "220-"):
		// 多行 220 欢迎语绝大多数是 FTP 的
		return &detection{service: "ftp", confidence: ConfidenceProbable}
	default:
		// "220 <host> ..." 但没有关键字：先当 SMTP 处理，弱证据
		return &detection{service: "smtp", confidence: ConfidenceProbable}
	}
}

// ---------------------------------------------------------------------------
// 各类细节解析
// ---------------------------------------------------------------------------

var (
	versionRe = regexp.MustCompile(`\d+\.\d+(?:\.\d+)*`)
	// SSH 行形如 SSH-2.0-OpenSSH_8.9p1，版本里可能带 p1/Ubuntu 后缀
	sshProductRe = regexp.MustCompile(`^([A-Za-z0-9_.+-]+?)_([^\s]+)`)
)

func parseSSH(s string) (product, version string) {
	rest := s
	for _, p := range []string{"SSH-2.0-", "SSH-1.99-", "SSH-1.5-"} {
		if strings.HasPrefix(rest, p) {
			rest = strings.TrimPrefix(rest, p)
			break
		}
	}
	if i := strings.IndexAny(rest, "\r\n"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, ' '); i >= 0 {
		rest = rest[:i]
	}
	if m := sshProductRe.FindStringSubmatch(rest); m != nil {
		return m[1], m[2]
	}
	if rest == "" {
		return "", ""
	}
	return rest, ""
}

func rfbVersion(s string) string {
	// "RFB 003.008" → "3.8"
	f := strings.Fields(s)
	if len(f) < 2 {
		return ""
	}
	parts := strings.SplitN(f[1], ".", 2)
	if len(parts) != 2 {
		return f[1]
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return f[1]
	}
	return strconv.Itoa(maj) + "." + strconv.Itoa(min)
}

// matchMySQLHandshake 判定 MySQL 初始握手包：
// 3 字节 payload 长度 + 1 字节序号 + 1 字节协议版本 10 + 服务器版本字符串。
func matchMySQLHandshake(raw []byte) (ok bool, product, version string) {
	if len(raw) < 6 || raw[4] != 0x0a {
		return false, "", ""
	}
	rest := raw[5:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		end = len(rest)
	}
	ver := string(rest[:end])
	if ver == "" || ver[0] < '0' || ver[0] > '9' {
		return false, "", ""
	}
	if !strings.Contains(string(raw), "mysql_native_password") &&
		!strings.Contains(string(raw), "caching_sha2_password") &&
		!strings.Contains(string(raw), "mysql_clear_password") &&
		!versionRe.MatchString(ver) {
		return false, "", ""
	}
	prod := "MySQL"
	if strings.Contains(ver, "MariaDB") || strings.Contains(string(raw), "MariaDB") {
		prod = "MariaDB"
	}
	return true, prod, ver
}

func mailSoftware(lower string) string {
	switch {
	case strings.Contains(lower, "postfix"):
		return "Postfix"
	case strings.Contains(lower, "exim"):
		return "Exim"
	case strings.Contains(lower, "sendmail"):
		return "Sendmail"
	case strings.Contains(lower, "dovecot"):
		return "Dovecot"
	case strings.Contains(lower, "hmailserver"):
		return "hMailServer"
	case strings.Contains(lower, "microsoft"):
		return "Microsoft Exchange"
	case strings.Contains(lower, "exchange"):
		return "Microsoft Exchange"
	}
	return ""
}

func ftpSoftware(lower string) string {
	switch {
	case strings.Contains(lower, "vsftpd"):
		return "vsftpd"
	case strings.Contains(lower, "proftpd"):
		return "ProFTPD"
	case strings.Contains(lower, "pure-ftpd"):
		return "Pure-FTPd"
	case strings.Contains(lower, "filezilla"):
		return "FileZilla Server"
	case strings.Contains(lower, "microsoft"):
		return "Microsoft FTP"
	case strings.Contains(lower, "serv-u"):
		return "Serv-U"
	}
	return ""
}

func firstVersion(s string) string {
	if m := versionRe.FindString(s); m != "" {
		return m
	}
	return ""
}

// ---------------------------------------------------------------------------
// HTTP Server 头解析
// ---------------------------------------------------------------------------

// httpProductNames 把 Server 头里的软件名归一化成常见写法。
var httpProductNames = map[string]string{
	"nginx":            "nginx",
	"openresty":        "OpenResty",
	"tengine":          "Tengine",
	"apache":           "Apache",
	"httpd":            "Apache",
	"microsoft-iis":    "IIS",
	"iis":              "IIS",
	"caddy":            "Caddy",
	"lighttpd":         "lighttpd",
	"gunicorn":         "gunicorn",
	"uvicorn":          "uvicorn",
	"waitress":         "waitress",
	"jetty":            "Jetty",
	"apache-coyote":    "Tomcat",
	"tomcat":           "Tomcat",
	"envoy":            "Envoy",
	"traefik":          "Traefik",
	"kestrel":          "Kestrel",
	"cloudflare":       "Cloudflare",
	"ats":              "ATS",
	"nginx-plus":       "nginx",
	"couchdb":          "Apache-CouchDB",
	"apache-couchdb":   "Apache-CouchDB",
	"php":              "PHP",
	"express":          "Express",
	"werkzeug":         "Werkzeug",
	"twistedweb":       "TwistedWeb",
	"basehttpserver":   "BaseHTTPServer",
	"simplehttpserver": "SimpleHTTPServer",
}

// parseServerHeader 解析 "nginx/1.24.0" → ("nginx","1.24.0")；
// 解析不出产品名时退化为原始 token。
func parseServerHeader(v string) (product, version string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", ""
	}
	name := v
	ver := ""
	if i := strings.IndexAny(v, " /"); i > 0 {
		name = v[:i]
		if j := strings.IndexByte(v[i:], '/'); j >= 0 {
			rest := v[i+j+1:]
			if k := strings.IndexAny(rest, " ("); k > 0 {
				ver = rest[:k]
			} else {
				ver = strings.TrimSpace(rest)
			}
		}
	}
	if name == "" {
		return "", ""
	}
	if p, ok := httpProductNames[strings.ToLower(name)]; ok {
		return p, strings.TrimSpace(ver)
	}
	return name, strings.TrimSpace(ver)
}

// jsonStringValue 从 JSON 文本里取一个字符串字段（容忍键值之间的空格）。
func jsonStringValue(s, key string) string {
	k := `"` + key + `"`
	i := strings.Index(s, k)
	if i < 0 {
		return ""
	}
	rest := strings.TrimLeft(s[i+len(k):], " \t\r\n")
	if !strings.HasPrefix(rest, ":") {
		return ""
	}
	rest = strings.TrimLeft(rest[1:], " \t\r\n")
	if !strings.HasPrefix(rest, `"`) {
		return ""
	}
	rest = rest[1:]
	if j := strings.IndexByte(rest, '"'); j >= 0 {
		return rest[:j]
	}
	return ""
}

// ---------------------------------------------------------------------------
// 主动探测：载荷与判定
// ---------------------------------------------------------------------------

type activeProbe struct {
	name    string
	payload []byte
	check   func(raw []byte) *detection
}

// activeProbes 返回本次要发的主动探测；hint 命中的探测排在最前
// （并发执行，顺序只影响 Probes 的可读性）。
func activeProbes(hint string) []activeProbe {
	all := []activeProbe{
		{name: "redis-ping", payload: payloadRedisPing, check: checkRedis},
		{name: "memcached-version", payload: payloadMemcachedVersion, check: checkMemcached},
		{name: "mongodb-ismaster", payload: mongoIsMaster(), check: checkMongo},
		{name: "docker-version", payload: httpGet("/version"), check: checkDocker},
		{name: "zookeeper-srvr", payload: payloadZookeeperSrvr, check: checkZookeeper},
		{name: "socks5-greeting", payload: payloadSocks5, check: checkSOCKS5},
		{name: "mssql-prelogin", payload: payloadMSSQLPrelogin, check: checkMSSQL},
		{name: "smb-negotiate", payload: smbNegotiate(), check: checkSMB},
		{name: "rdp-request", payload: payloadRDP, check: checkRDP},
		{name: "ldap-bind", payload: payloadLDAPBind, check: checkLDAP},
		{name: "postgres-sslrequest", payload: payloadPostgresSSL, check: checkPostgres(hint)},
		{name: "mqtt-connect", payload: payloadMQTT, check: checkMQTT},
		{name: "amqp-header", payload: payloadAMQP, check: checkAMQP},
		{name: "rtsp-options", payload: payloadRTSP, check: checkRTSP},
	}
	if hint == "" {
		return all
	}
	hintProbe := map[string]string{
		"redis": "redis-ping", "memcached": "memcached-version",
		"mongodb": "mongodb-ismaster", "docker": "docker-version",
		"zookeeper": "zookeeper-srvr", "socks5": "socks5-greeting",
		"mssql": "mssql-prelogin", "smb": "smb-negotiate", "rdp": "rdp-request",
		"ldap": "ldap-bind", "postgresql": "postgres-sslrequest",
		"mqtt": "mqtt-connect", "amqp": "amqp-header", "rtsp": "rtsp-options",
	}[hint]
	if hintProbe == "" {
		return all
	}
	ordered := make([]activeProbe, 0, len(all))
	for _, ap := range all {
		if ap.name == hintProbe {
			ordered = append(ordered, ap)
		}
	}
	for _, ap := range all {
		if ap.name != hintProbe {
			ordered = append(ordered, ap)
		}
	}
	return ordered
}

var (
	payloadRedisPing        = []byte("*1\r\n$4\r\nPING\r\n")
	payloadMemcachedVersion = []byte("version\r\n")
	payloadZookeeperSrvr    = []byte("srvr")
	payloadSocks5           = []byte{0x05, 0x01, 0x00}
	payloadMQTT             = []byte{0x10, 0x0c, 0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x00}
	payloadAMQP             = []byte("AMQP\x00\x00\x09\x01")
	payloadRTSP             = []byte("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Lscan\r\n\r\n")
	payloadPostgresSSL      = []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	payloadRDP              = []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00}
	payloadLDAPBind         = []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
	payloadMSSQLPrelogin    = []byte{
		0x12, 0x01, 0x00, 0x2f, 0x00, 0x00, 0x01, 0x00,
		0x00, 0x00, 0x1a, 0x00, 0x06, 0x01, 0x00, 0x20,
		0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0x03,
		0x00, 0x22, 0x00, 0x04, 0x04, 0x00, 0x26, 0x00,
		0x01, 0xff, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
)

func httpGet(path string) []byte {
	return []byte("GET " + path + " HTTP/1.0\r\nHost: localhost\r\nUser-Agent: Lscan\r\nAccept: */*\r\nConnection: close\r\n\r\n")
}

// smbNegotiate 构造 SMB1 NEGOTIATE（同时声明 SMB2 方言，服务器通常回 SMB2）。
func smbNegotiate() []byte {
	body := []byte{
		0xff, 'S', 'M', 'B', 0x72, 0x00, 0x00, 0x00, 0x00, 0x18, 0x53, 0xc8,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0xff, 0xff, 0xff, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62,
		0x00, 0x02,
	}
	body = append(body, []byte("NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00")...)
	n := len(body)
	hdr := []byte{0x00, byte(n >> 16), byte(n >> 8), byte(n)}
	return append(hdr, body...)
}

// mongoIsMaster 构造 OP_QUERY admin.$cmd {ismaster:1}（OP_QUERY 编号 2004）。
func mongoIsMaster() []byte {
	doc := []byte{0x13, 0x00, 0x00, 0x00, 0x10}
	doc = append(doc, []byte("ismaster\x00")...)
	doc = append(doc, 0x01, 0x00, 0x00, 0x00, 0x00)

	body := []byte{0, 0, 0, 0}                       // flags
	body = append(body, []byte("admin.$cmd\x00")...) // fullCollectionName
	body = append(body, 0, 0, 0, 0)                  // numberToSkip
	body = append(body, 0xff, 0xff, 0xff, 0xff)      // numberToReturn = -1
	body = append(body, doc...)

	total := 16 + len(body)
	msg := make([]byte, 0, total)
	msg = append(msg, byte(total), byte(total>>8), byte(total>>16), byte(total>>24))
	msg = append(msg, 0x01, 0x00, 0x00, 0x00) // requestID
	msg = append(msg, 0x00, 0x00, 0x00, 0x00) // responseTo
	msg = append(msg, 0xd4, 0x07, 0x00, 0x00) // opCode 2004
	msg = append(msg, body...)
	return msg
}

// --- 各协议判定 ---

func checkRedis(raw []byte) *detection {
	s := string(raw)
	switch {
	case strings.Contains(s, "+PONG"):
		return &detection{service: "redis", product: "Redis", confidence: ConfidenceCertain}
	case strings.Contains(s, "-NOAUTH"):
		return &detection{service: "redis", product: "Redis", confidence: ConfidenceCertain}
	case strings.Contains(s, "-ERR"):
		lower := strings.ToLower(s)
		if strings.Contains(lower, "unknown command") || strings.Contains(lower, "wrong number of arguments") ||
			strings.Contains(lower, "authentication") || strings.Contains(lower, "noauth") {
			return &detection{service: "redis", product: "Redis", confidence: ConfidenceProbable}
		}
	}
	return nil
}

func checkMemcached(raw []byte) *detection {
	s := string(raw)
	if !strings.HasPrefix(s, "VERSION ") {
		return nil
	}
	ver := ""
	if f := strings.Fields(s); len(f) > 1 {
		ver = f[1]
	}
	return &detection{service: "memcached", product: "memcached", version: ver, confidence: ConfidenceCertain}
}

func checkMongo(raw []byte) *detection {
	s := string(raw)
	if strings.Contains(s, "maxWireVersion") || strings.Contains(s, "ismaster") ||
		strings.Contains(s, "isWritablePrimary") {
		return &detection{service: "mongodb", product: "MongoDB", confidence: ConfidenceCertain}
	}
	return nil
}

func checkDocker(raw []byte) *detection {
	s := string(raw)
	if !strings.Contains(s, `"ApiVersion"`) {
		return nil
	}
	return &detection{service: "docker", product: "Docker", version: jsonStringValue(s, "Version"), confidence: ConfidenceCertain}
}

func checkZookeeper(raw []byte) *detection {
	s := string(raw)
	i := strings.Index(s, "Zookeeper version:")
	if i < 0 {
		return nil
	}
	ver := strings.TrimSpace(s[i+len("Zookeeper version:"):])
	if j := strings.IndexAny(ver, "\r\n"); j >= 0 {
		ver = strings.TrimSpace(ver[:j])
	}
	return &detection{service: "zookeeper", product: "ZooKeeper", version: ver, confidence: ConfidenceCertain}
}

func checkSOCKS5(raw []byte) *detection {
	if len(raw) >= 2 && raw[0] == 0x05 {
		return &detection{service: "socks5", confidence: ConfidenceCertain}
	}
	return nil
}

func checkMSSQL(raw []byte) *detection {
	// TDS 响应头：type=0x04(PRELOGIN)，status 0x01
	if len(raw) >= 8 && raw[0] == 0x04 {
		return &detection{service: "mssql", product: "MSSQL", confidence: ConfidenceProbable}
	}
	return nil
}

func checkSMB(raw []byte) *detection {
	if len(raw) >= 9 && (raw[4] == 0xfe || raw[4] == 0xff) && string(raw[5:8]) == "SMB" {
		return &detection{service: "smb", confidence: ConfidenceCertain}
	}
	if len(raw) >= 8 && string(raw[4:8]) == "SMB2" {
		return &detection{service: "smb", confidence: ConfidenceCertain}
	}
	return nil
}

func checkRDP(raw []byte) *detection {
	// TPKT + X.224 Connection Confirm（0xd0）
	if len(raw) >= 11 && raw[0] == 0x03 && raw[1] == 0x00 && raw[5] == 0xd0 {
		return &detection{service: "rdp", confidence: ConfidenceCertain}
	}
	return nil
}

func checkLDAP(raw []byte) *detection {
	// LDAPMessage: SEQUENCE(0x30) … BindResponse(APPLICATION 1 = 0x61)
	if len(raw) >= 10 && raw[0] == 0x30 && bytes.Contains(raw[2:], []byte{0x61}) {
		return &detection{service: "ldap", confidence: ConfidenceProbable}
	}
	return nil
}

// checkPostgres 用 SSLRequest 的 1 字节应答识别 PostgreSQL：
// 'S' 支持 TLS、'N' 不支持。'N' 太容易误判，只在 hint 是 postgresql 时采信。
func checkPostgres(hint string) func(raw []byte) *detection {
	return func(raw []byte) *detection {
		if len(raw) != 1 {
			return nil
		}
		switch raw[0] {
		case 'S':
			return &detection{service: "postgresql", product: "PostgreSQL", confidence: ConfidenceProbable}
		case 'N':
			if hint == "postgresql" {
				return &detection{service: "postgresql", product: "PostgreSQL", confidence: ConfidenceProbable}
			}
		}
		return nil
	}
}

func checkMQTT(raw []byte) *detection {
	// CONNACK: type 0x20
	if len(raw) >= 2 && raw[0] == 0x20 {
		return &detection{service: "mqtt", confidence: ConfidenceCertain}
	}
	return nil
}

func checkAMQP(raw []byte) *detection {
	if bytes.HasPrefix(raw, []byte("AMQP")) {
		return &detection{service: "amqp", confidence: ConfidenceCertain}
	}
	return nil
}

func checkRTSP(raw []byte) *detection {
	if bytes.HasPrefix(raw, []byte("RTSP/1.")) {
		return &detection{service: "rtsp", confidence: ConfidenceCertain}
	}
	return nil
}

func init() {
	// 保证 payload 切片不会被意外改动（预分配长度已知的常量表）
	if len(payloadMSSQLPrelogin) != 47 {
		panic("fingerprint: MSSQL prelogin payload must be 47 bytes")
	}
}
