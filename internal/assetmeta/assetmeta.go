// Package assetmeta 从插件结果里还原“资产身份”（主机 / 端口 / 服务 / 标题）。
//
// 命令行与控制台共用这一套规则：同一次扫描无论从哪条路径发起，写进台账的
// 资产字段都应该一致（控制台以前自己实现了一份，CLI 则完全没有写资产）。
package assetmeta

import (
	"strconv"
	"strings"

	"Lscan/internal/plugin"
)

// HostPort 从插件结果还原资产身份（主机 + 端口）。
//
// 有结果本身就说明端口是开放的，所以这里不重复做连通性判断，只负责把
// Result.Target 里的 scheme / path / 端口拆干净（插件结果的 Target 可能是
// "10.0.0.5:8080"，也可能是 "http://10.0.0.5:8080/login"）。
func HostPort(target string, port int) (string, int, bool) {
	host := Host(target, &port)
	if host == "" || port <= 0 || port > 65535 {
		return "", 0, false
	}
	return host, port, true
}

// Host 从各种目标写法里取主机；port 为 0 时顺带从 "host:port" 里补上。
func Host(target string, port *int) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if strings.HasPrefix(t, "[") {
		// IPv6：[fe80::1]:8080
		if i := strings.Index(t, "]"); i > 0 {
			if rest := t[i+1:]; strings.HasPrefix(rest, ":") && port != nil && *port == 0 {
				if n, err := strconv.Atoi(rest[1:]); err == nil {
					*port = n
				}
			}
			return t[1:i]
		}
		return strings.Trim(t, "[]")
	}
	if i := strings.LastIndex(t, ":"); i > 0 && strings.Count(t, ":") == 1 {
		if n, err := strconv.Atoi(t[i+1:]); err == nil {
			if port != nil && *port == 0 {
				*port = n
			}
			return t[:i]
		}
	}
	return t
}

// Service 从 webtitle 结果里认出协议：非标准端口（8080/8899…）端口表只会给
// "unknown"，但 webtitle 已经明确知道它走 http 还是 https，用它覆盖更有信息量。
func Service(res plugin.Result) string {
	if res.Plugin != "webtitle" || res.Data == nil {
		return ""
	}
	for _, k := range []string{"url", "source"} {
		v, _ := res.Data[k].(string)
		switch {
		case strings.HasPrefix(strings.ToLower(v), "https://"):
			return "https"
		case strings.HasPrefix(strings.ToLower(v), "http://"):
			return "http"
		}
	}
	return ""
}

// Title 从 webtitle 结果里取一个可读标识：页面标题 > 指纹 > 技术栈 > Server 头。
// 其它插件的结果标题是"检测项名"（如 MS17-010），不是资产标识，不往资产表里塞。
func Title(res plugin.Result) string {
	if res.Plugin != "webtitle" || res.Data == nil {
		return ""
	}
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := res.Data[k].(string); ok {
				if s := strings.TrimSpace(v); s != "" {
					return s
				}
			}
		}
		return ""
	}
	if t := pick("title", "banner", "tech"); t != "" {
		return t
	}
	if srv := pick("server"); srv != "" {
		return "server: " + srv
	}
	return ""
}
