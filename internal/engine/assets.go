package engine

import (
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"Lscan/internal/plugin"
	"Lscan/internal/report"
	"Lscan/pkg/portdb"
)

// collectAssetRows 汇总本次扫描的资产清单（-assets）。
//
// 两个来源：
//  1. 端口扫描确认开放的端口（CLI 没有台账，这是唯一权威来源）；
//  2. 插件结果里带 URL 的（-u 模式没有端口扫描，webtitle 仍然知道 host:port）。
//
// 服务名优先用插件识别出的值，其次是 portdb 的端口默认标签；title / tech 来自
// webtitle，用作"这台机器上跑的是什么"的快速判断。
func (e *Engine) collectAssetRows() []report.AssetRow {
	type key struct {
		host string
		port int
	}
	rows := map[key]*report.AssetRow{}
	get := func(host string, port int) *report.AssetRow {
		k := key{host: host, port: port}
		if r, ok := rows[k]; ok {
			return r
		}
		r := &report.AssetRow{Host: host, Port: port, Service: portdb.PortDefaultProtocol(port)}
		rows[k] = r
		return r
	}
	for host, ports := range e.openPorts {
		for _, p := range ports {
			get(host, p)
		}
	}
	for _, rec := range e.sink.Records() {
		host, port := assetHostPort(rec)
		if host == "" || port <= 0 {
			continue
		}
		row := get(host, port)
		if svc, _ := rec.Data["service"].(string); svc != "" {
			row.Service = svc
		}
		if title, _ := rec.Data["title"].(string); title != "" {
			row.Title = title
		}
		if tech, _ := rec.Data["tech"].(string); tech != "" {
			row.Tech = tech
		}
		if rawURL, _ := rec.Data["url"].(string); rawURL != "" {
			row.URL = rawURL
			// webtitle 认出来的目标至少知道自己说的是 http 还是 https，
			// 比 portdb 对未知端口的 "unknown" 有用。
			if u, err := url.Parse(rawURL); err == nil {
				if scheme := strings.ToLower(u.Scheme); (scheme == "http" || scheme == "https") &&
					(row.Service == "" || row.Service == "unknown") {
					row.Service = scheme
				}
			}
		}
	}
	out := make([]report.AssetRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// assetHostPort 从结果里推断资产坐标（host + port）。
func assetHostPort(r plugin.Result) (string, int) {
	target := strings.TrimSpace(r.Target)
	port := r.Port
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			p := port
			if ps := u.Port(); ps != "" {
				if n, err := strconv.Atoi(ps); err == nil {
					p = n
				}
			}
			if p == 0 {
				if strings.EqualFold(u.Scheme, "https") {
					p = 443
				} else {
					p = 80
				}
			}
			return u.Hostname(), p
		}
	}
	if h, ps, err := net.SplitHostPort(target); err == nil {
		if p, err := strconv.Atoi(ps); err == nil {
			return h, p
		}
	}
	if target != "" && port > 0 {
		return target, port
	}
	return "", 0
}
