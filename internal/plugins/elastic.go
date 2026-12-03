package plugins

import (
	"context"
	"encoding/base64"
	"fmt"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

type elasticPlugin struct{}

func (elasticPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "elastic",
		Kind:          plugin.KindAuth,
		Description:   "Elasticsearch 未授权访问检测与口令爆破",
		Ports:         []int{9200},
		DefaultUsers:  config.Users("elastic"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database", "unauth"},
	}
}

func (elasticPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	// 1) 先测未授权：不带 BasicAuth 直接 GET /
	if err := elasticProbe(c.Ctx, c, "", ""); err == nil {
		c.Auth("Elasticsearch 未授权访问", fmt.Sprintf("%s:%d 无需认证即可访问", c.Target.Host, c.Target.Port),
			map[string]any{"mode": "unauthorized"})
		return nil
	}

	// 2) 再走口令爆破
	res := runBrute(c, "ELASTIC", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		if cred.User == "" && cred.Pass == "" {
			return false, nil, nil // 无凭据上面已经测过
		}
		if err := elasticProbe(ctx, c, cred.User, cred.Pass); err != nil {
			return false, nil, err
		}
		return true, map[string]any{"user": cred.User, "pass": cred.Pass}, nil
	})
	if res.Hit {
		c.Auth("Elasticsearch 口令命中", fmt.Sprintf("%s:%d %s / %s", c.Target.Host, c.Target.Port, res.Cred.User, res.Cred.Pass),
			map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass})
	} else {
		c.Miss("[ELASTIC] %s 未命中", c.Target.Addr())
	}
	return nil
}

// elasticProbe 用给定凭据做一次 GET /，状态码 200 即认为认证通过/未授权可读。
//
// 这里原来是 olivere/elastic.v3 的 Ping：该库已停止演进而本插件只需要一个
// 带 BasicAuth 的 GET，直接用统一的 netx 连接层即可——顺带消掉了唯一一条
// 第一方 staticcheck 告警（elastic.SetMaxRetries 已废弃），也让代理与全局限速
// 对 elastic 探测生效（v3 客户端只能注入 http.Client，behavior 一致但更绕）。
//
// 注意：Elasticsearch 的 401/403 错误体也是 JSON，必须核对状态码，
// 否则"认证失败"会被误判成"未授权/命中"。
func elasticProbe(ctx context.Context, c *plugin.Context, user, pass string) error {
	timeout := dbAuthTimeout(c)
	target := fmt.Sprintf("http://%s/", c.Target.Addr())
	opt := netx.FetchOptions{Timeout: timeout}
	if user != "" || pass != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		opt.Headers = map[string]string{"Authorization": "Basic " + cred}
	}
	res, err := c.HTTP.Get(ctx, target, opt)
	if err != nil {
		return err
	}
	if res.Code != 200 {
		return fmt.Errorf("elasticsearch 返回状态码 %d", res.Code)
	}
	return nil
}

func init() { plugin.Register(elasticPlugin{}) }
