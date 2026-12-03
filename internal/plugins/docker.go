package plugins

import (
	"fmt"
	"strings"

	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

// dockerPlugin Docker Remote API 未授权访问检测（2375）。
//
// 与老版本 systemapp.DockerAttack 的差异：
//  1. 老版本用裸 http.Get，完全不经过代理/限速/超时配置；这里统一走 c.HTTP（底层即 c.Dialer）；
//  2. 老版本命中后**没有 return**，紧接着又打一条"不存在未授权访问"的失败日志，
//     同一次检测出现两个互相矛盾的终态；这里每个分支只有一个终态；
//  3. 老版本只看 body 里 Version/Arch/Os 三个词，容易误判（任意 JSON 都能凑齐）；
//     这里要求 /version 返回 200 且是 Docker 版本 JSON（ApiVersion/Version 字段），
//     再用 /info 做二次确认。
type dockerPlugin struct{}

func (dockerPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "docker",
		Kind:          plugin.KindVuln,
		Description:   "Docker Remote API 未授权访问",
		Ports:         []int{2375},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy", "docker", "unauth"},
	}
}

func (dockerPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[DOCKER] %s 端口未开放", c.Target.Addr())
		return nil
	}
	base := "http://" + c.Target.Addr()

	// 主判定：/version
	if resp, err := c.HTTP.Get(c.Ctx, base+"/version", netx.FetchOptions{Timeout: c.Timeout() * 2}); err != nil {
		c.Miss("[DOCKER] %s /version 请求失败: %v", c.Target.Addr(), err)
	} else if resp.Code == 200 && isDockerVersion(string(resp.Body)) {
		c.Log.Success("[DOCKER] %s Docker Remote API 未授权", c.Target.Addr())
		c.Auth("Docker Remote API 未授权访问",
			fmt.Sprintf("http://%s/version 返回 %d，未授权读取到 Docker 版本信息: %s",
				c.Target.Addr(), resp.Code, truncate(firstLine(resp.Body), 160)),
			map[string]any{
				"api":  "/version",
				"code": resp.Code,
				"body": truncate(string(resp.Body), 400),
			})
		return nil
	} else {
		c.Miss("[DOCKER] %s /version 返回 %d，非 Docker 版本响应", c.Target.Addr(), resp.Code)
	}

	// 二次确认：/info（部分版本 /version 受限但 /info 仍开放）
	resp, err := c.HTTP.Get(c.Ctx, base+"/info", netx.FetchOptions{Timeout: c.Timeout() * 2})
	if err != nil {
		c.Miss("[DOCKER] %s 未发现 Docker 未授权访问（/info 请求失败: %v）", c.Target.Addr(), err)
		return nil
	}
	body := string(resp.Body)
	if resp.Code == 200 && strings.Contains(body, "Containers") && strings.Contains(body, "Images") {
		c.Log.Success("[DOCKER] %s Docker Remote API 未授权（/info）", c.Target.Addr())
		c.Auth("Docker Remote API 未授权访问",
			fmt.Sprintf("http://%s/info 返回 %d，未授权读取到 Docker 运行信息", c.Target.Addr(), resp.Code),
			map[string]any{
				"api":  "/info",
				"code": resp.Code,
				"body": truncate(body, 400),
			})
		return nil
	}
	c.Miss("[DOCKER] %s 未发现 Docker 未授权访问", c.Target.Addr())
	return nil
}

func init() { plugin.Register(dockerPlugin{}) }

// isDockerVersion 判断是否为 Docker /version 响应
func isDockerVersion(body string) bool {
	return strings.Contains(body, "ApiVersion") &&
		strings.Contains(body, "Version") &&
		(strings.Contains(body, "MinAPIVersion") || strings.Contains(body, "GoVersion"))
}

// firstLine 取响应首行，用于摘要展示
func firstLine(body []byte) string {
	s := strings.TrimSpace(string(body))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
