package plugins

import (
	"fmt"
	"strings"

	"Lscan/internal/netx"
	"Lscan/internal/plugin"
)

// k8sPlugin Kubernetes 三个常见未授权入口检测：6443（API Server）、10250（kubelet）、2379（etcd）。
//
// 与老版本 systemapp.K8sAttack 的差异：
//  1. 老版本三个分支都用裸 http.Get（不走 socks5/限速/超时），https 还依赖全局跳过校验；
//     这里统一走 c.HTTP：底层 DialContext 就是 c.Dialer，TLS 已内置 InsecureSkipVerify；
//  2. 老版本每个分支在命中后**没有 return**，紧接着又打一条"不存在未授权访问"，
//     命中与未命中同时出现；这里每个分支只有一个终态；
//  3. 老版本 scheme 写死在 URL 字符串里（6443/10250 用 https、2379 用 http），
//     端口对不上就静默失败；这里保留该映射（符合 k8s 默认部署），但把失败原因写进 debug 日志；
//  4. 判定条件保持老版本的语义：6443/10250 响应含 "PodList"，2379 响应含 "etcd"。
type k8sPlugin struct{}

func (k8sPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "k8s",
		Kind:          plugin.KindVuln,
		Description:   "K8s API Server / kubelet / etcd 未授权访问",
		Ports:         []int{6443, 10250, 2379},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"legacy", "k8s", "unauth"},
	}
}

func (k8sPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		c.Miss("[K8S] %s 端口未开放", c.Target.Addr())
		return nil
	}
	switch c.Target.Port {
	case 6443:
		return k8sAPIServer(c)
	case 10250:
		return k8sKubelet(c)
	case 2379:
		return k8sEtcd(c)
	default:
		c.Log.Debug("[K8S] %s 非 k8s 默认端口，跳过", c.Target.Addr())
		return nil
	}
}

func init() { plugin.Register(k8sPlugin{}) }

// k8sAPIServer 6443：未授权的 API Server 允许匿名列出 default 命名空间的 Pod
func k8sAPIServer(c *plugin.Context) error {
	url := fmt.Sprintf("https://%s/api/v1/namespaces/default/pods", c.Target.Addr())
	resp, err := c.HTTP.Get(c.Ctx, url, netx.FetchOptions{Timeout: c.Timeout() * 2})
	if err != nil {
		c.Miss("[K8S6443] %s 请求 %s 失败: %v", c.Target.Addr(), url, err)
		return nil
	}
	body := string(resp.Body)
	if resp.Code == 200 && strings.Contains(body, "PodList") {
		c.Log.Success("[K8S6443] %s API Server 未授权访问", c.Target.Addr())
		c.Auth("Kubernetes API Server 未授权访问",
			fmt.Sprintf("%s 返回 %d，可匿名列出 Pod 列表", url, resp.Code),
			map[string]any{
				"api":  url,
				"code": resp.Code,
				"body": truncate(body, 400),
			})
		return nil
	}
	c.Miss("[K8S6443] %s 返回 %d，未发现 API Server 未授权访问", c.Target.Addr(), resp.Code)
	return nil
}

// k8sKubelet 10250：未授权的 kubelet 允许匿名读取 /pods
func k8sKubelet(c *plugin.Context) error {
	url := fmt.Sprintf("https://%s/pods", c.Target.Addr())
	resp, err := c.HTTP.Get(c.Ctx, url, netx.FetchOptions{Timeout: c.Timeout() * 2})
	if err != nil {
		c.Miss("[K8S10250] %s 请求 %s 失败: %v", c.Target.Addr(), url, err)
		return nil
	}
	body := string(resp.Body)
	if resp.Code == 200 && strings.Contains(body, "PodList") {
		c.Log.Success("[K8S10250] %s kubelet 未授权访问", c.Target.Addr())
		c.Auth("Kubelet API 未授权访问",
			fmt.Sprintf("%s 返回 %d，可匿名读取 Pod 列表（可进一步读写容器文件/执行命令）", url, resp.Code),
			map[string]any{
				"api":  url,
				"code": resp.Code,
				"body": truncate(body, 400),
			})
		return nil
	}
	c.Miss("[K8S10250] %s 返回 %d，未发现 kubelet 未授权访问", c.Target.Addr(), resp.Code)
	return nil
}

// k8sEtcd 2379：未授权的 etcd 允许匿名读取 /version
func k8sEtcd(c *plugin.Context) error {
	url := fmt.Sprintf("http://%s/version", c.Target.Addr())
	resp, err := c.HTTP.Get(c.Ctx, url, netx.FetchOptions{Timeout: c.Timeout() * 2})
	if err != nil {
		c.Miss("[K8SETCD] %s 请求 %s 失败: %v", c.Target.Addr(), url, err)
		return nil
	}
	body := string(resp.Body)
	if strings.Contains(body, "etcd") {
		c.Log.Success("[K8SETCD] %s etcd 未授权访问", c.Target.Addr())
		c.Auth("etcd 未授权访问",
			fmt.Sprintf("%s 返回 %d，可匿名读取 etcd 版本信息（集群数据可能可读写）", url, resp.Code),
			map[string]any{
				"api":  url,
				"code": resp.Code,
				"body": truncate(body, 400),
			})
		return nil
	}
	c.Miss("[K8SETCD] %s 返回 %d，未发现 etcd 未授权访问", c.Target.Addr(), resp.Code)
	return nil
}
