package plugins

import (
	"Lscan/internal/plugin"
	"Lscan/pkg/exploit"
)

// smbghostPlugin CVE-2020-0796（SMBGhost，SMBv3.1.1 压缩漏洞）检测。
type smbghostPlugin struct{}

func (smbghostPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "smbghost",
		Aliases:       []string{"cve-2020-0796", "smbghostdetect"},
		Kind:          plugin.KindVuln,
		Description:   "CVE-2020-0796 SMBGhost 检测",
		Ports:         []int{445},
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"windows", "smb", "rce", "cve-2020-0796"},
	}
}

func (smbghostPlugin) Run(c *plugin.Context) error {
	vuln, err := exploit.DetectSmbGhost(dialerFunc(c), c.Target.Host, c.Target.Port, c.Timeout())
	if err != nil {
		c.Miss("[SMBGHOST] %s 检测未完成: %v", c.Target.Addr(), err)
		return nil
	}
	if !vuln {
		c.Miss("[SMBGHOST] %s 不易受攻击", c.Target.Addr())
		return nil
	}
	c.Vuln(plugin.SeverityCritical, "CVE-2020-0796 SMBGhost", "SMBv3.1.1 压缩上下文存在可触发漏洞特征", map[string]any{
		"cve": "CVE-2020-0796",
	})
	return nil
}

func init() { plugin.Register(smbghostPlugin{}) }
