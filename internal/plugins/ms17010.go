package plugins

import (
	"fmt"

	"Lscan/internal/plugin"
	"Lscan/pkg/exploit"
)

// ms17010Plugin MS17-010（永恒之蓝）检测插件。
//
// 只做协商探测，不投载荷；若显式传了 -sc 才会走利用流程（见 ms17010exp）。
type ms17010Plugin struct{}

func (ms17010Plugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "ms17010",
		Aliases:       []string{"ms17-010", "ms17010detect"},
		Kind:          plugin.KindVuln,
		Description:   "MS17-010 永恒之蓝检测（含 DOUBLEPULSAR 植入判断）",
		Ports:         []int{445},
		DefaultInfo:   false,
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"windows", "smb", "rce", "cve-2017-0143"},
	}
}

func (ms17010Plugin) Run(c *plugin.Context) error {
	osName, vulnerable, doublepulsar, err := exploit.DetectMS17010(dialerFunc(c), c.Target.Host, c.Target.Port, c.Timeout())
	if err != nil {
		c.Miss("[MS17010] %s 检测未完成: %v", c.Target.Addr(), err)
		return nil
	}
	if !vulnerable {
		c.Miss("[MS17010] %s 不易受攻击 (os=%s)", c.Target.Addr(), osName)
		return nil
	}
	data := map[string]any{"os": osName}
	if doublepulsar {
		data["doublepulsar"] = true
	}
	detail := osName
	if doublepulsar {
		detail = fmt.Sprintf("%s（已存在 DOUBLEPULSAR 植入）", osName)
	}
	c.Vuln(plugin.SeverityCritical, "MS17-010 永恒之蓝", detail, data)

	// 仅当用户显式提供 -sc 时才执行利用
	if c.Cfg.Shellcode != "" {
		c.Log.Warning("检测到 MS17-010，开始执行 -sc 指定的利用载荷")
		if err := exploit.EternalBlueExploit(c.Target.Host, c.Cfg.Shellcode, func(f string, a ...any) {
			c.Log.Info(f, a...)
		}); err != nil {
			c.Log.Failed("MS17-010 利用失败: %v", err)
		}
	}
	return nil
}

func init() { plugin.Register(ms17010Plugin{}) }
