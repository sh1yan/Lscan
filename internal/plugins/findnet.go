package plugins

import (
	"bytes"
	"encoding/hex"
	"net"
	"strings"

	"Lscan/internal/plugin"
)

// findnetPlugin 通过 135 端口 DCOM 接口探测主机名/域信息（find-net）。
type findnetPlugin struct{}

func (findnetPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "find-net",
		Aliases:       []string{"findnet"},
		Kind:          plugin.KindDiscovery,
		Description:   "135 DCOM 探测主机名 / 域（find-net）",
		Ports:         []int{135},
		DefaultInfo:   true,
		DefaultAttack: false,
		RequiresPort:  true,
		Tags:          []string{"windows", "dcom"},
	}
}

var (
	findnetReqV1, _ = hex.DecodeString("05000b03100000004800000001000000b810b810000000000100000000000100c4fefc9960521b10bbcb00aa0021347a00000000045d888aeb1cc9119fe808002b10486002000000")
	findnetReqV2, _ = hex.DecodeString("050000031000000018000000010000000000000000000500")
	findnetEnd, _   = hex.DecodeString("0900ffff0000")
)

func (findnetPlugin) Run(c *plugin.Context) error {
	conn, err := c.Dialer.DialCtx(c.Ctx, c.Target.Addr(), c.Timeout())
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline(c.Timeout()))

	if err := writeWithDeadline(conn, findnetReqV1, c.Timeout()); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	if _, err := conn.Read(buf); err != nil {
		return err
	}
	if err := writeWithDeadline(conn, findnetReqV2, c.Timeout()); err != nil {
		return err
	}
	n, err := conn.Read(buf)
	if err != nil || n < 42 {
		c.Miss("[FIND-NET] %s 无响应", c.Target.Addr())
		return nil
	}
	text := buf[42:n]
	idx := bytes.Index(text, findnetEnd)
	if idx <= 4 {
		c.Miss("[FIND-NET] %s 未解析到名称", c.Target.Addr())
		return nil
	}
	text = text[:idx-4]

	names := parseFindNetNames(text)
	if len(names) == 0 {
		c.Miss("[FIND-NET] %s 未解析到名称", c.Target.Addr())
		return nil
	}
	c.Success("FIND-NET", strings.Join(names, ", "), map[string]any{
		"names": strings.Join(names, ","),
	})
	return nil
}

func init() { plugin.Register(findnetPlugin{}) }

// parseFindNetNames 解析 DCOM 响应中的名称列表
func parseFindNetNames(text []byte) []string {
	encoded := hex.EncodeToString(text)
	encoded = strings.ReplaceAll(encoded, "0700", "")
	parts := strings.Split(encoded, "000000")
	seen := make(map[string]struct{}, len(parts))
	var out []string
	for _, p := range parts {
		p = strings.ReplaceAll(p, "00", "")
		if len(p) < 4 || len(p)%2 != 0 {
			continue
		}
		raw, err := hex.DecodeString(p)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(string(raw))
		if s == "" || !printable(s) {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// printable 判断字符串是否可打印，过滤二进制噪声
func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

var _ = net.JoinHostPort
