package plugins

import (
	"bytes"
	"fmt"
	"net"
	"strings"

	"Lscan/internal/plugin"
	"gopkg.in/yaml.v3"
)

// netbiosPlugin NetBIOS 名称 / 域 / 操作系统版本识别。
//
// 实现沿用老版本的报文（NBNS 137 + SMB1 negotiate + NTLM challenge 解析），
// 但把包级变量和 lc.HostInfo 依赖去掉，改为纯函数 + Context，可并发调用。
type netbiosPlugin struct{}

func (netbiosPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "netbios",
		Kind:          plugin.KindDiscovery,
		Description:   "NetBIOS 计算机名 / 域名 / 操作系统版本",
		Ports:         []int{139},
		UDPPorts:      []int{137},
		DefaultInfo:   true,
		DefaultAttack: false,
		RequiresPort:  true,
		Tags:          []string{"windows", "smb"},
	}
}

func (netbiosPlugin) Run(c *plugin.Context) error {
	merged, _ := nbnsQuery(c)
	if c.Target.Port == 139 || c.Target.Port == 445 {
		if info, err := smbNegotiate(c, merged); err == nil {
			merged = info
		}
	}
	if strings.TrimSpace(merged.display()) == "" {
		c.Miss("[NETBIOS] %s 未获取到信息", c.Target.Addr())
		return nil
	}
	data := map[string]any{"netbios": merged.display()}
	if merged.OsVersion != "" {
		data["os"] = merged.OsVersion
	}
	if merged.ComputerName != "" {
		data["computer"] = merged.ComputerName
	}
	if merged.DomainName != "" {
		data["domain"] = merged.DomainName
	}
	c.Success("NetBIOS", merged.display(), data)
	return nil
}

func init() { plugin.Register(netbiosPlugin{}) }

// ---- 协议实现 ----

var errNetbios = fmt.Errorf("netbios: 数据不足")

// netBiosInfo 结构体字段名与老版本保持一致，供 yaml 反序列化
type netBiosInfo struct {
	GroupName          string
	WorkstationService string `yaml:"WorkstationService"`
	ServerService      string `yaml:"ServerService"`
	DomainName         string `yaml:"DomainName"`
	DomainControllers  string `yaml:"DomainControllers"`
	ComputerName       string `yaml:"ComputerName"`
	OsVersion          string `yaml:"OsVersion"`
	NetDomainName      string `yaml:"NetBiosDomainName"`
	NetComputerName    string `yaml:"NetBiosComputerName"`
}

// display 生成一行可读摘要
func (i *netBiosInfo) display() string {
	var parts []string
	name := i.ComputerName
	if name == "" {
		name = firstNonEmpty(i.ServerService, i.WorkstationService, i.NetComputerName)
	}
	domain := firstNonEmpty(i.DomainName, i.NetDomainName, i.GroupName)
	switch {
	case name != "" && domain != "":
		parts = append(parts, domain+`\`+name)
	case name != "":
		parts = append(parts, name)
	case domain != "":
		parts = append(parts, domain)
	}
	if i.DomainControllers != "" {
		parts = append(parts, "DC="+i.DomainControllers)
	}
	if i.OsVersion != "" {
		parts = append(parts, "OS="+i.OsVersion)
	}
	return strings.Join(parts, "   ")
}

// nbnsQuery 通过 UDP 137 查询计算机名
func nbnsQuery(c *plugin.Context) (netBiosInfo, error) {
	var nb netBiosInfo
	conn, err := c.Dialer.DialUDPCtx(c.Ctx, net.JoinHostPort(c.Target.Host, "137"), c.Timeout())
	if err != nil {
		return nb, err
	}
	defer conn.Close()
	req := []byte{
		0x66, 0x66, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20, 0x43, 0x4B, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21, 0x00, 0x01,
	}
	if err := writeWithDeadline(conn, req, c.Timeout()); err != nil {
		return nb, err
	}
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(deadline(c.Timeout()))
	n, err := conn.Read(buf)
	if err != nil {
		return nb, err
	}
	return parseNBNS(buf[:n])
}

// smbNegotiate 发 SMB1 negotiate，解析 NTLM challenge 中的计算机名/域/系统版本
func smbNegotiate(c *plugin.Context, nb netBiosInfo) (netBiosInfo, error) {
	addr := c.Target.Addr()
	conn, err := c.Dialer.DialCtx(c.Ctx, addr, c.Timeout())
	if err != nil {
		return nb, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline(c.Timeout()))

	if c.Target.Port == 139 {
		name := firstNonEmpty(nb.ServerService, nb.WorkstationService)
		if name != "" {
			payload := append([]byte("\x81\x00\x00D "), netbiosEncode(name)...)
			payload = append(payload, []byte("\x00 EOENEBFACACACACACACACACACACACACA\x00")...)
			if err := writeWithDeadline(conn, payload, c.Timeout()); err != nil {
				return nb, err
			}
			buf, _ := readSome(conn, 4096, c.Timeout())
			_ = buf
		}
	}
	if err := writeWithDeadline(conn, negotiateSMBv1Data1, c.Timeout()); err != nil {
		return nb, err
	}
	if _, err := readSome(conn, 4096, c.Timeout()); err != nil {
		return nb, err
	}
	if err := writeWithDeadline(conn, negotiateSMBv1Data2, c.Timeout()); err != nil {
		return nb, err
	}
	ret, err := readSome(conn, 4096, c.Timeout())
	if err != nil {
		return nb, err
	}
	info, err := parseNTLM(ret)
	if err != nil {
		return nb, err
	}
	// 合并：SMB 侧信息更完整
	out := nb
	mergeNetbios(&out, &info)
	return out, nil
}

func mergeNetbios(dst, src *netBiosInfo) {
	dst.ComputerName = src.ComputerName
	dst.NetDomainName = src.NetDomainName
	dst.NetComputerName = src.NetComputerName
	if src.DomainName != "" {
		dst.DomainName = src.DomainName
	}
	dst.OsVersion = src.OsVersion
}

// parseNBNS 解析 NBNS 响应
func parseNBNS(input []byte) (netBiosInfo, error) {
	var nb netBiosInfo
	if len(input) < 57 {
		return nb, errNetbios
	}
	data := input[57:]
	num := int(input[56])
	var msg strings.Builder
	for i := 0; i < num; i++ {
		if len(data) < 18*i+16 {
			break
		}
		name := string(bytes.TrimRight(data[18*i:18*i+15], "\x00"))
		flagBit := string(data[18*i+15 : 18*i+16])
		if flagBit == "\x00" {
			continue
		}
		if g := groupNames[flagBit]; g != "" {
			msg.WriteString(fmt.Sprintf("%s: %s\n", g, name))
		} else if u := uniqueNames[flagBit]; u != "" {
			msg.WriteString(fmt.Sprintf("%s: %s\n", u, name))
		}
	}
	if msg.Len() == 0 {
		return nb, errNetbios
	}
	if err := yaml.Unmarshal([]byte(msg.String()), &nb); err != nil {
		return nb, err
	}
	if nb.DomainName != "" {
		nb.GroupName = nb.DomainName
	}
	return nb, nil
}

// parseNTLM 解析 NTLMSSP challenge 中的 target info
func parseNTLM(ret []byte) (netBiosInfo, error) {
	var nb netBiosInfo
	if len(ret) < 47 {
		return nb, errNetbios
	}
	length := int(ret[43]) + int(ret[44])*256
	if len(ret) < 48+length {
		return nb, errNetbios
	}
	osVersion := ret[47+length:]
	tmp := bytes.ReplaceAll(osVersion, []byte{0x00, 0x00}, []byte{124})
	tmp = bytes.ReplaceAll(tmp, []byte{0x00}, []byte{})
	if len(tmp) == 0 {
		return nb, errNetbios
	}
	osText := string(tmp[:len(tmp)-1])
	nb.OsVersion = strings.Split(osText, "|")[0]

	start := bytes.Index(ret, []byte("NTLMSSP"))
	if start < 0 || len(ret) < start+45 {
		return nb, errNetbios
	}
	length = int(ret[start+40]) + int(ret[start+41])*256
	offset := int(ret[start+44])
	if offset == 0 || len(ret) < start+offset+length {
		return nb, errNetbios
	}
	var msg strings.Builder
	index := start + offset
	for index+4 <= start+offset+length && index+4 <= len(ret) {
		itemType := string(ret[index : index+2])
		itemLen := int(ret[index+2]) + int(ret[index+3])*256
		if index+4+itemLen > len(ret) {
			break
		}
		itemContent := bytes.ReplaceAll(ret[index+4:index+4+itemLen], []byte{0x00}, []byte{})
		index += 4 + itemLen
		if itemType == "\x00\x00" {
			break
		}
		if name := netbiosItemType[itemType]; name != "" && itemType != "\x07\x00" {
			msg.WriteString(fmt.Sprintf("%s: %s\n", name, string(itemContent)))
		}
	}
	if msg.Len() == 0 {
		return nb, errNetbios
	}
	if err := yaml.Unmarshal([]byte(msg.String()), &nb); err != nil {
		return nb, err
	}
	return nb, nil
}

// netbiosEncode NetBIOS 名称编码
func netbiosEncode(name string) []byte {
	src := fmt.Sprintf("%-16s", name)
	var out []byte
	for _, a := range src {
		v := int(a)
		out = append(out, byte(v>>4)+0x41, byte(v&0x0f)+0x41)
	}
	return out
}

var (
	uniqueNames = map[string]string{
		"\x00": "WorkstationService",
		"\x03": "MessengerService",
		"\x06": "RASServerService",
		"\x1F": "NetDDEService",
		"\x20": "ServerService",
		"\x21": "RASClientService",
		"\xBE": "NetworkMonitorAgent",
		"\xBF": "NetworkMonitorApplication",
		"\x1D": "MasterBrowser",
		"\x1B": "DomainMasterBrowser",
	}
	groupNames = map[string]string{
		"\x00": "DomainName",
		"\x1C": "DomainControllers",
		"\x1E": "BrowserServiceElections",
	}
	netbiosItemType = map[string]string{
		"\x01\x00": "NetBiosComputerName",
		"\x02\x00": "NetBiosDomainName",
		"\x03\x00": "ComputerName",
		"\x04\x00": "DomainName",
		"\x05\x00": "DNS tree name",
		"\x07\x00": "Time stamp",
	}
	// negotiateSMBv1Data1 SMB1 negotiate 协商包
	negotiateSMBv1Data1 = []byte{
		0x00, 0x00, 0x00, 0x85, 0xFF, 0x53, 0x4D, 0x42, 0x72, 0x00, 0x00, 0x00, 0x00, 0x18, 0x53, 0xC8,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFE,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x00, 0x02, 0x50, 0x43, 0x20, 0x4E, 0x45, 0x54, 0x57, 0x4F,
		0x52, 0x4B, 0x20, 0x50, 0x52, 0x4F, 0x47, 0x52, 0x41, 0x4D, 0x20, 0x31, 0x2E, 0x30, 0x00, 0x02,
		0x4C, 0x41, 0x4E, 0x4D, 0x41, 0x4E, 0x31, 0x2E, 0x30, 0x00, 0x02, 0x57, 0x69, 0x6E, 0x64, 0x6F,
		0x77, 0x73, 0x20, 0x66, 0x6F, 0x72, 0x20, 0x57, 0x6F, 0x72, 0x6B, 0x67, 0x72, 0x6F, 0x75, 0x70,
		0x73, 0x20, 0x33, 0x2E, 0x31, 0x61, 0x00, 0x02, 0x4C, 0x4D, 0x31, 0x2E, 0x32, 0x58, 0x30, 0x30,
		0x32, 0x00, 0x02, 0x4C, 0x41, 0x4E, 0x4D, 0x41, 0x4E, 0x32, 0x2E, 0x31, 0x00, 0x02, 0x4E, 0x54,
		0x20, 0x4C, 0x4D, 0x20, 0x30, 0x2E, 0x31, 0x32, 0x00,
	}
	// negotiateSMBv1Data2 携带 NTLMSSP negotiate 的 session setup 包
	negotiateSMBv1Data2 = []byte{
		0x00, 0x00, 0x01, 0x0A, 0xFF, 0x53, 0x4D, 0x42, 0x73, 0x00, 0x00, 0x00, 0x00, 0x18, 0x07, 0xC8,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFE,
		0x00, 0x00, 0x40, 0x00, 0x0C, 0xFF, 0x00, 0x0A, 0x01, 0x04, 0x41, 0x32, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x4A, 0x00, 0x00, 0x00, 0x00, 0x00, 0xD4, 0x00, 0x00, 0xA0, 0xCF, 0x00, 0x60,
		0x48, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02, 0xA0, 0x3E, 0x30, 0x3C, 0xA0, 0x0E, 0x30,
		0x0C, 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A, 0xA2, 0x2A, 0x04,
		0x28, 0x4E, 0x54, 0x4C, 0x4D, 0x53, 0x53, 0x50, 0x00, 0x01, 0x00, 0x00, 0x00, 0x07, 0x82, 0x08,
		0xA2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x05, 0x02, 0xCE, 0x0E, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x57, 0x00, 0x69, 0x00, 0x6E, 0x00,
		0x64, 0x00, 0x6F, 0x00, 0x77, 0x00, 0x73, 0x00, 0x20, 0x00, 0x53, 0x00, 0x65, 0x00, 0x72, 0x00,
		0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x20, 0x00, 0x32, 0x00, 0x30, 0x00, 0x30, 0x00, 0x33, 0x00,
		0x20, 0x00, 0x33, 0x00, 0x37, 0x00, 0x39, 0x00, 0x30, 0x00, 0x20, 0x00, 0x53, 0x00, 0x65, 0x00,
		0x72, 0x00, 0x76, 0x00, 0x69, 0x00, 0x63, 0x00, 0x65, 0x00, 0x20, 0x00, 0x50, 0x00, 0x61, 0x00,
		0x63, 0x00, 0x6B, 0x00, 0x20, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x57, 0x00, 0x69, 0x00,
		0x6E, 0x00, 0x64, 0x00, 0x6F, 0x00, 0x77, 0x00, 0x73, 0x00, 0x20, 0x00, 0x53, 0x00, 0x65, 0x00,
		0x72, 0x00, 0x76, 0x00, 0x65, 0x00, 0x72, 0x00, 0x20, 0x00, 0x32, 0x00, 0x30, 0x00, 0x30, 0x00,
		0x33, 0x00, 0x20, 0x00, 0x35, 0x00, 0x2E, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
)
