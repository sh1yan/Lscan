package portdb

// PortDefaultProtocol 显示该端口号默认应用服务
func PortDefaultProtocol(port int) (result string) {
	result = "unknown"
	if name, ok := commonlist[port]; ok {
		return name
	} else if name, ok := detailedlist[port]; ok {
		return name
	}
	return result
}
