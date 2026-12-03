//go:build !cgo

// 纯静态构建（CGO_ENABLED=0）没有 sqlite 驱动：
// 这里不注册任何驱动，Open 返回 ErrNoDriver，调用方退化成"不记台账"。
// 扫描主流程（存活/端口/插件/PoC/报告）不依赖台账，因此静态构建依旧可用。
package ledger

const driverName = ""
