//go:build cgo

// 启用 CGO 时使用 mattn/go-sqlite3：纯本地、无网络依赖，SQLite 编进二进制。
//
// 选它的理由：模块缓存里唯一能在离线环境直接编译的 sqlite 驱动；
// modernc.org/sqlite（纯 Go）在只读模块缓存下缺 lock 权限、无法拉取依赖。
// 代价是需要 C 编译器，因此 driver_stub.go 保留了 CGO_ENABLED=0 的退化路径。
package ledger

import (
	_ "github.com/mattn/go-sqlite3" // 注册 "sqlite3" 驱动
)

const driverName = "sqlite3"
