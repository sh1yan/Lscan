# SMB

> 本目录是 **vendor 进来的第三方实现**，不是 Lscan 原创代码。
>
> - 上游：[stacktitan/smb](https://github.com/stacktitan/smb)（MIT，见本目录 `LICENSE`）
> - 本地改动：`Options` 增加 `DialFunc`，`NewSession` 优先用它拨号，使代理 / 限速 / `-time`
>   对 SMB 生效；其它协议逻辑保持上游实现。
> - 用法见 `internal/plugins/smb.go`；仓库整体许可见根目录 `README.md` 的「致谢与许可」。

A Go package for communicating over SMB. Currently only minimal funcationality exists for client-side functions.

Here is a sample client that establishes a session with a server:

```go
package main

import (
	"log"

	"Lscan/pkg/smb/smb"
)

func main() {

	host := "172.16.248.192"
	options := smb.Options{
		Host:        host,
		Port:        445,
		User:        "alice",
		Domain:      "corp",
		Workstation: "",
		Password:    "Password123!",
	}
	debug := false
	session, err := smb.NewSession(options, debug)
	if err != nil {
		log.Fatalln("[!]", err)
	}
	defer session.Close()

	if session.IsSigningRequired {
		log.Println("[-] Signing is required")
	} else {
		log.Println("[+] Signing is NOT required")
	}

	if session.IsAuthenticated {
		log.Println("[+] Login successful")
	} else {
		log.Println("[-] Login failed")
	}

	if err != nil {
		log.Fatalln("[!]", err)
	}
}

```
