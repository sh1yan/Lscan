# grdp（RDP 协议实现，第三方）

> 本目录是**第三方实现的分支**，不是 Lscan 原创代码。
>
> - 上游：[icodeface/grdp](https://github.com/icodeface/grdp)，许可证 **GPL-3.0**（见本目录 `LICENSE`）。
> - 本地改动（仅此两类）：`LoginWithDialerContext` / `Options.DialFunc` 注入拨号，让 RDP 走
>   `netx.Dialer`（SOCKS5、全局限速、`-time`）；ctx 到期强制关闭连接，避免半开连接挂死 goroutine。
> - 协议解析、加密与 PDU 结构沿用上游。
> - 使用方：`internal/plugins/rdp.go`。仓库整体的许可说明见根目录 `README.md` 的「致谢与许可」。
>
> 注意：GPL-3.0 与本仓库自有代码的 MIT 许可不同。二次分发时请保留本目录的许可证与来源说明。
