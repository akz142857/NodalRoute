# ADR-002: macOS 系统代理恢复与 TUN 接入路线

- **状态**：已采纳（M0 基准）
- **日期**：2026-12-15

## 1. 系统代理（`macos-net`）
- 使用 `system-configuration` crate（Apple `SystemConfiguration.framework` 原生 FFI）读取和修改 `SCPreferences` 中的 `Proxies` 字典，避免频繁调用 `networksetup` 产生进程开销与文本解析歧义。
- **归属感知恢复账本（`RecoveryLedger`）**：
  - 修改任何 NetworkService 前，先持久化其完整原始代理配置（HTTP/HTTPS/SOCKS/PAC/Bypass）并 `fsync`。
  - 写入后立即回读系统真值核验；只有完全匹配时才报告 `SystemProxyState::Active`。
  - 恢复时逐字段比对：`当前系统值 == NodalRoute 写入值` 才还原为 `original`；若不一致，判定被外部 VPN/用户修改，上报 `ProxyConflict` 而不强行覆盖。
  - 应用 `kill -9` 强杀重开时，启动初期优先扫描未关闭账本执行自愈对账。

## 2. TUN 虚拟网卡（`tun-provider`）
- 抽象 `TunProvider` trait，隔离控制逻辑与提权实现：
  - **路线 A（默认实现）**：生成或安装受控 `launchd` 特权 Helper，使用 `sing-box` 的 `tun` inbound（`auto_route: true`、`auto_detect_interface: true`、`stack: "mixed"`），安装、启动、停止与彻底卸载均由用户显式触发，卸载时清理 plist 与残留路由/DNS 检查。
  - **路线 B（未来扩展）**：Apple `NEPacketTunnelProvider` + `libbox.xcframework`（需付费 Apple Developer 账号与 Network Extension Entitlement）。
