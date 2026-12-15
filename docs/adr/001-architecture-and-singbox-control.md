# ADR-001: NodalRoute 核心架构与 `sing-box` 控制面决策

- **状态**：已采纳（M0 基准）
- **日期**：2026-12-15

## 背景与约束
1. 核心服务采用 **`sing-box`**，客户端采用 **Tauri 2 + Rust** 独立自研，目标平台 Apple Silicon macOS。
2. 借鉴 Clash Party 的日常高频工作流与覆写语义（全局/单订阅覆写、`+`/`!` 修饰符、深度合并），不复刻其 Electron/Node 代码。
3. 不在开发机通过 Homebrew 全局安装 `sing-box`；开发验证阶段使用远端 `sing-box 1.13.14` 节点校验编译产物，客户端运行期由用户指定内核路径或放入应用私有数据目录。

## 关键技术决策
1. **配置编译管线（`singbox-compiler`）**：
   - 支持 **Clash YAML**（含 `vless` / `hysteria2` / `socks5` / `trojan` / `ss` / `vmess` / `tuic`、`select` / `url-test` / `fallback`、`DOMAIN*` / `IP-CIDR*` / `DST-PORT` / `GEOIP` / `GEOSITE` / `MATCH`、`dns`、`sniffer`、`tun`）、**节点 URI 列表** 与 **原生 `sing-box` JSON** 三源输入。
   - 输出适配 **`sing-box` 1.12/1.13+ 现代 Schema**：采用 Rule Actions（`sniff`、`hijack-dns`）与新式 DNS Server 结构（`type: "https"` / `"udp"` / `"local"` + `domain_resolver`），并将 `GEOIP`/`GEOSITE` 自动映射为 `route.rule_set`（`.srs` 二进制规则集）。
2. **控制面安全（`experimental.clash_api`）**：
   - `sing-box` 的 `external_controller` 仅监听 TCP 地址而不直接提供 Unix Socket。
   - 每次启动 `sing-box` 时由 Rust 动态分配 `127.0.0.1:<ephemeral_port>` 并生成一次性高强度随机 `secret`（Bearer Token），仅驻留内存，绝不监听 `0.0.0.0` 且导出配置/日志时自动脱敏。
3. **单写者状态机与三态隔离（`core-model` + `orchestrator`）**：
   - 严格分离 `KernelState`、`SystemProxyState`、`TunState`，区分 `kernel_ready` 与 `traffic_routed`。
   - 通过串行命令队列与 `last-known-good` 指针确保并发切换与失败回滚的一致性。
