# NodalRoute 开发方案与早期 macOS 设计

早期方案以 Apple Silicon macOS 为目标。下文保留当时的阶段规划、接口设想和验收目标。当前双平台实现见[架构与功能边界](ARCHITECTURE.md)，开发检查见[验证矩阵](VALIDATION.md)。

## 服务路由与后续提案

[服务路由](SERVICE-ROUTING.md)的普通代理单节点出口已随 [1.2.12](releases/1.2.12.md) 发布。**服务路由与 TUN、Kill Switch 共存默认关闭**。仅 macOS 显式启用 `service-tun-preview` 的验证构建可复用已有保护范围。隔离环境实机验收待完成，暂缓搭建本机虚拟机。参见[验收记录](SERVICE-ROUTING-VALIDATION.md)和[开发顺序](SERVICE-ROUTING.md#9-开发顺序)。

**暂缓开发[跨订阅服务出口的显式安全授权](SERVICE-ROUTING-AUTHORIZATION.md)，保留技术研究。** [可行性评审](SERVICE-ROUTING-AUTHORIZATION-REVIEW.md)记录了拨号权限隔离、服务归属和独立撤销方面的缺口。该提案不进入当前排期，不作为 Service Routing P0 的前置条件。现有保护会话不追加例外。

**暂停 [Network Workspaces · 网络工作空间](NETWORK-WORKSPACES.md) 立项**。保留单内核按会话选路、凭据安全和独立撤销的技术研究。工作空间不进入当前排期，也不作为服务路由的前置条件。

网络可靠性与私有组网的其他安排见[智能分流、网络可靠性与私有组网开发方案](NETWORK-INTELLIGENCE-PLAN.md)。

## 要解决的问题

用户能在自己的 Mac 上决定代理何时启用、哪些流量直连、哪些流量经代理，以及使用哪一版 `sing-box` 内核。遇到断网、规则异常、`.srs` 规则集加载失败或订阅更新失败时，应用应能显示当前生效的配置与系统真值状态，并提供可验证的自动回滚与恢复路径。首版兼容用户现有的 **Clash YAML** 订阅与 **原生 `sing-box` JSON**，通过 Rust 配置编译器统一生成受控的 `sing-box` 运行配置作为真实验收输入。

## 独立自研与开源参考

| 路线 | 选择与定位 | 原因与工程边界 |
| --- | --- | --- |
| **完全独立自研（采用）** | 基于 **Tauri 2 + Rust** 从零构建原生状态机、配置编译器与 macOS 网络接入层 | 自主掌控四层配置隔离、类型安全状态机、macOS 授权与归属感知恢复账本，避免遗留耦合 |
| Fork Clash Verge Rev | 不直接 Fork | 上游面向 Mihomo 体系及多平台历史包袱，且 `sing-box` 的 JSON Schema、规则集与控制面差异较大 |
| 借鉴 Clash Party | **借鉴功能心智与覆写语义，不复刻其 Electron/Node 代码** | Clash Party 为 Electron + TypeScript 架构；NodalRoute 仅在产品体验与配置覆写语法上保持兼容 |

相关参考：[sing-box 源码与文档](https://github.com/SagerNet/sing-box) · [Clash Party 源码与特性](https://github.com/mihomo-party-org/clash-party) · [Clash Verge Rev 源码与许可证](https://github.com/clash-verge-rev/clash-verge-rev)

## Clash Party 的参考与兼容范围

| 参考点 | 在 NodalRoute（`sing-box` 核心）中的安排 |
| --- | --- |
| 全局和单订阅覆写 | 承接“订阅源与用户覆写分离”的心智。编译管线顺序：`原始输入（Clash YAML / 节点 URI / sing-box JSON）→ 转译规范化 → 全局覆写 → 单订阅覆写 → 运行时安全注入`。支持 `+rules` 前置、`rules+` 追加、`!` 强制替换与深度合并；刷新前预览语义 Diff 与规则溯源，刷新后保留本地修改。 [覆写指南](https://clashparty.org/docs/guide/override) · [YAML 合并规则](https://clashparty.org/docs/guide/override/yaml) |
| JS 覆写、多订阅聚合与 WebDAV | M3 通过纯 Rust 嵌入隔离 JS 沙箱兼容 `main(config)` 覆写（无宿主机文件与网络权限）；M4 提供原生多订阅聚合过滤与 WebDAV 端到端加密备份同步。 |
| 极客观测与诊断增强 | 在连接与日志基础上，增加 **`.srs` 规则集状态监控**（防止 `download_detour` 死锁）、**Rule Lab（域名/IP/进程分流与 DNS 模拟器）** 以及 **Network Doctor（预期态 vs macOS 实际态对账）**。 |
| macOS TUN 和权限 | M3 阶段对照 Clash Party 与 SFM（`sing-box` for macOS）的实际安装与清理行为，逐项记录授权触发点、Helper 生命周期、休眠唤醒及卸载后的 DNS/路由状态。 [Clash Party macOS 排查](https://clashparty.org/docs/issues/macos) |

## 开发顺序

| 阶段 | 用户可以完成的操作 | 进入下一阶段的条件 |
| --- | --- | --- |
| **0. 架构奠基与 PoC** | 搭建 Cargo Workspace + Tauri 2 脚手架；完成 `sing-box` `clash_api` 随机端口与 Token 联调、macOS `SystemConfiguration` FFI 授权验证、真实 Clash YAML 转 `sing-box` JSON 基线测试 | 产出架构决策与真机授权验证记录，确认无阻塞性底层未知数 |
| **1. 本机代理** | 导入 Clash YAML 或 `sing-box` JSON，通过配置编译器生成有效配置并用 `sing-box check` 预检；启停指定版本 `sing-box`；切换策略组节点与批量测速；查看连接、命中规则与日志。应用在 `127.0.0.1` 提供代理端口 | 一条真实请求经本机混合端口成功转发，并能在应用内查到该连接与命中规则；无效配置和内核异常退出均可精确诊断并自动回滚 |
| **2. 系统代理（日常试用基线）** | 显式接管所选 macOS 网络服务的代理设置，实时监听外部改写冲突，关闭后精准恢复。支持 HTTPS 订阅手动/定时刷新、全局与单订阅覆写、`.srs` 规则集监控、原生菜单栏托盘与 Network Doctor | 普通退出、内核崩溃、`kill -9` 强杀重开、授权取消、Wi-Fi 切换与第三方工具改写代理场景全部真机通过；可作为日常客户端替换使用 |
| **3. TUN 与极客能力** | 按需启用 TUN 虚拟网卡，查看特权组件状态，主动安装、停止或卸载；使用 Rule Lab 推演分流与 DNS、沙箱化 JS 覆写与 Clash Party 配置导入 | 真机通过 DNS、路由、休眠唤醒、切网和卸载后零残留验证；Rule Lab 推演结果与实际内核行为一致 |
| **4. 生态同步与自动化** | WebDAV 加密同步、基于 Wi-Fi SSID 的场景自动化、`nodalroute` 伴侣 CLI、`sing-box` 大版本 Schema 迁移顾问与签名公证 | 跨机配置同步恢复通过，CLI 与场景切换稳定运行 |

## 组件职责与数据

| 组件 | 职责 |
| --- | --- |
| **Tauri 窗口与原生托盘** | 薄展示层，通过 [TypeScript invoke 封装](../apps/desktop/src/api.ts)与 [Rust 命令注册](../apps/desktop/src-tauri/src/main.rs)渲染状态与发送操作。严格区分并独立展示「内核运行态」「系统代理态」「TUN 态」与真实网络连通性 |
| **Rust 应用编排层（Single-Writer）** | 串行处理启停、订阅刷新与配置切换指令；维护 `core-model` 类型状态机；统筹回滚事务与系统设置恢复账本 |
| **配置编译器（`singbox-compiler`）** | 将 Clash YAML / 节点 URI / 原生 `sing-box` JSON 编译为规范 `config.json`；执行全局与单订阅覆写、版本 Schema 适配（如 1.11+ Rule Actions、1.12+ DNS 格式）、语义 Diff 与规则溯源 |
| **`sing-box` 子进程（`singbox-manager`）** | 执行分流、DNS、代理协议与 `rule_set` 解析；通过 `experimental.clash_api` 提供策略组、测速、连接、规则命中与流量数据 |
| **macOS 网络接入（`macos-net` / `tun-provider`）** | 通过 `SystemConfiguration` 原生 FFI 读写当前网络服务代理并订阅 `SCDynamicStore` 变更事件；阶段 3 单独定型并落地 TUN 接入与卸载管理 |

### 配置分层与原子切换
- **四层隔离存储**：原始订阅/导入文件、用户覆写（全局 + 单订阅）、编译生成的候选/生效 `config.json`、以及上一次可用版本（`last-known-good`）物理隔离保存。
- **先预检再切换**：更新订阅或修改覆写时，先生成候选 `config.json`，调用 `sing-box check -c candidate.json` 校验，通过后再切换运行实例并做 `clash_api` 健康探针确认；任何阶段失败均保留或秒级回滚至 `last-known-good`，界面明确展示失败阶段、行号与恢复结果。
- **多内核管理**：记录每个 `sing-box` 二进制的来源、`sing-box version` 与 SHA-256 哈希，支持一键切换版本与回退上一可用版。 [sing-box 配置文档](https://sing-box.sagernet.org/configuration/) · [sing-box 实验性 Clash API](https://sing-box.sagernet.org/configuration/experimental/clash_api/)

## 运行权限与系统恢复

- **启动与控制面安全**：普通用户进程启动 `sing-box`，代理入站默认仅绑定 `127.0.0.1` 环回地址。由于 `sing-box` 的 `experimental.clash_api.external_controller` 监听本地 TCP 端口而非 Unix Socket，Rust 层每次启动时动态分配空闲环回端口并生成一次性高强度随机 `secret`（Bearer Token）注入运行时配置（仅驻留内存），禁止监听 `0.0.0.0`。
- **启用系统代理**：先确认内核及混合端口就绪，再读取目标网络服务的完整原值（HTTP/HTTPS/SOCKS 开关与端口、PAC URL、Bypass 列表）持久化写入 `RecoveryLedger`（`fsync`）后才提交 `SCPreferences`；写入后立即回读系统真值校验。普通账号与管理员账号的授权行为在真机分别验证。 [Apple SystemConfiguration](https://developer.apple.com/documentation/systemconfiguration) · [SCPreferencesCreateWithAuthorization](https://developer.apple.com/documentation/systemconfiguration/scpreferencescreatewithauthorization%28_%3A_%3A_%3A_%3A%29)
- **归属感知恢复**：正常退出时先恢复自身持有的系统代理，再停止 `sing-box`；内核异常退出时由运行中的 Rust 应用层立即恢复；应用被强制退出（`kill -9`）或崩溃后，下次启动优先扫描 `RecoveryLedger` 执行对账。仅当系统当前值仍等于本应用写入值时才恢复对应字段；若检测到被用户或外部 VPN 改写，绝不强行覆盖，界面标记冲突状态并给出当前值与人工处理入口。
- **TUN 接入路线**：阶段 3 正式评估并验证两条路线后定型：
  1. **路线 A（推荐起步）**：极简 Rust 特权 Helper（`launchd`）配合独立 `sing-box` 二进制的 `tun` 入站（`auto_route` + `auto_detect_interface`），无需 Apple 受限 Network Extension 审批，需严格审计提权边界、路由/DNS 清理与卸载入口。
  2. **路线 B（系统扩展级）**：`NEPacketTunnelProvider` 嵌入 `libbox`，遵循 Apple Network Extension 生命周期，需付费开发者账号与 NE Entitlement。
  所有安装、提权与更新必须在用户显式确认后触发，并展示组件版本、路径及一键彻底卸载入口。 [sing-box TUN 配置](https://sing-box.sagernet.org/configuration/inbound/tun/) · [Apple Network Extension 部署](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- **凭据与诊断脱敏**：订阅链接、节点密码、WebDAV 凭据由 macOS Keychain 托管；运行时 `clash_api` `secret` 不写入持久化配置文件；导出的日志与诊断报告自动脱敏。连接详情基于 `clash_api` 实时返回目标地址、进程名、命中规则 / `rule_set`、出站链与传输量。

## 验收用例

| 场景 | 预期结果 |
| --- | --- |
| 导入最小 `direct` 配置，以本机 HTTP 服务作为目标 | 请求通过 `127.0.0.1` 混合端口获得预期响应，连接详情与日志可追踪到对应目标和命中规则 |
| 导入用户真实 Clash YAML（含策略组、`proxy-providers` / `rule-providers`）并切换节点 | 编译器无损转译为合法 `sing-box` JSON（通过 `sing-box check`），支持策略组切换、`urltest` 与 `.srs` 规则集加载 |
| 同一订阅连续刷新，期间保留全局与单订阅覆写 | 原始订阅与本地修改可追溯，规则顺序与预览 Diff 一致，刷新失败时自动保留上一版正常运行 |
| 候选配置语法错误、`.srs` 规则集下载失败、内核启动超时 | 界面显示具体失败阶段与错误细节，上一版可用配置保持或回滚恢复，僵尸进程与临时监听清理干净 |
| 启停高频重复触发、同一配置连续切换 | Rust 单写者状态机与进程守卫保证实际运行实例和界面状态严格一致 |
| 原代理包含 PAC 或 Bypass 列表，运行期间 Wi-Fi 切换或被其他应用改写 | `RecoveryLedger` 正确处理原值保留、字段缺失与外部冲突标记；切换网络服务后可查询真实系统状态 |
| 内核崩溃、应用被 `kill -9` 后重开、系统授权弹窗取消 | 准确恢复或上报冲突；授权取消时不产生半截接管状态，界面反映真实系统配置 |
| TUN 启停、休眠唤醒、切网、彻底卸载 | 路由表（`netstat -nr`）与 DNS（`scutil --dns`）状态可查；退出或卸载后按约定还原干净，零残留 |

自动化测试覆盖 `singbox-compiler` 转译与覆写矩阵、`RecoveryLedger` 状态机穷举决策、以及真实 `sing-box check` 与本地 HTTP 转发集成测试；macOS 真实系统授权、网络切换与恢复结果另行留档记录。
