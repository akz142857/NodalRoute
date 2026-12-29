# NodalRoute iOS 开发与商业化方案

> 日期：2026-12-27
> 项目基线：NodalRoute 桌面端 v1.2.19（Release 标记 `37a2f1e`）
> 定位：独立、自带节点配置的跨平台网络代理客户端。先自用，后评估 App Store 商业化。
> 状态：已决定采用 Monorepo。M0 技术验证进行中，详见 [数据面实验记录](M0-PACKET-FLOW.md)。已完成[首个真机 TCP 往返](M0-B-DEVICE.md)。[故障恢复、双栈及切网](M0-B-RECOVERY.md)已完成开发与隔离验证，待真机验收。[Rust 节点导入与内核加载](M0-C-NODE-IMPORT.md)已完成离线和回环验证。[M1 多配置与扩展交付](M1-DELIVERY.md)已通过离线、模拟器双进程和本机协议回环验证，[真机停用配置](M1-CONTROLLED-TUNNEL.md)三次超时，无密钥探针也未收到回调。[订阅与节点](M1-SUBSCRIPTIONS.md)已接入，待真实服务验收。尚未验收生产可靠性、公开分发或审核可行性。

## 1. 决策摘要

开发原生 NodalRoute iOS 客户端，先在自有 iPhone 验证，再评估商业化。用户自备远端，不销售节点、不开设账号、不经营转发服务。保留桌面端 MIT 代码及现有独立发布渠道。

- SwiftUI 主应用通过 NETunnelProviderManager 管理独立的 Packet Tunnel Extension。界面分开呈现系统状态、内核就绪、实际配置和出口证据。
- 复用 Rust 解析、规则计算、订阅变更约束和测试样本。iOS 使用单独的编译目标和运行配置。主 App 当前使用批量 C ABI，扩展不加载 Rust 编译器。
- **首要决策是数据包如何进出引擎。** 锁定的 libbox 常规 OpenTun 要求 UTUN 文件描述符。Apple [DTS 说明](https://developer.apple.com/forums/thread/756852)没有受支持的取得方式。排除私有属性、KVC、枚举系统描述符及任何失败后回退到这些路径的实现。
- M0 试验用公开 NEPacketTunnelFlow 批量收发 IP 包，经隔离的内存接口接入 sing-box。先证实真实内核可往返合成包，再验证有授权的远端隧道、吞吐、耗电和用途。若代价不可接受，评估有公开包接口及适配许可的引擎，或缩小到系统支持的 [IKEv2/IPsec](https://developer.apple.com/documentation/networkextension/personal-vpn)，重新确认协议需求。
- 公共 API、Apple 对隧道用途的要求、GPL 与分发条款、区域合规分别验收。M0 立即梳理许可，未明确前保留个人本地验证范围，不承诺 iOS 闭源、公开源码或上架。

### M0 与 M1 当前进度

| 门槛 | 状态 |
| --- | --- |
| 移动内核 | 固定 sing-box 1.14.9，复用 libbox 平台桩，自建最小注册表。M0-A 从 78 个模块精简至 29 个。M0-B 支持 Shadowsocks 2022 TCP/UDP，共 32 个。M1 接入 uTLS 与 WebSocket 客户端后为 38 个 |
| 长生命周期通道 | 已验证合成 IPv4/IPv6 双向批量处理、背压、超时、取消和重新启动。真机已在系统 flow 上完成一次 TCP 收发。高负载、切网、资源预算待验证 |
| Apple 接口 | 已从构建路径移除 UTUN 描述符依赖、进程操作、性能采样及上游 Apple TLS 动态查找。静态库与最终 App、扩展通过已知风险检查。未完成全面平台审计 |
| 双 Target | [SwiftUI App 与 Packet Tunnel](../../apps/ios/project.yml) 已完成模拟器构建、设备构建与开发签名安装，扩展在预检成功后才设置单地址路由 |
| 真机验收 | [iPhone 17 Pro / iOS 27.4](M0-B-DEVICE.md) 单目标 TCP 通过。扩展采样读 5 包、写 5 包，Mac 应答 1 次，测试配置移除后回读为空 |
| 恢复与双栈 | Mac 回环已验证对端断开、故障期启动拒绝、进程强制退出后重新认证、隧道内双栈 TCP/UDP 与 A/AAAA。系统偏好恢复、分域解析和切网尚未真机验收 |
| 节点导入 | [M0-C 导入与内核加载](M0-C-NODE-IMPORT.md) 复用 Rust 解析与校验，支持独立 Shadowsocks 链接、Base64 和受限 JSON、YAML。主 App 离线加载后关闭，Mac 回环验证选中节点的双栈数据面。导入节点尚不用于系统 VPN |
| M1 配置 | 在[加密快照](M1-PROFILES.md)基础上支持 8 份独立配置、各自两版、命名、更新、切换、回滚和旧索引迁移 |
| M1 交付 | [一次性加密交付](M1-DELIVERY.md)仅传选中出站，模拟器验证私有隔离、跨进程接收与回执。真机签名及临时配置清理通过，停用状态未收到回执 |
| M1 本地节点 | [手动添加、编辑、删除、导入预览和订阅副本](M1-LOCAL-NODES.md)。保留节点选择、回滚和策略组校验 |
| M1 订阅 | [HTTPS 手动导入与更新](M1-SUBSCRIPTIONS.md)、受限混合订阅预览、唯一匹配、名称与协议搜索、排序、单节点与批量 TLS 测速、停止及重试。使用合成数据和回环服务验证 |
| M1 产品 | [四个标签页、订阅额度与到期、节点收藏、短期测速缓存及前台自动更新](M1-PRODUCT.md)。未接入常驻隧道控制和系统后台刷新 |
| M1 出站 | Trojan、VLESS 的 TLS 与 WSS，以及 VLESS 的 Reality、Vision 和组合已通过本机回环。[选中节点受控启动](M1-CONTROLLED-TUNNEL.md)已完成隔离回环，未在真机启动 |
| 分发评估 | [许可初查](LICENSE-REVIEW.md)识别到 sing-box、sing-tun、sing 的 GPL 义务。公开分发待审查 |

下一步在明确允许改变 VPN 选择的空闲设备上，先验证临时启用配置后的离线回执与清理，再单独验收选中节点的短时连接。允许断网后，再按[真机验收手册](M0-B-RECOVERY.md)验证对端断开、扩展退出与配置恢复，再运行双栈和切网用例。当前局域网方案只检查蜂窝路径识别与回切恢复，蜂窝业务连续性需另备可达的受控远端。

## 2. 现有资产分析

根据公开 README、Release、Cargo 工作区、架构文档和若干 crate 入口核对，当前桌面端具备以下基础：

| 资产 | 已有情况 | iOS 可复用方向 |
| --- | --- | --- |
| 产品与品牌 | NodalRoute，macOS 13+ / Windows x64 | 同品牌、同术语、原生移动端信息架构 |
| 前端 | Tauri 2 + React + TypeScript | 复用交互逻辑、经过验证的术语和原创品牌资产，不直接移植桌面 UI |
| 核心逻辑 | Rust 工作区，客户端 MIT | 核心数据模型、编译规则和测试用例 |
| 代理引擎 | v1.2.19 内置 sing-box 1.14.9，以独立进程运行 | 验证同版本 Apple 库构建、后续锁定可用版本。嵌入式集成须重新审查许可 |
| 导入 | Clash YAML、sing-box JSON、节点 URI 等 | 优先复用解析和转换代码 |
| 出口与推演 | Rule Lab、服务路径检测、AI 出口保护 | 作为移动版差异化。区分预览、实测、系统实际接管 |
| 高级路由 | 策略组、链式代理、DNS、分流覆写 | 分阶段支持。避免首版引入复杂或未经 Apple 平台认可的场景 |
| 备份 | WebDAV 加密备份 | 后续评估跨平台格式兼容。首版使用本地导入导出 |
| 开发基础 | Cargo workspace、配置验证、CI、运行时不变量 | 扩展跨平台单元测试、iOS 真机测试、许可证检查 |

**重要区别：** 桌面端的 macOS TUN、PF 防火墙、管理员进程、自定义内核下载、Node 子进程执行 JS、进程身份识别、按进程分流都不是 iOS 的可直接移植能力。Windows 版当前不支持 TUN。不能把桌面端功能清单当作 iOS 的已实现功能。

### 2.1 模块迁移矩阵

| 仓库模块 | 建议 | 说明 |
| --- | --- | --- |
| `crates/core-model` | 优先复用 | 数据结构、状态枚举、错误类型。验证 iOS target 编译 |
| `crates/singbox-compiler` | 有条件复用 | URI、Clash、JSON、覆写、引用检查、Rule Lab。新增平台能力描述与 iOS 运行时注入 |
| `crates/net-probe` | 拆分后复用 | 只复用纯计算、探测数据结构和适用的客户端请求。不默认启动本地服务或跨进程控制 |
| `crates/sync-backup` | V1.0 本地交换候选 | 复用加密信封和版本迁移测试。把密钥保存、文件选取改成 iOS 原生 |
| `crates/orchestrator` | 复用设计与纯逻辑 | 现有编排依赖桌面系统状态和进程。提取事务状态机，不整体复用 |
| `crates/singbox-manager` | 重写运行时适配层 | 桌面子进程 → iOS Extension 内嵌引擎 |
| `crates/tun-provider`、`macos-net`、`local-net` | 不直接移植 | iOS 无桌面提权、系统代理与进程管理接口。改用公开 Apple API |
| `crates/cli` | 测试与开发工具 | 保持桌面 CLI。对照生成配置和黄金样本 |
| `apps/desktop` | 保持独立 | 不为 iOS 大改 Tauri 应用 |

已核实 `singbox-compiler/src/js_sandbox.rs` 依赖 `std::process::Command` 启动 Node。iOS 必须单独禁用 JS 覆写路径（编译特性、导入预检和界面一致），不可静默跳过导致用户规则语义变化。对不支持的配置给出明确错误或预览警告。

## 3. 产品规划

### 3.1 核心用户

1. 自有代理或企业远程网络的用户。
2. 已使用 NodalRoute 桌面版，希望多设备共享路由配置的用户。
3. 需要看懂分流结果、实际网络出口及连接质量的技术用户。

### 3.2 功能优先级

| 功能 | M0 技术验证 | V0.1 自用 | V1.0 提审候选 | 后续 |
| --- | :---: | :---: | :---: | :---: |
| 真机 VPN 启停、授权 | ✓ | ✓ | ✓ | |
| 单个自有测试节点 | ✓ | ✓ | ✓ | |
| 原生手动节点/URI 导入 | | ✓ | ✓ | |
| Clash YAML / sing-box JSON | | ✓ | ✓ | |
| HTTPS 订阅更新、预览、回滚 | | ✓ | ✓ | |
| 协议支持矩阵与节点选择 | | ✓ | ✓ | |
| 策略组、DNS、IPv4/IPv6 | | ✓ | ✓ | |
| 延迟测试、路由推演 | | ✓ | ✓ | |
| Wi-Fi / 蜂窝切换、睡眠唤醒 | | ✓ | ✓ | |
| 本地流量汇总、脱敏日志 | | 基础 | ✓ | |
| 原创中英文 UI、隐私说明 | | 基础 | ✓ | |
| 出口保护与风险提示 | | 观测 | 合规验证后 | 增强 |
| 节点历史质量评分 | | | 基础手动/自动选优 | ✓ |
| 链式代理、跨订阅组 | | | | ✓ |
| 兼容桌面加密备份的本地导入导出 | | | 候选，验证跨版本恢复 | 增强 |
| WebDAV 同步 | | | | 专项评估 |
| iPad、快捷指令、系统组件 | | | | ✓ |
| JS 覆写、MITM/HTTPS 解密、任意内核下载 | | 不做 | 不做 | 独立评估 |
| 节点销售、广告、账户、开发者流量转发服务器 | | 不做 | 不做 | 不做 |

协议范围：首个端到端用例已选用自建节点支持的 Shadowsocks 2022 TCP。M1 已增加 VLESS 与 Trojan 的 TCP + TLS、WSS，以及 VLESS 的 Reality 与 Vision 子集。随后评估 VMess、Hysteria2、AnyTLS、TUIC 等**候选项**。实际可用性取决于锁定内核、构建标签、配置转换和真机测试。不能仅依据桌面 README 宣称全部已支持。

[功能补齐与验收范围](IOS-FEATURES.md)记录当前开发分支的增量。VMess 和 Hysteria2 已接入受限客户端并通过本机加载，真实服务互通待测。前台策略组监测和后台订阅更新均需用户开启。跨端备份只迁移节点。

### 3.3 产品界面

[M1 已实现四个一级 Tab](M1-PRODUCT.md)，覆盖本地配置、多订阅管理、更新记录、节点分组筛选和历史质量。[连接状态模型](M1-PRODUCT.md#m2-连接状态准备)已区分本机、交付、系统隧道和受控流量证据。[M2 VPN 生命周期](M2-VPN.md)已接入正式配置、首页控制、重连、计时、流量和失败恢复。[M2 路由与 Rule Lab](M2-ROUTING.md)已支持按配置保存全局与规则模式、连接前策略组选路、规则集更新与冲突检查、DNS 路径分析、离线推演、连接诊断和脱敏导出。[M3 稳定性准备](M3-STABILITY.md)已接入定时检查、切换保护、加密配置备份和内存采样。[离线长稳与异常恢复](M3-ENDURANCE.md)已加入持续收发、内存趋势分析、故障重建和诊断报告校验。[内核重建与释放验证](M3-LIFECYCLE.md)记录启动长尾修复、对象回收和离线浸泡数据。下表保留目标范围，系统 VPN 控制与实际出口观测待真机验收。

| 页面 | 内容 |
| --- | --- |
| 概览 | VPN 状态、当前配置/实际出口、连接开关、上下行汇总、最近错误 |
| 节点 | 订阅列表、策略组、节点搜索与选择、手动测速、导入和更新 |
| 活动 | 路由推演、实际连接信息（能力允许时）、诊断、出口检测及数据来源 |
| 设置 | 隐私、DNS、导入导出、实验能力、关于、内核版本和许可证 |

- 首页只显示必要信息。重要操作可达，复杂配置放二级页面。
- 使用桌面品牌识别元素。移动端重新设计布局、手势、状态、无障碍、深浅色。
- 连接状态至少区分「系统 VPN 已建立」「内核就绪」「已观测到代理路径」。没有证据时显示未知，不能显示虚假的安全状态。
- 新用户第一次连接前阅读数据处理说明，系统 VPN 授权由系统弹窗处理。

## 4. 技术架构

### 4.1 整体结构

```mermaid
flowchart TD
    A[SwiftUI App] --> B[App 控制面 Swift Actor]
    B <--> C[Rust FFI 解析 编译 推演]
    B --> D[本地配置库和 Keychain]
    B --> E[NETunnelProviderManager]
    B --> F[单次密文消息与共享钥匙串密钥]
    E --> G[PacketTunnelProvider]
    F --> G
    G <-->|公开 packetFlow 包读写| H[内存包接口与引擎适配器]
    H --> I[用户自备远端服务]
    G --> J[脱敏状态与代次]
    J --> B
```

主 App 负责导入、配置、编译预览、用户操作。Extension 负责隧道生命周期和数据面，不依赖主 App 常驻、不在扩展里执行订阅刷新或全量 Rust 编译。主应用通过系统 VPN 管理接口管理 VPN，必要时使用 Provider 的消息接口读取状态或发送经过验证的控制命令。

**平台关键门槛：** Apple TN3120 明确说明 Packet Tunnel Provider 预期用于把网络包传往远端 VPN 隧道，不支持将它滥用为通用内容过滤器、代理监听服务器或在接管流量后随意送到其他接口。sing-box 客户端的自定义代理协议和规则行为必须逐项对照此文档。已有同类 App 并不证明本实现合规。商业候选先做符合预期的远端隧道、明确的系统路由边界。无法证明兼容的直连分流和过滤功能不纳入提审。若核心协议形态与 Apple 预期用途无法兼容，应停止该商业方案，评估符合要求的标准远程隧道，而不是使用私有 API 或隐藏功能。

### 4.2 技术栈决策

| 层 | 选型 | 原因 |
| --- | --- | --- |
| iOS UI | SwiftUI + Swift Concurrency | 原生体验、系统集成 |
| 最低 iOS | 暂定 iOS 17 | 降低兼容负担。按自用设备与用户需求调整，区别于提交时必须使用的最新版 SDK 要求 |
| 隧道管理 | NETunnelProviderManager / NETunnelProviderSession | 自定义隧道的系统控制面，继承 NEVPNManager |
| 扩展 | NEPacketTunnelProvider | 仅实现经验证的预期用途 |
| 引擎抽象 | Swift protocol + Apple 平台 libbox 适配 | 隔离引擎版本和后续替换。接口边界本身不改变 GPL 义务 |
| FFI | M0-C 已采用 C ABI。接口扩展后再评估 UniFFI | Swift 提供有界缓冲区，Rust 一次返回目录与所选配置，调用结束后不持有外部指针 |
| Rust 产物 | 静态库 / XCFramework，device arm64 与 simulator 分开 | 支持原生 Xcode 构建。模拟器不代替真机 VPN 验证 |
| 存储 | M1 使用受保护的加密文件、私有 Keychain 目录和单独的交付密钥共享组 | 本地配置、凭据与最小跨进程共享 |
| 测试 | Rust cargo test + XCTest / XCUITest + 真机矩阵 | 逻辑、界面、网络三层验证 |
| CI | 现有 GitHub Actions + macOS runner | 独立 iOS workflow，不阻断桌面发布 |

Apple 的签名、SDK、entitlement 要求随时间变化。M0 用实际开发者 Team、Xcode 和设备验证可用权限，而不是假设免费账号能签 Network Extension。

### 4.3 Monorepo 目录规划

```text
NodalRoute/
├── apps/
│   ├── desktop/                 # 原有 Tauri 应用
│   └── ios/
│       ├── NodalRoute.xcodeproj
│       ├── NodalRouteApp/
│       │   ├── Features/
│       │   ├── ViewModels/
│       │   └── Services/
│       ├── PacketTunnel/
│       │   ├── PacketTunnelProvider.swift
│       │   └── EngineAdapter.swift
│       ├── Shared/
│       ├── Tests/
│       └── UITests/
├── crates/
│   ├── core-model/              # 已存在
│   ├── singbox-compiler/        # 已存在
│   ├── ios-bridge/              # 已有，主 App 静态库与 C 头文件
│   └── ...                      # 保持现有模块
├── fixtures/
│   └── shared-profiles/         # 新增，脱敏跨平台配置样本
├── scripts/
│   └── ios/
│       ├── m0/                 # 已有，隔离实验
│       ├── build-core.sh       # 计划
│       └── build-ffi.sh        # 计划
├── docs/
│   └── ios/
│       ├── ARCHITECTURE.md
│       ├── VALIDATION.md
│       ├── LICENSE-REVIEW.md
│       └── RELEASE-CHECKLIST.md
└── .github/workflows/ios.yml
```

仓库采用 Monorepo，按交付需要新增上述路径，当前双 Target、共享 scheme 与 XcodeGen 工程规格位于 `apps/ios/`，内核构建、Swift 收发与实验测试位于 `scripts/ios/m0/`。本地构建产物放在忽略的 `target/ios-m0/`。勿将开发者凭据、描述文件、私有配置、内核二进制纳入 Git。

- [桌面版本检查](../../scripts/github-release.py#L33)要求 workspace 成员同版本。桥接 crate 继承 workspace 版本，iOS 产品使用独立的 MARKETING_VERSION 和 CURRENT_PROJECT_VERSION。移动端依赖和构建步骤按 target 隔离，宿主检查无需签名或 Xcode 工程生成物。
- 桌面继续占用 GitHub Latest。iOS 使用 `ios/vX.Y.Z` 标签与 TestFlight/App Store。若确需 GitHub Release，显式使用 [make_latest=false](https://docs.github.com/en/rest/releases/releases)，并验证 macOS 和 Windows 原有 latest.json 与 latest-windows.json 仍可下载且签名有效。
- 保留 [当前发布门槛](../../scripts/github-release.py#L57)要求的同一 main SHA 上 ci.yml、windows.yml 成功记录。新 iOS workflow 单独管理，覆盖 Swift、共享 Rust、fixture、锁文件和构建脚本的修改。发布环境与凭据分离，未受信任 PR 不接触密钥。
- 公开推送 iOS 专属代码前确定公开范围及授权。若将来需要受限权限或已取得闭源商业授权，再评估拆分私有应用仓库和版本化共享核心。仓库边界本身不改变组合分发义务。

### 4.4 Rust / Swift 交互

[M0-C 实现](M0-C-NODE-IMPORT.md) 已通过 `nr_ios_compile` 合并节点识别、解析、选择和受限编译，由 `NRCheckNode` 验证内核启动与关闭。M0-C 当时仅处理节点。后续 M1 加入加密版本管理，M2 增加受限策略编译与 Rule Lab。通用覆写仍未开放。

只暴露稳定、类型化的业务接口。批量解析和编译一次跨语言调用，不做逐包 FFI：

| 接口（示意） | 输入 | 输出 |
| --- | --- | --- |
| detectSource | 原始文本 | SourceKind |
| parseProfile | 原始文本 + 平台能力 | 节点、策略组、结构化警告 |
| compileProfile | 配置 ID、原始输入、覆写、能力、运行参数 | 配置 JSON、摘要、来源、差异 |
| validateProfile | 编译快照、引擎能力/版本 | 错误、警告 |
| explainRoute | 快照 + 目标域名/IP/端口 | 命中规则、DNS、候选出站、不确定项 |

桥接层应限制输入体积、深度和解析时间，明确所有权。适当捕获 Rust panic，避免跨 ABI unwind。不要让 FFI 自动打印原始配置、URL 或密钥。

**编译目标必须早于默认设置和平台注入。** 为 DesktopMacOS、DesktopWindows、IOSPacketTunnel 分别定义能力与默认值，先冻结桌面黄金样本。复用解析与图校验，分离运行策略。首批反例来自 v1.2.19 的离线预览，不能据此推断桌面实际已监听：

| 输入 | 已观察到的预览行为 | iOS 验收 |
| --- | --- | --- |
| 单条节点 URI | [解析器](../../crates/singbox-compiler/src/uri_parser.rs#L30) 合成 mixed、Clash API、第三方 DNS 和私网直连 | 默认没有上述监听、未授权解析器或直连例外 |
| Clash 缺少 RULE-SET,corp,fixed，后接 MATCH,DIRECT | [转换器](../../crates/singbox-compiler/src/clash_translator.rs#L228) 给出警告后推演落入 direct | 无法证明原保护策略仍成立时阻止激活，保留旧版 |
| JSON 自带 HTTP 入站 0.0.0.0 和 log.output | runtime=None 时保留这些字段 | 入口与最终快照均校验，禁止任意监听及文件路径 |

不继承 [桌面默认值](../../crates/core-model/src/profile.rs#L515)中的 IPv4 限定、QUIC 拒绝、广告过滤、Tailscale、外部情报及探测。解析、覆写和合并后检查所有可达出站、组默认项、DNS、detour、远端规则资源。首版仅允许已验证字段，JS、进程规则及可能改变固定出口、阻断或证书约束的降级均拒绝并定位到具体规则。可展示未支持的条目，不可伪装为已应用。

编译快照带 schema、引擎提交、构建标签、能力指纹和摘要。桥接只返回必要的摘要与结构化诊断，不把含密钥的完整配置包装成可打印 DTO。内核配置预检和真实启动分别验收。

### 4.5 配置数据与安全

[M1 当前版本](M1-DELIVERY.md) 支持多份节点列表，索引与每版密钥保存在主 App 的私有 Keychain 项中。当前版本指已通过离线加载验证的选择，不等同于系统隧道已启用。下表描述后续完整模型。

| 实体 | 主要字段 |
| --- | --- |
| Profile | ID、名称、来源类型、密钥引用、原始配置引用、更新时间 |
| Node | ID、profile ID、tag、协议、显示名、能力状态 |
| Override | profile ID、作用域、声明式规则、版本 |
| CompiledSnapshot | profile ID、revision、内核版本、能力指纹、摘要、配置引用 |
| TunnelSnapshot | session ID、generation、系统/内核状态、已应用配置版本、脱敏错误 |
| ProbeSample | 节点与目标标识、路由代次、时延、成功结果、时间、证据级别 |
| TrafficDaily | 日期、配置/节点 ID、上下行字节、计数器身份 |

- **原始输入、覆写、候选配置、当前生效、last-known-good 分离。** 只有预检、启用和状态核对通过后才提交新生效指针。
- 订阅 URL、凭据、UUID、私钥存储在 Keychain 或受保护的本地配置。必要的扩展访问使用明确的 Keychain sharing / App Group。App Group 中仅放最小必要运行资料，原子替换、平台文件数据保护、禁止 iCloud 自动同步敏感配置。
- 日志默认脱敏。记录错误码、状态变化及聚合计数，不记录访问历史、完整域名列表、请求头、流量正文。诊断导出先预览，再由用户主动分享。
- 订阅更新只使用用户明确提供的地址，设置响应、重定向、超时、解析资源限制。不将凭据放进 URL 日志。配置按数据处理，不下载可执行文件、脚本或动态库。
- 根据设备锁屏行为选择并实测恰当的 Keychain accessibility / 文件防护等级。系统不允许访问时明确提示或安全停止，不能默默放宽保护。
- 默认禁用 LAN 暴露、第三方遥测、广告 SDK、自建控制后台。如启用 WebDAV 等第三方数据传输功能，重新评估 VPN 隐私约束并如实告知用户。

## 5. 隧道生命周期与可靠性

### 5.1 核心状态机

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> Preparing: 用户连接
    Preparing --> Connecting: 配置及权限通过
    Preparing --> Failed: 校验失败
    Connecting --> Connected: 系统状态+引擎就绪
    Connecting --> Failed: 启动失败/超时
    Connected --> Reasserting: 网络变化
    Reasserting --> Connected: 恢复确认
    Reasserting --> Failed: 恢复失败
    Connected --> Stopping: 用户停止
    Failed --> Stopping: 清理
    Stopping --> Disconnected: 系统确认
    Disconnected --> Preparing: 用户重试
```

- UI 连接开关依据 VPN 系统状态和 Extension 返回的有效运行状态，不只依据按钮点击。
- 每次启动分配 session ID，每次配置切换递增 generation。旧探测和旧状态回包不得覆盖新会话。
- 配置切换采用串行写入、明确生效确认。失败回滚到已校验的旧配置，无法确认则停止或提示。不得未经用户许可切换为直连。
- 保护模式与可用性分开配置。无法验证保护边界时显示「保护不可用/未知」。不宣称全局 kill switch、绝无 DNS 泄漏或所有 App 均受保护。按 Apple API 能力和实机证据定义支持范围。
- 记录错误原因，退避重试、避免不停重连耗电。手动断开优先于自动连接。网络、系统或其他 VPN 发生变化时重新确认实际会话状态。
- Extension 内存预算以真机测量为准。不在代码中假定一个跨机型固定硬限值，避免在 Extension 保留完整订阅、历史数据和大型 UI 状态。

#### 跨进程事务与恢复

主 App 独占写入配置库及候选清单。扩展独占写入已应用回执。系统 VPN 状态来自系统，App 不能用上次缓存宣告在线。参考 [订阅变更约束](../../crates/orchestrator/src/refresh.rs#L164)、[恢复记录](../../crates/orchestrator/src/vault.rs#L511)及[运行证据](../../crates/orchestrator/src/diagnostics.rs#L183)。

1. 按 profile 串行刷新，下载后核对来源版本、节点身份、TLS/证书约束、实际选择和保护策略。候选通过预检后写入不可变文件及待提交记录。
2. 用 session、generation、revision 和摘要标识请求。扩展验证版本、文件、权限与当前意图，应用成功后原子写入匹配回执。系统设置发起连接时 options 可能为空，只允许装载已批准的有效快照。
3. 主 App 对账后提交生效指针，再更新恢复点。扩展成功而 App 被杀时，下次启动先查当前会话和回执。丢失回执、过期密钥或不兼容版本时保持未知，恢复经验证且仍受授权的旧版或安全停止。不得盲目重试、降级直连或覆盖更新的用户意图。
4. A 启动 → 切换 B → 断开 → A 成功与 B 测速迟到，最终必须保持断开。切网还需作废旧的网络观测。覆盖扩展重启、撤销授权、锁屏首次解锁前、写满磁盘、迁移中断及旧客户端读取新版快照。旧版拒读新 schema，保留可重新导入的原始数据。

### 5.2 差异化功能设计

#### A. Rule Lab 分流推演（V0.1）

[本地推演与验收记录](M2-ROUTING.md)覆盖已保存版本和编辑中的草稿。连接详情独立显示扩展回报，真实公网出口待验证。

- 复用桌面 Rule Lab，输入域名/IP/端口后返回配置预计命中的规则、DNS、候选路径。
- 把预览与运行时观测严格分开。依赖远程 rule-set、实际解析、嗅探、组选择的结果如果未知，不猜测。
- 复用同一份黄金样本：桌面与 iOS 的纯规则语义应一致。平台相关行为明确标注差异。

#### B. 出口检测与保护（V1.0 候选）

- 用户手动发起网络出口检测，注明检测目标、请求路径、时间和证据范围。不默认对第三方服务发送用户访问数据。
- 复用桌面「预期/实测/风险」语义。针对某个服务的观测不是其他连接的证明。切换配置或网络后令旧结果失效。
- 首版只做证据与提示，自动拦截、强制服务出口等能力待 Apple API 用途与隐私审查、真机测试通过后才发布。不依赖系统进程归属或私有 API。

#### C. 智能节点选择（V1.1，算法方向）

先做可解释的轻量算法，不需要 AI 模型或云端：

```text
score = 0.45 × success_rate
      + 0.30 × (1 - normalized_latency)
      + 0.15 × (1 - normalized_jitter)
      + 0.10 × stability
```

权重是初始实验值，各子项归一到 [0,1]，仅在同类探测目标及网络场景内比较。无有效样本时标为未知。不将失败样本折算成低延迟。建议滚动窗口 + EWMA、最少样本数、切换迟滞和冷却时间。固定节点、地区限定、明确保护策略优先于自动评分。节点集合无可用项时提示失败，不擅自降级为直连。探测限流，仅保留本地历史。

## 6. 开发计划与验收

以下是单人每周约 25～35 小时的投入预算，部分阶段可以重叠。累计目标为基础自用 5～8 周、稳定自用 7～11 周、商业候选 10～16 周以上。内核替换或较大改造后重估，授权与审核等待另计。

| 阶段 | 预算 | 退出条件 |
| --- | --- | --- |
| M0-A 技术和许可调查 | 3～5 工作日 | 锁定源码和工具，明确公开接口、内核改动和分发风险，合成包往返与负例通过 |
| M0-B 真机数据面 | 1～3 周 | 有权限的双 target，通过实际协议与受控远端收发、断开恢复、切网和资源基线验证 |
| M1 共用核心 | 1～2 周 | 目标编译、FFI、黄金样本与桌面回归通过 |
| M2 自用 MVP | 2～3 周 | 四 Tab、订阅、节点、连接、Rule Lab、失败恢复 |
| M3 稳定性 | 2～3 周 | 通过下方矩阵，连续自用至少 7 天，无 P0/P1 阻塞 |
| M4 商业候选 | 3～5 周 | 许可、平台用途、主体、隐私与区域核验通过，完成双语体验和付费验证 |
| M5 Beta 和提审 | 按实际 | 分发获授权后执行，核验测试与审核结果 |
| V1.1+ | 另定 | 历史评分、可选同步和合规可用的高级路由 |

### 6.1 M0 按证据推进

- 复核 [M0 实验记录](M0-PACKET-FLOW.md)，先验证数据包往返、失败与关闭。Apple 平台库从干净上游独立构建，禁止沿用桌面的 libproc、PF、进程识别或受保护 DNS 补丁。审查最终链接符号、控制服务、Go stderr、崩溃文件和依赖许可。
- 已验证开发设备、开发签名、受控测试端点及首个协议，分发标识另行确认。只在授权网络使用一次性凭据，敏感信息不入仓、不输出日志。
- 已在双 Target 上取得一次系统授权、公开数据包接入及远端收发证据。正式版本应移除主 App 内核自检和扩展实验消息入口。控制端与隧道内流量分开核对，验证 DNS、IPv6、MTU、背压、取消、重启和内存。模拟器、无签名构建、静态分析均不替代真机。
- 已构建 Rust device/simulator 桥接并测试危险配置拒绝。新版扩展的真机启动参数、配置恢复与网络切换待测。M0 同步形成[初步许可证清单](LICENSE-REVIEW.md)、依赖来源、适用构建标签、额外授权问题及替代内核评估。
- 若必须依赖未支持的接口，或引擎无法满足公开用途、资源和保护边界，停止该路线并评估替代。商业授权未明时限制公开分发。

### 6.2 测试与首版质量目标

[M3 综合验收](M3-ACCEPTANCE.md)按十组任务区分离线实测、模拟证据与待授权的真机验收，包含控制入口、计时口径及第三版脱敏摘要。

| 检查项 | 用例与目标 |
| --- | --- |
| 编译 | 覆盖原生 JSON、YAML、URI、重复 tag、未知协议、非法引用、超大输入。桌面共享逻辑回归通过 |
| 配置事务 | 导入失败、更新失败、上次配置不兼容、切换中停止。已生效数据不被未验证候选覆盖 |
| 隧道 | 真实 iPhone 启停 30 次，至少 29 次在设定超时内成功。失败必须有可恢复状态。目标第 95 百分位启用耗时 ≤5 秒（正常测试网络） |
| 网络 | Wi-Fi↔蜂窝各 10 次、飞行模式恢复、IPv6-only、DNS/NAT64、网络不可达。支持范围内恢复成功且无错误直连 |
| 生命周期 | 锁屏、主 App 被结束、休眠、重启、扩展异常。记录预期与实际行为并提示无法保证的场景 |
| 安全 | 受控端点验证 DNS 与实际出口、失效节点、保护优先级、旧代次回包。检查日志、导出、崩溃与密钥 |
| 性能 | 约 8 小时稳定性测试，比较连/断 VPN 同条件电量和吞吐、扩展峰值内存。先建立真机基线，预算仅在 M0 后确定 |
| UI | iPhone 小屏和大屏、浅/深色、VoiceOver、动态字体、中英文、无订阅演示、权限拒绝 |
| 许可证 | 核验精确版本、SBOM、第三方通知、补丁、源码和构建脚本的来源及可分发性 |

量化项是内部工程目标，不是已实测结果或用户承诺。目标未达时先修复。因 Apple 限制确实不可实现的项目应缩减产品宣称。自动化模拟只验证控制逻辑，不能替代真机网络证据。至少覆盖实际自用 iPhone 和两个 iOS 版本或设备档位后再提交商业候选。

建议 CI 链路：

1. 保留现有 `cargo test --locked --workspace`、桌面 pnpm 构建及测试。
2. 增加 Rust 跨平台编译器单测、移动能力 fixture 和 FFI 单测，核对同一输入的核心规则语义。
3. macOS runner 执行 device/simulator 无签名编译、XCTest、UI 测试。固定 Xcode、Rust、Go 等版本并记录。
4. 签名归档由独立 workflow 或本地流程完成，密钥不进仓库。真机测试手工记录。
5. 发布保存构建 SHA、内核 SHA、SBOM、测试结果及可复现构建说明。

## 7. 自用安装与发布路线

### 7.1 自用：Xcode 真机（第一优先级）

- Mac / Xcode、自己 iPhone、真实 Apple 开发者账号。
- 建议付费个人 Apple Developer Program（官方标价 99 美元/年，可能按当地货币计费）。Network Extension 能力依会员与 profile 而异，先根据 Apple 能力表和 Xcode 实际 entitlement 验证。
- 配置 App 与 Extension 各自的 App ID，使用同一 Team 的正确 provisioning profile，加入 Network Extensions 与 Keychain Sharing。当前不需要 App Groups。
- 在自己 iPhone 开启开发者模式，通过 Xcode 安装运行。同意系统 VPN 配置授权。
- 自用通过开发签名，不要求上架审查或公司主体，但仍要遵循签名、API、许可证及适用法律。有效期以 profile 实际到期时间为准，提前重新签名安装。
- 在转入组织账号之前保留 Team/Bundle ID 迁移方案。不同 Team 的 Keychain/App Group 数据可能不能自动迁移，因此预留用户主动导出并重新导入配置能力。

### 7.2 商业化：三项硬门槛

| 门槛 | 要求 | 不通过怎么办 |
| --- | --- | --- |
| G1 开源许可 | 明确 iOS 内嵌 sing-box 及其依赖的分发义务、App Store 条款是否兼容 | 暂停公开分发，保留自用。评估获得额外授权或重新选型 |
| G2 Apple 技术与审核 | 按 VPN 5.4 准备组织账号。公开 API 预期用途、数据声明、真实可用功能 | 缩小不符合用途的功能、解释并整改，不绕审、不冒用账户 |
| G3 地区法规 | 排除中国大陆。逐地区核验 VPN/加密/消费与软件分发规则 | 暂不在该地区发布 |

#### GPL 许可证是主要的商业风险

仓库 README 表明现有 NodalRoute 客户端为 MIT，桌面 sing-box 采用 GPL-3.0-or-later、独立进程运行并随 Release 提供对应源码。iOS 把引擎库嵌入 Extension 后，不能自动沿用桌面端独立进程的许可分析。

- GPL 不禁止商业收费。但分发 GPL 覆盖的组合作品可能要求提供相应源码、许可证、构建/安装相关资料，并且不得施加与 GPL 不兼容的额外限制。
- 单独 target、Swift/Rust/Go FFI、静态库包装或把代码放在 Extension 并不会自动免除 GPL 义务。App Store 分发条款和技术限制也要独立判断。
- `sing-box-for-apple` 是 GPLv3 或更新版本授权的项目，可用于参考/私用验证。复制其代码涉及相应许可。优先原创 SwiftUI 与 MIT 共享业务逻辑，不在未许可确认时承诺闭源 iOS 发布。
- 审查精确引擎提交、补丁、传递依赖、构建脚本、商店条款及分发方式。开源整套应用并不自动解决 App Store 与 GPL 额外限制的冲突。必要时寻求权利人授权与专业许可意见，或选择满足功能且许可适配的其他引擎。
- 输出 `docs/ios/LICENSE-REVIEW.md`、SPDX/SBOM、第三方通知、对应源码和可复现构建。公开分发前审查通过。当前不预判是否合法。

### 7.3 App Store 提审清单

- [ ] 使用真实海外法人主体和组织开发者账号。按 Apple 要求核验法律实体、D-U-N-S、网站/联系方式、签约权限。
- [ ] Apple 5.4 对 VPN 服务应用要求组织账号及 NEVPNManager API。仅做第三方节点客户端并非必然豁免。按完整要求准备。避免将其伪装成无关类别。
- [ ] 审查 TN3120、2.5.2（不得下载执行改变功能的代码）、2.5.5（IPv6-only）及 5.1 隐私要求。
- [ ] 在 App Store Connect 手工选择非中国大陆、已逐一合规核验的地区。不默认勾选所有海外地区。商店地区由用户账户地区决定，不等价于用户实际人所在地区。
- [ ] 首次使用前清晰声明数据处理、传输对象与目的，并准备符合 5.4 的隐私承诺。在隐私政策和 App Privacy 中如实披露实际行为，不出售、使用或向第三方披露 VPN 数据。审查订阅请求、DNS、探测/出口服务以及可选备份的实际数据流。
- [ ] 提供隐私政策、支持网站、原创图标、截图、中英文说明。确定付费应用在购买前披露要求如何满足，可先向 App Review 确认展示方式。
- [ ] 准备自己控制且合法的临时审核测试端点/配置或其他经认可的测试方式，说明如何连接、停止、验证及移除。测试凭据不要提交 Git。测试环境不等于向公众提供节点服务。
- [ ] 根据协议和加密实现完成出口合规问卷，按实际情况提交文件。不能因系统 VPN API 就假设加密豁免。
- [ ] 需要 VPN 许可证的地区按要求在 Review Notes 提供许可证。无法提供就排除。
- [ ] 核验最新 Apple 提交 SDK、隐私清单与 Required Reason API 要求，加上对应的签名和 App Store Connect 记录。
- [ ] TestFlight 内部测试起步。外部测试涉及 Beta App Review，构建有效期 90 天。完成合规检查后才能外部分发。
- [ ] 先小范围上线、保留手工回滚/下架预案。不承诺一次提审通过。

## 8. 商业计划

M4 与 M5 的实现、离线检查和分发限制见[商业候选与发布演练](store/README.md)。内核商业授权、协议覆盖、实测数据和迁移成本见 [M4 内核替代评估](M4-KERNEL-ALTERNATIVES.md)。[Xray 精简出站接入与验收](M4-XRAY-OUTBOUND.md)记录 SS2022、REALITY 和 Vision 的跨实现验证、依赖裁剪和性能对照。[M4 正式数据面与离线验收](M4-XRAY-MOBILE.md)记录双 Target 迁移、DNS 对照和分发限制。最新的 [M4 DNS、对应源码和候选检查](M4-XRAY-CLOSURE.md)记录后续优化和验证。发布前仍需真实网络、来源交付和授权复核。

### 8.1 推荐定价

- 桌面端保持现有开源策略，尊重已有许可证。
- 优先评估免费下载、先展示隐私说明与本地演示、配置兼容性预览，再通过 StoreKit 非消耗型内购一次解锁。暂定 US$4.99，验证付费意愿、恢复购买、退款、离线授权和购买取消。未授权、退款或离线校验异常不得把现有保护静默改成直连。
- 若评估付费下载，先确认 5.4 的购买前数据披露如何满足。内购、开源和收费均不替代 GPL 与商店分发兼容性审查。无广告、无强制登录、无节点销售。

收入敏感性示例（假设 4.99 美元售价、符合并加入 15% 小型企业计划）：

| 每月付费下载 | 销售额/月 | 扣 15% 苹果佣金后/月 |
| ---: | ---: | ---: |
| 100 | $499 | $424.15 |
| 500 | $2,495 | $2,120.75 |
| 1,000 | $4,990 | $4,241.50 |
| 3,000 | $14,970 | $12,724.50 |

未扣税费、退款、汇率、开发与维护、公司和合规成本。不是销量预测。普通佣金、当地政策和小型企业资格须按当时合同确定。**先验证下载与付费意愿，再扩大投入。**

### 8.2 成本与增长

| 项目 | 估算/说明 |
| --- | --- |
| 自用开发者会员 | US$99/年（不含已有 Mac、iPhone） |
| GitHub CI | 使用现有仓库，macOS runner 用量及费用按实际 |
| 海外组织 | 按实际注册地、税务、开户和年度维护报价单独预算，不预设国家 |
| 合规与许可 | 按权利人授权、专业评估和地区合规结果预算 |
| 服务端 | 不需要产品流量转发或账户后端。保留必要的自有临时测试端点、支持网站等成本 |
| 获客 | 利用已有 NodalRoute GitHub README、Release、Issues、文档以及原创演示。不假定现有用户量 |

产品护城河不是支持的协议数量，而是 **同一配置语义 + 可解释分流 + 可验证出口 + 可控稳定性**。通过本地质量评分和跨设备配置支持提高差异化，不靠销售用户数据。

市场验证指标：自愿 Beta 反馈、有效连接测试成功率、每月付费下载及退款率（App Store Connect 汇总）、公开问题反馈的解决时长。由于 5.4 隐私要求，不默认植入用户行为追踪 SDK。自用测试数据不代表市场需求。

## 9. 风险与决策记录

| 风险 | 等级 | 对策 |
| --- | --- | --- |
| 内嵌 GPL 与 App Store 分发冲突 | 高 | M0 开始许可核查、任何公开分发前正式复核。不默认闭源分发 |
| Packet Tunnel 使用超出预期用途 | 高 | TN3120 对照设计。不依赖私有 API 或伪装审核 |
| Network Extension 权限/签名 | 高 | 第 1 周实际 Team 与真机验证 |
| 复杂配置 iOS 不兼容 | 高 | 平台能力矩阵、强校验、明确错误和黄金样本 |
| 凭据泄漏、错误出口/直连 | 高 | 最小权限、代次隔离、预检与回读、受控真机实测 |
| iOS 后台、内存和功耗 | 中高 | 扩展最小化、资源上限、退避、真机压力验证 |
| 桌面主线受影响 | 中 | 独立 iOS workflow、feature flags、共享模块回归 |
| 海外账号及地区合规 | 高 | 真实组织主体、逐地区审核、律师/监管资料核对 |
| 市场竞争与销量不确定 | 中 | 先自用，再 Beta 和商店试水。无服务端固定投入 |
| 维护多个引擎/版本 | 中 | 单引擎单版本起步，适配层和版本锁定 |

待决策（建议 M0 完成前确认）：

- [ ] 自用 iPhone 具体机型与系统版本、已有 Apple Developer Team 情况。
- [ ] 当前自用最重要的两种协议、典型配置格式及必须保留的保护规则（仅提供脱敏样本）。
- [ ] iOS 是否也开源，能否接受 GPL 相应义务及获得额外许可的成本。
- [ ] 组织主体所在地区、计划首发商店清单与专项法规核验。
- [ ] 验证 UniFFI、iOS 17 与 SQLite 选择，记录替换条件。

## 10. 参考资料与证据边界

以下资料用于核对现有工程和平台要求，访问于 2026-12-27。正式发布前重新检查最新政策。

### NodalRoute

- [Releases / v1.2.19](https://github.com/akz142857/NodalRoute/releases/tag/v1.2.19)
- [README](https://github.com/akz142857/NodalRoute/blob/main/README.md)
- [Cargo workspace](https://github.com/akz142857/NodalRoute/blob/main/Cargo.toml)
- [架构与功能边界](https://github.com/akz142857/NodalRoute/blob/main/docs/ARCHITECTURE.md)
- [现有架构 ADR](https://github.com/akz142857/NodalRoute/blob/main/docs/adr/001-architecture-and-singbox-control.md)
- [运行时不变量](https://github.com/akz142857/NodalRoute/blob/main/docs/INVARIANTS.md)
- [Rust 配置编译器](https://github.com/akz142857/NodalRoute/blob/main/crates/singbox-compiler/src/lib.rs)
- [JS 沙箱实现](https://github.com/akz142857/NodalRoute/blob/main/crates/singbox-compiler/src/js_sandbox.rs)
- [仓库开发约定](https://github.com/akz142857/NodalRoute/blob/main/AGENTS.md)

### Apple 与许可

- [App Review Guidelines（5.4 VPN Apps、2.5.2、2.5.5、5.1）](https://developer.apple.com/app-store/review/guidelines/)
- [TN3120：Packet Tunnel Provider 的预期用途](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)
- [NETunnelProviderManager](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager)
- [NEPacketTunnelProvider](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider)
- [iOS Supported Capabilities](https://developer.apple.com/help/account/reference/supported-capabilities-ios/)
- [Apple Developer Program](https://developer.apple.com/programs/)
- [Organization enrollment](https://developer.apple.com/help/account/membership/program-enrollment/)
- [TestFlight](https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview/)
- [App availability](https://developer.apple.com/help/app-store-connect/manage-your-apps-availability/manage-availability-for-your-app-on-the-app-store/)
- [Encryption export compliance](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance/)
- [Small Business Program](https://developer.apple.com/app-store/small-business-program/)
- [sing-box-for-apple](https://github.com/SagerNet/sing-box-for-apple)
- [sing-box](https://github.com/SagerNet/sing-box)
- [GNU GPL v3 原文（关注第 6、10 条）](https://www.gnu.org/licenses/gpl-3.0.html)
- [Apple Developer Program License Agreement（Network Extension、FOSS 及签名条款）](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/)
- [Apple VPN 路由与系统例外](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)
- [GPLv3 全文镜像](https://opensource.org/license/gpl-3-0)

> 证据范围以 [M0 记录](M0-PACKET-FLOW.md) 为准。本文中的产品功能、工期、售价与验收指标均是计划。法律、许可和商店判断须按最终产物及当时条款专项复核。
