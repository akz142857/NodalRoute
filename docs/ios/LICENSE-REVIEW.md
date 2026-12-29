# iOS M0 依赖与许可核查

2026-12-27 · 对应 [最小内核和双 Target 实验](M0-PACKET-FLOW.md)。结论限于自用技术验证。公开分发、闭源和 App Store 兼容性均未获确认。

## 已核对的源码

| 组件 | 版本或来源 | 初步结果 |
| --- | --- | --- |
| NodalRoute 桌面自有代码 | [根许可证](../../LICENSE)，v1.2.19 | MIT。沿用版权及许可声明，现有第三方代码按各自许可处理 |
| sing-box / experimental/libbox | [45705f2](https://github.com/SagerNet/sing-box/tree/45705f2fd5aaece9b64ee55802b5ec04e658c6a0) | GPL-3.0-or-later。上游 README 另有名称与关联声明，产品文案须单独核对 |
| sing-tun | [9920e8469dfc](https://github.com/SagerNet/sing-tun/blob/9920e8469dfc/LICENSE) | 本地锁定模块根 LICENSE 声明 GPL-3.0-or-later |
| sing | [46da6330808e](https://github.com/SagerNet/sing/blob/46da6330808e/LICENSE) | 本地锁定模块根 LICENSE 声明 GPL-3.0-or-later |
| SagerNet/gVisor | [v0.0.0-20260727.0-sing-box-mod.1](https://github.com/SagerNet/gvisor/tree/v0.0.0-20260727.0-sing-box-mod.1) | 本地锁定模块根 LICENSE 为 Apache-2.0，仍需核实 NOTICE 和子组件 |

本实验提取固定版 libbox 平台桩并独立构建移动包。构建时修改 sing-box、sing-tun 和 sing 的临时源码，两个 target 分别静态链接内核。iOS 构建还修改了临时 Go 1.26.11 的 syscall 绑定。保留原始源码、[全部修改步骤](../../scripts/ios/m0/minimal.py)、工具链版本和 Go 的版权及许可声明，后续评估工具链修改的维护成本。没有引用 sing-box-for-apple 客户端源码。未修改桌面分发的独立进程结构。仅替换 libbox 的 Swift 绑定仍会保留其他 GPL 依赖，评估授权或替代内核时要覆盖整个依赖图。

验证脚本使用 go list -deps 导出每个目标的模块名和版本。首次全量实验的 iPhoneOS arm64 共 78 项，M0-A 两个移动目标分别有 29 项，[M0-B](M0-B-DEVICE.md) 各有 32 项，均含主模块。sing 与 sing-tun 的本地替换沿用原版本标识，需另附构建补丁。Go 标准库、工具链、Apple SDK 和按文件许可不包含在这个数里。列表包含编译依赖，不能据此确定可执行路径、完成最终 SBOM 或判定每个组件的许可。

## M0-B 新增组件

移动端新增 sing-shadowsocks2（46f0d2cda3d6，GPL-3.0-or-later）、klauspost/cpuid/v2（v2.3.0，MIT）与 lukechampine.com/blake3（v1.3.0，MIT）。Mac 专用应答端另用 sing-shadowsocks（65740e0f0e3e，GPL-3.0-or-later）。上述来自锁定模块的本地根 LICENSE。应答端未打入 iOS，分发测试工具时仍须另核其依赖。移动构建从临时树排除 Shadowsocks 入站与 SIP003 插件，仅注册实验所需的 Shadowsocks 出站，后续回环测试也覆盖 UDP。开发签名成功不代表取得分发许可。

## M0-C 主 App 新增 Rust 链接

[主 App 桥接](../../crates/ios-bridge/Cargo.toml) 链接 singbox-compiler、core-model、serde_json 和 Rust 标准库，Packet Tunnel 不链接 Rust。根 Cargo.lock 仅增加工作区成员。用 `cargo tree --offline --locked -p ios-bridge --target aarch64-apple-ios -e normal` 核对依赖，另行保留 Rust 工具链和实际链接组件的许可与通知。上述 32 个 Go 模块不含这部分依赖。尚未完成 Rust 传递依赖的逐项许可审核。

## M1 配置与 TLS 出站

主 App 使用平台 Security、CryptoKit、Foundation。未引入第三方存储依赖。新增 Trojan 与 VLESS 使用锁定的 sing-box 和 sing-vmess 模块，在临时上游树中排除入站和可选 V2Ray 传输工厂。模块清单与实际链接代码需分别核对。测试应答端、临时证书和测试钥匙串实现不进入 App。

[M1 交付与传输扩展](M1-DELIVERY.md) 仍固定 sing-box 1.14.9，增加 with_utls 并直接接入 WebSocket 客户端。两个移动平台的编译模块清单均由 32 增至 38，新增 github.com/metacubex/utls v1.9.0-alpha.1、github.com/sagernet/ws v0.0.0-20231204124109-acfe8907c854、github.com/gobwas/httphead v0.1.0、github.com/gobwas/pool v0.2.1、github.com/andybalholm/brotli v1.1.0、github.com/klauspost/compress v1.19.1。清单由 verify.py 生成在 target/ios-m0 下。新增依赖的许可、NOTICE 与发布物保留义务仍需逐项核实。

## 公开分发前的判断

1. 对最终构建固化上游提交、全部修改、构建标签、工具链、依赖哈希和源码提供方式。按实际链接物及通信关系评估 App、Extension 和桥接代码是否构成组合作品。分开 target、仓库或 FFI 不自动改变许可范围。
2. 对照 [GPLv3 第 4、5、6、10、12 条](https://opensource.org/license/gpl-3-0)、[Apple Developer Program License Agreement](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/) 的 FOSS 和签名条款、[标准 EULA](https://www.apple.com/legal/internet-services/itunes/dev/stdeula/) 及实际商店协议。核定源码、必要的构建与安装材料、下游权利及附加限制。收费本身与分发条件分开判断。
3. 如果存在不兼容，先获取覆盖所有相关权利的额外授权或更换依赖。无法满足时暂停相应分发。开源整个应用也需要复核商店限制。任何对外测试前先确定向接收方提供的权利和材料。
4. 分别复核 [Apple 审核指南](https://developer.apple.com/app-store/review/guidelines/) 2.5.1、2.5.2、2.5.5、5.1、5.4、[TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)、[加密出口合规](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance)及首发地区许可。核验隐私说明与实际数据流，包括订阅、DNS、出口观测和诊断文件。
5. 由具备相应资格的专业人员确认分发方案，记录适用版本、地区、主体及复查条件。未完成前保留本地实验，不将 M0 库嵌入公开发布包。

商业候选的依赖清单生成和分发条件见[发布演练](store/README.md)。

## M4 静态链接商业候选

新增[移动端源码与授权决策](store/distribution.md)及[重建说明](store/source.md)。按最终编译依赖生成本地 GPL 清单，逐版本绑定证据。商业分发权仍未取得确认。桌面独立可执行文件的源码套件不覆盖这两个移动端静态链接目标。
