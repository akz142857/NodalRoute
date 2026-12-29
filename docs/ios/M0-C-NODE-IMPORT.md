# M0-C · 节点导入与移动内核加载

2026-12-27 · [开发方案](NodalRoute-iOS-Development-Plan.md) · [受控数据面](M0-B-DEVICE.md)

> 本文保留 M0-C 的单协议、纯内存基线。当前持久化、混合列表与模拟器示例已改为 [M1 配置管理](M1-PROFILES.md)。

## 使用范围

主 App 的「Shadowsocks · 离线导入」支持系统粘贴和「从文件导入」。首批沿用精简内核已注册的 Shadowsocks。一次导入一个 UTF-8 文本，最多 256 KiB、128 个节点。加载第一个节点，切换选择时重新从原始内容编译。内核创建、启动、核对出站并关闭全部成功后才更新界面。失败保留上一份通过检查的列表。可清空，退出进程后不恢复。

| 输入 | 范围 |
| --- | --- |
| 节点链接 | 单条或逐行 ss://，支持 Base64 用户信息、旧版整体编码和 Base64 订阅正文。拒绝附加查询参数 |
| Clash YAML | 仅 proxies 列表，类型 ss，字段 name、server、port、cipher、password，可带 udp: true |
| sing-box JSON | 单条 shadowsocks 出站或仅含 outbounds 的对象。允许 type、tag、server、server_port、method、password |
| 加密方法 | aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305、2022-blake3-aes-128-gcm、2022-blake3-aes-256-gcm、2022-blake3-chacha20-poly1305。2022 仅支持标准 Base64 单密钥，解码后按方法为 16 或 32 字节 |

只接受独立节点。含不支持的协议、策略组、规则、监听、DNS、detour、插件、脚本等的输入整体拒绝，不从有保护策略的配置中自动摘取可用节点。不请求订阅 URL。导入不会触发系统 VPN、访问节点或执行测速。节点可达性和密钥是否能通过远端认证须另行验证。

## 实现和信任边界

1. [App](../../apps/ios/NodalRouteApp/NodeImportSection.swift) 由用户触发读取，在后台限量读取文件或处理粘贴文本。[Swift 桥接](../../apps/ios/NodalRouteApp/NodeCompiler.swift) 只在内存保留当前源和选择。避免打印输入、配置、节点名和下层错误。界面展示的节点名也可能敏感。未实现持久化或内存完整擦除保证。
2. [Rust C ABI](../../crates/ios-bridge/src/lib.rs) 使用调用方缓冲区和定长错误码。主 App 链接独立平台静态库，扩展不包含 Rust。当前只有一个批量函数，暂缓 UniFFI。iOS 目标编译时排除 Node 子进程实现，JS 覆写明确返回错误。
3. [移动编译入口](../../crates/singbox-compiler/src/ios.rs) 复用 detect_source_kind、parse_source_outbounds、节点与图校验、引用完整性检查。提取节点前检查原始输入，转换后核对数量和字段。以选中出站和[固定内存 TUN 模板](../../crates/singbox-compiler/src/ios_profile.json)生成配置，不继承桌面的 mixed、Clash API、缓存和默认 DNS。单一出站使用固定 tag，测试地址以外的流量拒绝。
4. [Go 入口](../../scripts/ios/m0/profile.go) 仅接收 16 KiB 以内的配置。按受限字段重建配置并比较整个文档，使用规范化的副本启动内核，避免不同 JSON 解析器对同一输入产生不同解释。NRCheckNode 的临时 Channel 不发布句柄，不调用预连接，不注入用户包。
5. [真机测试入口](../../apps/ios/NodalRouteApp/DeviceProbe.swift) 只从原有测试票据构建独立的节点输入，走相同 Rust 编译器。每次启动仅通过临时 options 传递。扩展要求票据有效、配置与本次票据的主机、端口、方法和密钥完全一致，且仍需原有应答端认证。用户导入列表不会替换测试票据。历史真机 TCP 结果早于这次桥接改动。

## 本地验证

在 Apple Silicon 上准备 [M0 构建依赖](M0-PACKET-FLOW.md) 和 Rust 工具链。XcodeGen 只在 project.yml 或源文件清单变化后需要重跑。默认验证使用本机缓存，不下载节点或依赖。

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
cargo test --offline --locked -p singbox-compiler -p ios-bridge
cargo clippy --offline --locked -p singbox-compiler -p ios-bridge --all-targets -- -D warnings
xcodegen generate --spec apps/ios/project.yml
python3 -B scripts/ios/m0/verify.py --apps
```

- [宿主 Swift](../../scripts/ios/m0/Smoke.swift) 覆盖四类输入、六种方法、超限文件和真实内核启停。原有 256 个双栈合成回包另行计数。
- [双栈回环](../../scripts/ios/m0/remote_test.go) 生成随机端口和一次性密钥，通过匿名管道交给 Swift 构造两条链接，选第二条并由 Rust 生成配置。Go 核对票据和配置后启动，验证 Shadowsocks 2022 认证、IPv4/IPv6 TCP、UDP 和 DNS。客户端用 gVisor 模拟系统数据源。
- [构建检查](../../scripts/ios/m0/verify.py) 检查 iPhoneOS Release、iPhoneSimulator Debug 和两份内嵌扩展。App 关闭 ENABLE_TESTABILITY，避免 Debug 导出未使用的 Rust 进程函数。禁止 fork、execve 和 posix_spawn。Go 内核及扩展禁止 dlsym。主 App 仅接受已核对的 Clang 与 Rust std Darwin 系统版本检查调用点。Rust 1.95 的回退路径动态解析 CoreFoundation 属性列表函数。工具链升级导致调用点变化需重新核验。
- 模拟器 Debug 启动参数 `-NRImportExample` 仅注入合成列表，选择第二条。此模式不读系统剪贴板。真机系统文件选择、粘贴授权、扩展接收新版 options 和切网均需单独验收。

## 本轮结果

- Apple Silicon、Xcode 27.2、Rust 1.95.0、Go 1.26.11。两个 Rust 包的默认测试共通过 86 项，5 项已有的桌面真实内核测试按原条件忽略。Clippy 无警告。
- verify.py --apps 通过。Go race 三轮、Swift 宿主、Rust 选中第二条节点后的双栈回环、两套未签名 App 与内嵌扩展均成功。未访问用户远端。
- 临时 iPhone 17 Pro 模拟器（iOS 27.0）中文界面显示第二个合成节点 Beta、aes-256-gcm 和加载通过。不带示例参数重新启动后节点列表为空。未手动操作系统剪贴板或文件面板。模拟器已清理。

## 仍待推进

独立设计持久化、密钥引用、快照版本与能力指纹、失败回滚、真实连接授权和系统路由范围。后续扩协议需同步扩展解析、注册表、配置检查、测试应答端与许可清单。不要把此处受限的测试路由直接替换为默认路由。
