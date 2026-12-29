# M1 · 本地配置与协议验证

2026-12-27 · [开发方案](NodalRoute-iOS-Development-Plan.md) · [M0-C 单协议基线](M0-C-NODE-IMPORT.md)

> 本文保留单配置首版的操作和实测基线。当前多配置、共享权限、协议范围和验证步骤见 [M1 多配置与扩展交付](M1-DELIVERY.md)。

## 用户操作

在「已保存的节点」粘贴链接或选择文件。首次加载第一项，之后从选择器切换节点。每次成功导入或切换都会保存一版。界面显示节点、协议、当前版本和可恢复的上一版本。手动恢复创建新版本，原当前版本可再次恢复。清除会要求确认，范围包括两版配置和相关密钥。

**这里保存的是通过本地内核检查的配置。** 检查结束即关闭临时内核。未自动连接、调用系统 VPN 或共享给扩展。真机实验仍要求独立、短时的 Shadowsocks 2022 测试票据，不能从导入列表启动。

## 存储与恢复

- [ProfileStore](../../apps/ios/NodalRouteApp/ProfileStore.swift) 是主 App 单写者。所有读取、编译、验证、提交和恢复由同一个 actor 串行执行。界面只接收显示摘要，不持有解密后的订阅文本或编译配置。异步动作绑定发起时的版本 UUID，提交前复读并比对完整索引。
- Keychain 一个独立的 generic password 项保存 schema、当前和上一版引用。引用包含随机 UUID、递增版本和独立的 256 位随机密钥。使用 [WhenUnlockedThisDeviceOnly](https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly)，关闭同步，不申请额外共享权限。锁定或访问失败时不降级到明文。
- 每版包含原始输入、选择索引和编译所得 JSON。凭据随整份快照用 [CryptoKit AES.GCM](https://developer.apple.com/documentation/cryptokit/aes/gcm) 加密。格式标记、UUID 与版本作为认证附加数据。文件位于 App 私有 Application Support/NodeSnapshots，文件名仅含 UUID，目录排除备份，写入使用原子替换和 [completeFileProtection](https://developer.apple.com/documentation/foundation/nsdata/writingoptions/completefileprotection)。不修改用户选择的来源文件或剪贴板。
- 导入必须通过 Rust 编译、Go 受限配置检查、真实内核启动、核对出站和关闭。随后新建密文文件并解密回读，确认匹配后一次性更新钥匙串索引并回读。最后清理未引用的密文。未提交的文件不会被当作当前配置。失败后可能遗留无索引密文，下次成功恢复或提交时清理。没有跨文件与钥匙串的系统级事务保证。
- 冷启动重新解密和编译，比对配置字节后加载。未承诺跨不同编译策略自动迁移。版本号在同一条配置历史中递增，清除后新建历史。支持一个列表和最近两版，不含多订阅数据库、远程刷新或隧道生效状态。

| 故障 | 行为 |
| --- | --- |
| 输入错误、候选内核失败、落盘失败 | 保留原索引，不发布候选 |
| Keychain 更新后读回失败 | 暂停编辑，保留可能已提交的密文，重读索引确认 |
| 当前密文损坏、缺失或内核拒绝 | 重新校验上一版，成功后另存为新版本，不再引用损坏版本 |
| 两版都坏 | 拒绝加载、留存索引，允许重试或确认清除 |
| 设备锁定、一般 I/O 失败、未知 schema 或重新编译不一致 | 不自动换版。先解锁、恢复访问或检查版本 |
| 旧界面操作或并发提交 | 拒绝过期版本，重新加载 |

## 协议范围

沿用 M0-C 的 UTF-8、256 KiB、128 个节点限制。支持混合列表，任何不支持的节点都会阻止整批导入。只支持独立节点，拒绝源文件中的路由、监听器、脚本和额外传输配置。

| 协议 | 入口与限制 | 已验证范围 |
| --- | --- | --- |
| Shadowsocks | 沿用原六种 AEAD 和 2022 方法 | 六种加载，2022 双栈回环 TCP、UDP 和 DNS |
| Trojan | 密码，普通 TCP + TLS，可指定 SNI | 本机 TLS 认证和 TCP 挑战应答 |
| VLESS | 非空标准连字符 UUID，普通 TCP，显式 TLS，链接可带 encryption=none | 本机 TLS 认证和 TCP 挑战应答 |

[移动编译器](../../crates/singbox-compiler/src/ios.rs) 复用现有解析器，支持逐行 URI、Base64 列表、仅 proxies 的 Clash YAML、独立 sing-box 出站及仅含 outbounds 的 JSON。Trojan、VLESS 的 JSON 出站须设置 tls.enabled 为 true。Clash 的 VLESS 须带 tls: true。TLS 暂不接受跳过验证、用户证书、Reality、Vision、uTLS、WebSocket、gRPC 或复用。未实测新协议的 UDP、DNS、IPv6 或设备数据面。

[Go 入口](../../scripts/ios/m0/profile.go) 独立校验出站字段和整个固定模板。构建时去掉三种协议的入站，并在上游临时目录将两种新协议的自定义传输分支改成显式失败。检查依赖不含 v2ray 传输工厂和 sagernet/ws。测试 TLS 根证书仅在宿主测试内存中注入，不写入系统信任，不放宽导入准入条件。

## 复现

依赖和缓存按 [M0-C](M0-C-NODE-IMPORT.md) 准备。在仓库根目录执行下列命令。

```sh
cargo test --offline --locked -p singbox-compiler -p ios-bridge
cargo clippy --offline --locked -p singbox-compiler -p ios-bridge --all-targets -- -D warnings
python3 -B scripts/ios/m0/verify.py --apps
```

- [存储故障测试](../../scripts/ios/m0/ProfileStoreChecks.swift) 使用临时目录与模拟索引，调用真实加密、Rust 编译和内核。覆盖重启、回滚、丢失提交确认、替换密文、写入失败、并发竞争和清除。不会读写 Mac 用户钥匙串。
- [TLS 回环测试](../../scripts/ios/m0/tls_test.go) 每次生成证书及临时凭据，通过匿名管道调用 Swift 和 Rust。仅监听 127.0.0.1 随机端口，复用固定挑战应答，检查成功、错误主机名、错误用户三个场景。不会转发到外网。
- 无签名构建仅用于静态检查。验证真实模拟器钥匙串时使用独立的模拟器与本地 ad hoc 签名。Debug 模拟器启动参数 `-NRImportExample` 只在无配置时注入合成混合列表，先选 Trojan 再切换 VLESS。去掉参数重新启动应恢复后者。勿在装有用户数据的设备注入故障。

```sh
xcodebuild -project apps/ios/NodalRoute.xcodeproj -scheme NodalRoute \
  -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath target/ios-m0/M1Sim CODE_SIGNING_ALLOWED=YES \
  CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM="" ARCHS=arm64 build
```

## 本轮证据和未验证项

- Apple Silicon、Xcode 27.2、Rust 1.95、Go 1.26.11。两个 Rust 包 88 项通过，5 项已有的桌面真实内核测试保持忽略，Clippy 通过。Go race 三轮、Swift 存储故障测试及 256 个合成回包通过。
- 独立 iPhone 17 Pro 模拟器，iOS 27.0。未签名时钥匙串访问失败，App 阻止导入。切换到本地签名后，系统钥匙串写入成功。冷启动恢复所选节点和版本。
- 新建第二台临时模拟器，保存 Trojan 版本 1，切换到 VLESS 版本 2。去掉示例参数重启仍显示版本 2，可恢复版本 1。确认有两份密文，未发现测试文本标记。仅改动最新合成文件末字节，重启自动恢复到 Trojan，并生成版本 3。再次冷启动后仍为版本 3，目录仅保留一份有效密文。未打开系统 VPN。两台临时模拟器均已清理。
- Trojan 与 VLESS 本机 TLS 握手、认证、挑战返回以及拒绝错误证书名称和用户共六个用例通过。两份移动 Go 模块列表与扩展协议前逐字节一致，各 32 项。iPhoneOS Release 和模拟器 Debug 的无签名 App 及内嵌扩展通过已知受限符号检查。
- 未测真机锁屏和重启前首次解锁、硬件文件保护、掉电、存储耗尽、跨版本迁移、真实节点、切网及新版系统 packetFlow。发生编译语义变化时需显式迁移，不能静默把新编译结果当成旧版。未验证 App Store 分发资格。
