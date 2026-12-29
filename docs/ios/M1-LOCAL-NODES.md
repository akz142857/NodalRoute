# iOS 本地节点管理

从[开发计划](NodalRoute-iOS-Development-Plan.md)进入本页。范围为本地配置的创建、修改、导入和恢复。所有操作只更新已保存配置，不会启动、停止或替换当前 VPN 会话。

## 使用路径

- 首页或设置中选择「手动添加节点」可建立独立配置。节点页的加号向当前本地配置追加节点，默认保留当前选择。左滑或长按本地节点可以编辑或删除。删除最后一个节点请使用整份配置的删除操作。
- 支持 Shadowsocks 的三种 AEAD 和三种 2022 方法，Trojan 和 VLESS 支持校验证书的 TLS 与 WebSocket。VLESS 的 TCP 还支持 REALITY、Vision 及两者组合。保存前要经过 Rust 解析和本机 Xray 加载检查。该检查不能证明远端可达。
- 节点文件和剪贴板文本先显示名称、协议、增减数及当前选择。更新文件时按连接参数唯一匹配，原节点消失或匹配结果不唯一时必须重新选择。HTTPS 地址仍走[订阅流程](M1-SUBSCRIPTIONS.md)。
- 订阅里的节点不允许直接改写。节点页的复制按钮创建独立本地配置，保留节点、当前选择和路由，关闭规则集自动更新，不复制订阅来源、收藏或测速历史。原订阅仍可独立更新。
- 已保存节点的密码和 UUID 不回填。只改名称可留空，连接参数有变动需重新输入。凭据和完整编译结果不进入预览模型或诊断。节点名由用户或来源指定，仍可能含个人信息。

## 一致性与恢复

预览只保留一份内存草稿。确认时检查草稿 ID 和配置目录版本，使用预览时的原始字节，无需重读可能变化的文件。取消、被下一份预览取代或目录更新后旧草稿不能提交。编辑会把当前节点列表规范化成受限 JSON，保留上一份加密快照供回滚，无法无损保留注释和文本排版。

按节点身份迁移原配置的收藏和测速历史。策略组引用的节点如无法唯一重映射，先修改策略组再更新。每份配置最多 128 个节点，源文本和规范化后的节点目录各有 256 KiB 上限。超限或内核校验失败时保留原版本。参见[快照和密钥](M1-PROFILES.md)。

## 离线开发验证

在 Apple Silicon Mac 上使用已缓存的 Rust、Go 依赖与已缓存的 Xray 源码。新增的 `nr_ios_catalog` 只链接进 App，旧 Rust 库不含此入口。下列命令在仓库根目录执行，使用独立的 `target/ios-local-dev`，不覆盖已有移动库目录。

```sh
cargo test --offline --locked -p ios-bridge
cargo test --offline --locked -p singbox-compiler ios
python3 -B experiments/ios-kernel/local_profiles.py
xcodebuild -quiet -project apps/ios/NodalRoute.xcodeproj -scheme NodalRoute \
  -configuration Debug -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO \
  -derivedDataPath "$PWD/target/ios-local-dev/Derived" \
  "NR_MOBILE_DIR=$PWD/target/ios-local-dev/iphoneos" build
```

开发脚本会重新生成 Xcode 工程、编译三个平台的 Rust 静态库、从源码编译两个 iOS SDK 和宿主的 Xray 引擎并执行 Swift 联调。引擎变更后请重新运行开发脚本。宿主测试使用临时目录、模拟索引和合成节点。

模拟器使用空白 iPhone、Debug 的 NodalRoute scheme、`NR_MOBILE_DIR=$PWD/target/ios-local-dev/iphonesimulator` 和 `-only-testing:StoreUI/PrivacyFlowTests/testLocalNodes`。只使用模拟器本地身份访问模拟 Keychain。验收范围不包含真实节点、真机 VPN、断网、网络切换或分发。

### 本轮结果

- Rust 的 iOS 编译与策略测试 15 项、桥接测试 2 项通过。新增用例检查规范化前后的连接身份、无名称时的显示名称、输出容量不足时不写入半份目录。
- 宿主联调通过，覆盖六种 Shadowsocks 方法、Trojan WebSocket、VLESS REALITY 与 Vision 组合、仅改名保留收藏、更换服务器要求重新输入凭据、删除策略组成员被拒绝、回滚和独立副本。文件预览测试覆盖源文件被替换、超长、格式错误、匹配歧义、取消和过期确认。
- Debug 的 iPhoneOS 未签名双 Target 和模拟器构建通过。两者的 App 均包含 `nr_ios_catalog`，两份 Packet Tunnel 扩展均不含 `nr_ios_` 符号。
- iOS 27.0 的 iPhone 17 Pro Max 模拟器上，英文界面用例通过，运行 1 项，跳过 0 项。手动创建节点、重启 App、追加并选择节点、删除当前节点前强制重选均完成。中英文资源键一致，中文交互和系统文件选择器未在这条用例中操作。
