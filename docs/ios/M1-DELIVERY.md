# M1 · 多配置与扩展交付

2026-12-27 · [开发方案](NodalRoute-iOS-Development-Plan.md) · [第一版加密快照](M1-PROFILES.md)

## 用户操作和数据边界

在「配置管理」导入文件或粘贴文本会新建配置。切换配置会恢复各自选中的节点和版本。「管理当前配置」可重命名、从文件更新、确认删除。本地文件更新从新列表首项开始，[订阅更新](M1-SUBSCRIPTIONS.md)按节点身份匹配，切换节点和手动恢复也创建新版本。每份最多保留当前版和上一版。删除当前配置后选中第一份剩余配置，不发起连接。

主 App 在导入、恢复、切换和交付前都执行离线检查。用户在「活动 → 诊断」主动点「在扩展中验证」并确认后，才会请求临时系统 VPN 配置。扩展用选中节点启动隔离内核，检查出站后关闭。该操作不调用 startTunnel、设置路由或连接节点。由此得到的回执只能证明这次配置可以加载。M0-B 仍仅允许单独签发的测试票据和预定目标。

## 持久化与恢复

[ProfileStore](../../apps/ios/NodalRouteApp/ProfileStore.swift) 保持主 App 单写。最多 8 份配置，每份原始输入上限 256 KiB、128 个节点，名称最多 64 个 UTF-8 字节。上限是实验设计选择，便于将整个索引作为一个 Keychain 项发布。

- 配置 ID 稳定。目录令牌在新增、编辑、切换、恢复和删除时变化，切回原配置也不会复用旧令牌。异步交付先核对令牌，再验证快照和内核，接收回执后再次核对。
- 主 App 私有 Keychain 中的二进制 plist 索引保存名称、当前配置 ID、版本引用和各自密钥。读取 schema 1 JSON 时映射为单项目录，首次成功修改才写 schema 2。保留原有加密快照格式、保护级别和旧版密钥。旧程序无法读取新索引。
- 先落盘并回读新密文，再更新索引并确认结果。只清理不再被任何配置引用的快照。写后确认失败时保留文件等待重读。同一配置当前密文损坏或内核拒载时尝试上一版，版本不兼容或系统存储暂不可用时保留原数据。其他配置损坏不阻止逐份确认删除。

## 最小交付

[App 编排](../../apps/ios/NodalRouteApp/DeviceProbe.swift) · [交付格式](../../apps/ios/Shared/ConfigDelivery.swift) · [扩展入口](../../apps/ios/PacketTunnel/PacketTunnelProvider.swift)

1. App 检查系统返回的本应用 VPN 配置，遇到冲突停止。临时配置只存随机归属 ID 和固定标识。保存后重读，检查归属、提供方、配置和断开状态。先发 `NRH1` 和随机 16 字节。扩展在读取配置和共享密钥前返回 `NRA1` 和原随机值。App 最多等 12 秒，仅在匹配且重新核对系统配置后继续。探针仅证明消息往返，不能替代加密回执。
2. [两个 Target](../../apps/ios/project.yml) 各自保留私有组，另设一个[共享钥匙串组](https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps)。组内仅放本次随机 256 位密钥，限本机解锁状态，不同步。密钥的账号是请求 UUID。签发下一次请求时清理遗留项。扩展读取后必须成功删除才可使用，调用端完成、超时和修改配置时也尝试撤销。
3. HKDF-SHA256 分开派生内容与回执密钥。AES-GCM 认证上下文绑定格式、用途、归属与请求 ID。密文包含到期时间、配置和快照 ID、版本、单一编译结果。有效窗口 30 秒，配置上限 16 KiB、信封上限 20 KiB。没有把源列表、历史版本、目录密钥写入系统 VPN 偏好或共享文件。
4. 通过 [sendProviderMessage](https://developer.apple.com/documentation/networkextension/netunnelprovidersession/sendprovidermessage(_:responsehandler:)) 发送验证请求。扩展仅在没有正在启动或运行的隧道时处理。Go 重建受限 JSON 并核对完整结构，NRCheckNode 成功才对原消息返回 HMAC-SHA256。App 等待最多 24 秒，核对请求、回执和连接状态，清理自有临时配置并回读。清理失败保留归属供重试，不停止其他会话。
5. M0-B 的启动选项另用 probe 用途加密票据与编译结果。扩展额外核验测试代次、票据期限和出站与票据的一致性。离线验证消息无法启动测试隧道。

信任边界包括获准使用共享组的两份签名代码。回执没有提供独立于两端的身份认证。异常退出或锁屏可能延迟清除共享项，30 秒是接收端强制校验的期限，Keychain 不会按时自动删除。正式常驻隧道的锁屏重连、无人值守恢复和生效版本切换仍待设计。

## 协议范围

| 协议 | 支持的子集 | 拒绝示例 |
| --- | --- | --- |
| Shadowsocks | 沿用六种方法及独立 SS2022 测试票据 | 插件、自定义传输 |
| Trojan | TCP + TLS、WSS | 明文、跳过证书检查、Vision、Reality |
| VLESS | TCP + TLS 或 Reality，两者均可选 xtls-rprx-vision。也支持普通 WSS | 无 TLS、Vision 或 Reality 叠加 WebSocket |

[移动编译器](../../crates/singbox-compiler/src/ios.rs) 复用桌面解析器，再由 [Go 入口](../../scripts/ios/m0/profile.go) 独立限制出站。支持 URI、Base64 列表、受限 Clash YAML 与 sing-box JSON。混合订阅的提取范围和确认流程见[订阅兼容性](M1-SUBSCRIPTIONS.md#订阅兼容性)。Reality 需要域名 SNI、32 字节无填充 Base64URL 公钥，短 ID 可省略或使用最多 16 个偶数长度十六进制字符。指纹默认 chrome，也接受 firefox、safari、ios 和 edge。锁定内核下 android 指纹未通过本机握手，两端明确拒绝。WSS 只开放路径和 Host，不接受任意头、查询参数或早期数据。

内核启用 with_utls，只接入 WebSocket 客户端，保留通用 V2Ray 工厂、gRPC 和测试应答端的依赖禁入检查。WebSocket 封装不支持直接设置超时，预检把截止时间设到底层 TLS 流，数据仍通过协议封装读写。新增模块见[依赖记录](LICENSE-REVIEW.md)。

## 验证与复现

在 Apple Silicon 仓库根目录使用已缓存的锁定依赖。模拟器检查另需 XcodeGen 和一台专用、已启动的临时模拟器。

```sh
cargo test --offline --locked -p singbox-compiler -p ios-bridge
cargo clippy --offline --locked -p singbox-compiler -p ios-bridge --all-targets -- -D warnings
python3 -B scripts/ios/m0/verify.py --apps
python3 -B scripts/ios/m0/delivery_sim.py "$SIMULATOR_UDID"
```

- [主机存储测试](../../scripts/ios/m0/ProfileStoreChecks.swift) 用临时目录与模拟索引验证迁移、配置隔离、回滚、满额、并发、损坏和逐份删除。交付覆盖篡改、过期、重放、错误归属、用途、代次、旧回执、切换后撤销。
- [本地握手测试](../../scripts/ios/m0/tls_test.go) 通过匿名管道调用 Swift、Rust 和实际内核。回环服务使用临时凭据、证书和本机 Reality 握手目标，验证固定挑战应答、WSS 路径和 Host、错误用户和证书名称。测试信任材料仅在主机测试内注入。
- [双进程测试](../../scripts/ios/m0/delivery_sim.py) 构建两个临时模拟器 App，使用独立私有组和本轮专属共享组。发送端填满 8 份配置，每份 2 版，接收端不能读取发送端私有索引。宿主只搬运合成数据的密文和回执。接收端加载 WSS 节点、拒绝重放，发送端验签并清理。脚本结束卸载两份测试 App。正式 App 的模拟器按钮在进程内调用同一接收逻辑。
- 实测环境为 Xcode 27.2，iPhone 17 Pro 模拟器 iOS 27.0。Rust 90 项通过、5 项已有测试忽略，Clippy 通过。Go race 三轮、Swift 检查、256 个合成回包、15 个 TLS 协议用例通过。iPhoneOS Release、模拟器 Debug 无签名双 Target 通过链接与符号检查。模拟器本地签名版冷启动恢复第二份配置的版本 2，并完成交付。

**后续真机记录**　[停用配置验证和受控启动](M1-CONTROLLED-TUNNEL.md) 已核对签名与描述文件，停用配置两次加密消息、一次无密钥探针超时，已清理。模拟器双进程没有经过系统 Network Extension 消息通道。待验收真实回执、锁屏保护和中途退出。
