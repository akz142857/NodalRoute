# M0-B 真机数据面 · 首个 TCP 往返

2026-12-27 · [开发方案](NodalRoute-iOS-Development-Plan.md) · [M0-A 内存 TUN 基线](M0-PACKET-FLOW.md)

> 本文保留第一次真机 TCP 验证的历史基线。新版本的故障恢复、双栈与切网流程见 [M0-B 后续验证](M0-B-RECOVERY.md)。后续回环结果不计入本次真机记录。

## 结论和证据

已在 iPhone 17 Pro、iOS 27.4 上通过开发签名构建完成一次真实 NEPacketTunnelFlow 收发。Mac 与 iPhone 位于同一局域网，Mac 运行专用 Shadowsocks 2022 应答端。只验证了 IPv4 TCP 单个目的地址、单次应用层请求，未将其他设备流量交给测试端。

| 层 | 本轮观测 | 如何判定 |
| --- | --- | --- |
| 安装 | App 和嵌入的 Packet Tunnel 扩展均带 packet-tunnel-provider，开发签名验证通过 | 核对两个已签名产物，安装并运行到实体设备。Team、证书和描述文件不入仓 |
| 远端预检 | Mac 已认证预检 1 次 | 在设置系统路由之前，由 Go 选定的 SS 出站单独完成 NRB0 → NRB1，错误密钥不能启动 |
| 系统数据包 | iPhone 返回 `passed 5 5` | 应用 TCP 客户端收到独立随机应答。相同会话的扩展在采样时已接受 5 个系统包，成功向 packetFlow 回写 5 个包。计数含 TCP 控制包，不是请求数或最终总数 |
| 对端 | Mac 返回 `authenticated preflight=1 data=1` | 专用应答端解密并处理 1 次独立 NRB2 → NRB3 请求，主 App 验证 16 字节随机值。预检本身不能使测试通过 |
| 清理 | 本应用管理器移除后回读为空，复查没有该扩展进程，Mac 测试进程退出且临时凭据已清理 | 不读取其他 App 的配置，未对全系统路由表做独立抓包。保留已安装开发版 App |
| 宿主回归 | 7 个 Go 用例开启竞态检测重复 3 轮，Swift 自检 256 个响应，设备 Release 及模拟器 Debug 静态检查通过 | [双 TCP/IP 栈测试](../../scripts/ios/m0/remote_test.go)在本机回环完成，含错密钥、错方向、分片、非测试地址及端口拒绝。主机模拟与真机证据分列 |

当时的本机脱敏结果位于忽略的 `target/ios-m0/device.result`、`peer-report.txt` 和 `apps-check.log`。构建日志和状态文件仅代表最后一次写入，重测时必须先看到新凭据就绪，再核对同一次测试的两端结果。不能以历史状态断言本次成功。没有采集原始数据包、节点订阅和用户浏览流量。

## 协议与边界

首选 Shadowsocks 2022 TCP，固定 `2022-blake3-aes-128-gcm`。现有 [自建节点](../../crates/orchestrator/src/self_hosted/mod.rs)使用该方法并区分 SS TCP 与 Hysteria2 UDP，[编译器测试](../../crates/singbox-compiler/src/lib.rs)覆盖相同配置且不为 SS 添加 TLS。它可以在已有内核上增加一个出站，暂时无需 QUIC、证书、SNI、插件或真实订阅。固定 IP、一次性密钥与单目标能单独验证系统数据面。Hysteria2 留给独立 UDP/QUIC 阶段。这里只复用协议选择和上游实现，尚未接入 Rust 配置桥。

```text
SwiftUI / NWConnection（绑定 192.0.2.1）
  → iOS 单地址路由 192.0.2.42/32
  → NEPacketTunnelFlow.readPacketObjects
  → Swift PacketPump → C ABI → 内存 TUN / gVisor → sing-box SS2022 TCP
  → Mac 专用应答端（不具备转发任意请求的路径）
  → SS2022 解密 → gVisor TCP 回包 → NEPacketTunnelFlow.writePacketObjects
  → iOS TCP 客户端核对随机应答
```

- [设备端控制](../../apps/ios/NodalRouteApp/DeviceProbe.swift)按本次随机标识创建临时 NETunnelProviderManager。临时凭据从 App 的 tmp 读取即删除，通过启动选项传给扩展，不持久化到 VPN 偏好。首轮真机验证之后，[M1](M1-DELIVERY.md) 将启动选项中的票据与编译结果改成一次性密文，新流程待真机复验。遇到本应用已有其他配置时退出。清理前复核扩展标识、归属、名称、按需状态，断开后重新加载并删除，回读确认。若失败，保留标识以便重试清理。
- [扩展](../../apps/ios/PacketTunnel/PacketTunnelProvider.swift)检查启动归属与有效期，通过远端预检后设置 MTU 1280、单地址 IPv4 路由。未配置默认路由、系统代理、DNS 或 IPv6。仅在设置成功且读写任务启动后报告就绪。设置回调、失败回调与 30 秒看门狗都核对当前会话。系统单独启动已保存配置会因缺少凭据失败。
- [移动通道](../../scripts/ios/m0/remote.go)只允许 192.0.2.1 和 192.0.2.42:41001 之间的未分片 IPv4 TCP。隧道外只接受 RFC1918 IPv4 测试对端和非特权端口。其余包拒绝，无直连出站、无用户提供的路由脚本。真实 TCP 独立排空返回队列，不套用离线 DNS 的一问一答额度。单批仍限 8 包，超过上限会中止本次测试。峰值负载、丢包计数和大批量拆分仍待验证。
- [Mac 端](../../scripts/ios/m0/peer.go)与[启动器](../../scripts/ios/m0/peer_main.go)只链接到宿主测试程序。单独的临时端口与 16 字节随机 PSK，仅服务固定请求。成功后退出，最长监听 10 分钟，已接受的连接另限 6 秒。密钥不应放进参数、日志、截图、Git 或共享剪贴板。
- 参考 Apple [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers) 和 [NEPacketTunnelFlow](https://developer.apple.com/documentation/networkextension/nepackettunnelflow)。本次以受限远端测试服务验证真实收发。分流代理的用途、商业授权及上架可行性仍需单独评审。

## 复现

1. 从仓库根目录运行 `python3 -B scripts/ios/m0/verify.py --apps`。需要 Apple Silicon、缓存的锁定源码和模块、Xcode、回环监听权限。首次补齐依赖见 [M0-A](M0-PACKET-FLOW.md)。核对双 Target 构建、链接与动态查找检查通过。
2. 在授权组织下用 Xcode 打开 `apps/ios/NodalRoute.xcodeproj`，为两个 target 选择同一开发 Team，确认 Packet Tunnel 权限和两个签名中的交付共享组，安装 NodalRoute scheme 到指定开发设备。已安装本轮程序时无需重复签名。勿提交自动生成的 Team 变更。
3. 确认设备和 Mac 在同一可信局域网，没有需要保持的 VPN 会话。系统授权仅由设备使用者处理。选择 Mac 的局域网接口和已配对设备名，手动启动临时服务。

```sh
python3 -B scripts/ios/m0/device.py --device "$DEVICE" --interface "$LAN_INTERFACE"
```

4. 在 iPhone 打开「活动 → 诊断」检查临时凭据，点击“开始真机验证”，允许系统提示，保持 App 在前台。脚本不代替系统授权。服务收到数据应答后退出，提前取消可用 Ctrl-C。若测试被中断，打开应用检查上一次测试配置，必要时点击“移除测试配置”。
5. 服务结束后执行 `python3 -B scripts/ios/m0/device.py --device "$DEVICE" --status`。核对主机 data=1、设备 passed 与两个正数。若仅有 ready、connected、预检成功、旧的 passed、超时或 cleanup-failed，均不得通过。不可重复使用过期或已成功的凭据。

## 尚待验收

下一轮先验证拒绝授权、对端断开、扩展退出、重新启动与旧会话隔离，再做 IPv6、UDP、DNS、切网、锁屏、MTU、资源压力与长时间稳定性测试。测试已证明一条受限的端到端链路，尚未验证普通节点、通用网络出口、全局路由、断线保护或生产可用性。
