# M0-A 实验记录 · 用公开包接口接入 sing-box

2026-12-27 · [开发方案](NodalRoute-iOS-Development-Plan.md) · [离线验证入口](../../scripts/ios/m0/verify.py)

> 本文记录 M0-A 的离线基线。后续已实现远端 TCP、签名安装和真实 packetFlow 收发，见 [M0-B 真机验证](M0-B-DEVICE.md)。当前脚本同时执行 M0-A 合成包和 M0-B 隔离回环测试。

## 决策

继续验证内存 TUN，暂不将标准 libbox 的 OpenTun 接法用于产品。**目前确认了合成数据在真实内核中的双向路径，以及 Swift 调用 Apple 公开 API 的编译、链接可行性。** M0-A 当时未验证 iPhone 系统收包与远端隧道。

### 为什么改变接入层

- [上游 service.go](https://github.com/SagerNet/sing-box/blob/45705f2fd5aaece9b64ee55802b5ec04e658c6a0/experimental/libbox/service.go#L57-L86) 要求平台返回可查询名称和复制的 TUN 文件描述符。[Apple DTS](https://developer.apple.com/forums/thread/756852) 明确说明系统没有保证提供这种描述符。公开的 [NEPacketTunnelFlow](https://developer.apple.com/documentation/networkextension/nepackettunnelflow) 能收发 IP 包。系统虚拟接口引用也不等同于文件描述符。
- [sing-box 的 TUN 入站](https://github.com/SagerNet/sing-box/blob/45705f2fd5aaece9b64ee55802b5ec04e658c6a0/protocol/tun/inbound.go#L445-L483) 支持让平台直接返回 tun.Tun。选用 gVisor 时还要实现 tun.GVisorTun 的 NewEndpoint 和 WritePacket。由此可以在平台适配器层提供内存端点。
- [移动注册表](../../scripts/ios/m0/mobile.go) 独立于完整 experimental/libbox，只提取固定版本的平台桩。注册 TUN 入站和内核构造时需要的本地 DNS 传输，其他注册表为空。[平台适配器](../../scripts/ios/m0/flow.go) 启动真实 box.New / Start，禁止系统接口及自动路由。应用只能提供固定测试帧，配置对指定域名预定义回答，其余拒绝。未加载用户配置或访问外部 DNS。常规 gomobile 库不能直接替换该构建。

## 移动端裁剪与 Apple 接口

[构建过程](../../scripts/ios/m0/minimal.py) 在独立临时目录中验证并解包源码。未修改系统 Go、模块缓存里的源码、桌面补丁或原始归档。每次更新 Go 或上游版本都需重新审查这些差异。

| 发现 | 处理与检查 |
| --- | --- |
| 原生 Darwin TUN、系统代理、进程与调试路径 | 禁用原生接口创建，使用上游代理桩，禁用调试监听器及耗电归因。检查依赖树不含完整 libbox、powerreport、os/exec、pprof 和 shell。检查链接物不含 OpenTun、描述符查找、proc_pid_rusage、UIDevice、fork、proc_regionfilename 和 mach_vm_region 等已知引用 |
| Go 的 Darwin syscall 初始化绑定 execve | 只在 iOS 临时 GOROOT 内对校验过的 syscall_darwin.go 将进程替换绑定改成返回 EPERM，复核最终符号。此维护负担需在产品选型时再次评估 |
| [上游 Apple TLS 实现](https://github.com/SagerNet/sing-box/blob/45705f2fd5aaece9b64ee55802b5ec04e658c6a0/common/tls/apple_client_platform_darwin.m#L273-L288) 动态拼出未在当前公开 SDK 头文件声明的接口名 | 初次 Release 扩展含反向字符串，普通导入表未发现。移除整个 Apple TLS 实现和测试辅助代码，改用明确拒绝该选项的桩。sing 的可选内存采样也改为报告不可用。不能将样本当作内存或电量测量 |
| 动态查找回归 | 静态库、检查库、App 和扩展均检查 Apple TLS 标记及正反向接口名。内核和扩展不得有 dlsym。主 App 的残留调用经反汇编定位在 Xcode 自带 libclang_rt 的 os_version_check.c.o，仅允许直接调用点来自 __initializeAvailabilityCheck，调用来源变化必须复核 |

以上是对固定构建的有限检查。未证明所有运行时行为都符合 Apple 要求，也不能据此预判审核结果。其他协议启用前需复查依赖、动态查找、路由及用途。

## 会话与数据边界

```text
测试驱动的 NEPacket 回调   /   系统 NEPacketTunnelFlow（仅编译、链接）
                     ↓ readPacketObjects
          Swift PacketPump → NRM0Send → 内存端点
                                            ↓
                                 gVisor → sing-box TUN
                                            ↓
                                预定义 DNS 应答 → 返回队列
                                            ↓
          Swift PacketPump ← NRM0Receive ← 批量出队
                     ↓ writePacketObjects
     离线核对回包内容   /   未在系统 flow 上执行写入
```

- [C ABI](../../scripts/ios/m0/main.go) 以 NRM0Start、NRM0Send、NRM0Receive、NRM0Stop 管理每进程一个会话。句柄是单调递增的非零整数。启动失败返回 0。停止先摘除旧代，取消阻塞读，等待已获准调用退出，再关闭内核。C 指针仅在调用期使用。停止与新建串行。
- 每批 1～8 个裸 IP 包，单包至多 1280 字节，每帧前有两字节大端长度，整批至多 10256 字节。只允许两种固定的 IPv4/IPv6 UDP 查询，均请求 m0.invalid 的 A 记录，回答为 192.0.2.42。先校验整批、预留容量，再复制注入。异常状态为 -1 无效或内部失败、-2 忙、-3 已关闭或过期、-4 等待超时。接收超时允许 1～5000 毫秒。
- [Swift PacketPump](../../scripts/ios/m0/PacketFlow.swift) 每次仅挂一个读请求，回写在独立队列等待，空闲时阻塞而不轮询。内核最多有 8 份未取响应，满时 Swift 最多额外暂存一批，释放容量后再提交。回写失败会停止并报告错误。停止后迟到的回调不能把包交给下一代。测试不要求跨协议族返回顺序。
- **试验限制**：容量按每个有效查询恰有一个响应计算，重复包仅按协议族与内容计数。不支持生产流量的零至多响应、分片或任意批量。真实数据面需要独立的双向队列预算、丢包计数和内存压力测试。固定响应与测试导出函数不得进入产品。

## 双 Target（M0-A 历史基线）

[工程规格](../../apps/ios/project.yml) 与共享 scheme 随仓库维护。两个 target 均声明 packet-tunnel-provider，只使用临时 Bundle ID，未设置 Team、证书、共享容器或真实 VPN 配置。

- [SwiftUI App](../../apps/ios/NodalRouteApp/NodalRouteApp.swift) 检查嵌入扩展的标识、扩展点和入口类，再在后台通过同一个 PacketPump 执行 128 轮双栈自检。结果只代表主进程。可手动重试，支持英文和简体中文。
- [PacketTunnelProvider](../../apps/ios/PacketTunnel/PacketTunnelProvider.swift) 在缺少真实远端时明确返回启动错误，不写网络设置、不读设备包、不宣告就绪。[Apple 启动契约](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider/starttunnel%28options%3Acompletionhandler%3A%29)要求完成连接准备后才报告成功。当时只编译了自检消息，M0-B 已改为按会话读取扩展计数。
- 当时内核静态链接到两个可执行文件，仅用于离线验证。正式接入时移除主 App 内核和自检消息，扩展持有实际会话。受控远端、错误恢复和目的路由明确前，不将实验 PacketPump 绑定到在线 flow。

## 复现

在 Apple Silicon Mac 的仓库根目录执行。需要已选中的 Xcode、iPhoneOS 与 iPhoneSimulator SDK，Python 3、Go 1.26.11 和对应 Go 模块缓存。当前脚本还包含 [M0-C](M0-C-NODE-IMPORT.md)，需要 Rust、Cargo 缓存与两个 iOS target。主 App 额外核对 Rust 标准库的系统版本检查调用点。

```sh
# 首次安装 Rust 交叉编译目标
rustup target add aarch64-apple-ios aarch64-apple-ios-sim

# 宿主测试和两个 arm64 内核
python3 -B scripts/ios/m0/verify.py

# 包含上述步骤，并构建、检查 App 与内嵌扩展
python3 -B scripts/ios/m0/verify.py --apps
```

默认不访问外部服务，M0-B 会在 127.0.0.1 随机端口运行临时应答程序。验证脚本从 [桌面锁定的上游归档](../../scripts/bundle_core.py#L15) 开始，在独立临时目录构建，不执行桌面 prepare_source。缺少归档或 Go 模块缓存时，以下命令允许下载。首次构建须先有可用的 Go 工具链与 Xcode。

```sh
python3 -B scripts/ios/m0/verify.py --fetch
```

核验 `target/sing-box-cache/sing-box-1.14.9.tar.gz` 的 SHA-256，依赖使用上游 go.mod、go.sum 和只读模块模式。对需要本地替换的 sing 与 sing-tun 另验模块 zip 的 SHA-256。不要在构建目录放入订阅、证书或生产凭据。

| 锁定项 | 实测基线 |
| --- | --- |
| 上游版本 | sing-box 1.14.9，45705f2fd5aaece9b64ee55802b5ec04e658c6a0 |
| 归档 SHA-256 | 04cbbccd0efe6637527e0f2a0843b0f74ef02c3c50283fc8aadaa57298044389 |
| 传输层 | sing-tun v0.9.7-0.20261210153310-9920e8469dfc，gVisor v0.0.0-20260727.0-sing-box-mod.1 |
| 构建环境 | macOS 27.4 arm64，Xcode 27.2 (27B52)，Swift 6.4.2，Go 1.26.11 |
| 编译参数 | CGO，with_gvisor,with_low_memory，c-archive，Swift 6，application-extension，iOS 17 最低目标、27.2 SDK |

两个移动检查库均通过后，验证脚本才将 libNRMobile.a 与 NRMobile.h 输出至 `target/ios-m0/{iphoneos,iphonesimulator}/`。每次修改内核或构建脚本后须重新验证。检查整次命令的退出码，旧产物不能证明本次通过。临时源码及独立 GOROOT 随验证清除。模块列表、导入表和构建缓存在 `target/ios-m0/`。

可在 Xcode 打开 `apps/ios/NodalRoute.xcodeproj`，选择 NodalRoute scheme 和 arm64 iPhone 模拟器运行。若修改 project.yml，使用 XcodeGen 2.43.0 在仓库根目录运行 `xcodegen generate --spec apps/ios/project.yml` 重新生成工程、Info.plist 和 entitlements。验证命令不自动安装 App 或启动 VPN。

## 2026-12-27 验证结果

| 层 | 实测 | 边界 |
| --- | --- | --- |
| [Go](../../scripts/ios/m0/flow_test.go) | 5 个用例启用竞态检测重复 3 轮。每轮长会话 128 批 × 8 包，验证背压、排空、超时、停止唤醒、过期句柄和重开隔离。单包用例检查 IP/UDP、DNS、校验和、IPv4 56 → 72 B、IPv6 76 → 92 B | macOS 宿主，非长期真机稳定性数据 |
| [Swift 宿主](../../scripts/ios/m0/Smoke.swift) | 真实 NEPacket 合计 256 回包，验证错误族、篡改、整批拒绝、写失败、过期回调、重启 | 合成读写回调，未取得系统 flow |
| 移动构建 | 每个平台 29 个 Go 模块，首次全量实验为 78 个。检查库、iPhoneOS Release 与模拟器 Debug 的 App、内嵌 appex 通过平台、最低版本、符号及动态查找检查 | 核验扩展元数据及请求的 entitlement 文件，未验证实际签名授权。[许可初查](LICENSE-REVIEW.md)仍待分发复核 |
| iPhone 17 Pro 模拟器 | iOS 26.5，安装并启动主应用。简体中文浅色及英文深色均显示扩展已嵌入、同一会话 256 个回包通过 | 未加载系统扩展，未连接真实远端。模拟器已清理 |

## M0-A 提出的后续验收门槛（进展见 M0-B）

1. 将合成包容量模型替换为支持零至多响应的双向独立预算，验证丢包计数、阻塞取消、长时间运行、异常退出与资源回收。补齐真实协议所需的最小注册表，重新验证许可和二进制。
2. 按 [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers) 选择实际远端隧道和系统路由范围。若目标协议依赖不支持的用途，缩减或更换方案。不能以离线 DNS 应答作为 VPN 接通证据。
3. 在实际 Team 和授权 iPhone 上验证系统发起、授权拒绝、setTunnelNetworkSettings、公开 packetFlow、启动超时与断开恢复。使用自有端点及一次性凭据验证双向 TCP/UDP、DNS、IPv6-only、MTU、切网、锁屏与扩展退出。远端收包和终端观测相互印证，禁止错误出口或静默回退。
4. 用相同设备、请求和时长比较吞吐、延迟、峰值内存、CPU 与电量，记录引擎版本及构建选项。任一平台接口、资源或恢复门槛无法满足时，保留 Rust 配置语义并重新评估内核。商业化另行验收。
