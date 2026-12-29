# M4 · Xray 正式数据面与离线验收

[开发方案](NodalRoute-iOS-Development-Plan.md) · [精简原型历史数据](M4-XRAY-OUTBOUND.md)

本文保留迁移首轮的实测结果。后续进展见 [M4 DNS、源码交付与重建](M4-XRAY-CLOSURE.md)。

## 构建与边界

共享工作区可按下列步骤在仓库根目录验收。snapshot_mobile.py 固定输入并缩小 Cargo 工作区，再执行 mobile.py。记录快照摘要、构建后现场摘要和移动工作区摘要。工作区静止时也可直接调用 mobile.py，它会拒绝在输入变化后输出成绩。

~~~sh
python3 -Bu experiments/ios-kernel/snapshot_mobile.py
python3 -Bu experiments/ios-kernel/rebuild_mobile.py
~~~

需要 Apple Silicon、Xcode、XcodeGen、Go 1.27.5 和参考构建用的 Go 1.26.11、Rust Darwin / iOS arm64 三个 target、已缓存的锁定依赖及 M0 基线源码。驱动在临时目录裁剪上游，固定摘要后构建。只在 macOS 使用合成资料和回环应答端，不调用设备、签名、VPN 设置或分发接口。

- [工程配置](../../apps/ios/project.yml)默认从 target/ios-xray-mobile 加载对应 SDK 的单一静态库。App 另外链接 Rust。旧 M0 的 verify.py 和旧 Store 检查仍显式选取旧库及原声明，用作历史对照，不能作为 Xray 上线凭证。禁止混用两个目录的库和声明。
- Go 构建必须走 [准备脚本](../../experiments/ios-kernel/mobile.py)。单独设置 xray 标签无法重建经过审计的依赖闭包。移动构建额外设置 mobile，复用本仓库 profile、policy 和 contract 源码，保留 Rust 模板的精确结构。Xray 只接收类型化参数。测试 C 入口不会进入两个 iOS 二进制。
- 经过 Keychain 交付校验后，扩展调用 NRStartVPN。仅接受带合法策略的配置。NRStartSelected 只接收单节点并限制探针元组。NRM0StartRemote 还要求票据与节点完全一致。正式预检经主节点访问原有连通性检查域名并验证 TLS。回环验证将此目标终止在临时服务内部，私有根只注入测试进程。NRCheckNode 本身不联网。测速最多同时占用两个句柄，可取消，过期代次不能复用。

## 转发与路由

Swift 的 [PacketChannel 和 PacketPump](../../scripts/ios/m0/PacketFlow.swift) 继续通过公开的 [NEPacketTunnelFlow](https://developer.apple.com/documentation/networkextension/nepackettunnelflow) 交接 IP 包。每批最多 8 帧，每帧最多 1280 字节，检查版本、长度与双向隧道地址。离线夹具和真实转发的队列计数分离，TCP 的 ACK 与 UDP 多回复不受请求应答一一对应的约束。

[转发器](../../experiments/ios-kernel/mobile_flow.go)按传输元组管理连接，限制 32 个待握手 TCP 请求和 128 条活动流。每个方向的 Xray 管道限制为 16 KiB。TCP 上传 EOF 关闭写端并继续收取回复。UDP 保持消息边界，同一元组重复使用同一条出站流，空闲 60 秒释放。TCP 空闲上限 5 分钟。停止时取消读写，终止握手，再等待工作线程退出并释放出站。

[策略](../../experiments/ios-kernel/mobile_route.go)保持原顺序。App 根据既有健康检查、切换保护及选择结果冻结最多四个额外成员。命中组后只使用其对应处理器。TCP 和 UDP 的 53 端口优先走主节点，解析器地址仍由扩展的 NEDNSSettings 设置。显式命中 CIDR 才能直连原 IP，嗅探名称不会替换实际目标。禁止缺组、未引用成员、重复键和未知配置字段。需要域名时最多读 8 KiB、2 秒，尝试 HTTP、TLS 和单包 QUIC，再原样交还首段数据。无法确认域名时关闭这条流，可能影响加密 ClientHello、多包 QUIC、非 Web UDP 和服务端先发协议。全局模式以及先命中的 IP 或端口规则无需等域名。当前不做通用 ICMP 代理或大于 8 KiB 的 UDP 消息转发。

## 验证设计

1. Rust 导入合成节点。17 种组合包括 3 种传统 Shadowsocks AEAD、3 种 SS2022、Trojan 和 VLESS 的 TLS/TCP 与 TLS/WebSocket、Vision、REALITY + Vision 及 5 种 REALITY 指纹。两边由不同实现承担，每个组合分别用 IPv4 和 IPv6 经过虚拟网卡、批帧接口和本地代理。每条 TCP 和 UDP 流各做 4 次回显，每条 DNS 流做 5 次变更查询 ID 的应答校验。另覆盖错误证书、错误 short ID、错误组密钥、重复字段和已取消的测速任务。
2. Swift 宿主验证订阅和配置、Keychain 交付逻辑、快照、规则、组选择、失败恢复及 PacketPump。主 App 和扩展的最终包检查嵌入关系、隐私声明、动态符号、禁用依赖和实际通知文件。Swift 在宿主的流量输入是人工构造的 NEPacket。未经 iOS 系统授权的真实包流不在本轮范围。
3. 同一 Go 工具链，独立进程按 A B B A 顺序重复两轮。每个内核 4 次首启、96 次重建、4,000 对离线 DNS、4 对回环冷请求和 1,000 对复用请求。一对为 IPv4 和 IPv6 各一问。耗时包括 Swift 组帧、调用内核及收到并校验两份回复。回环另含本机 SS2022 对端开销，首对计时从通道创建后开始。CPU 时间只统计发起测试的进程。离线请求走真实 gVisor 收发和本地固定应答，不经过代理。回环请求使用独立的 macOS 测试入口，限制到临时代理和测试目的地址，不包含启动预检。均不代表公网体验。
4. 重建程序校验内部源码包的摘要和逐项清单，从包内文件代理和本地 Cargo registry 填充新的依赖缓存，再编译 iOS 静态库和 Store 双 Target。独立记录哈希比较和符号检查。编译成功与位级复现是两项独立结论。

## 2026-12-28 离线验收结果

Apple M4，macOS 27.4，Xcode 27.2 (27B52)，Go 1.27.5，arm64，iOS 17 最低版本。基线为 sing-box 1.14.9 精简版和同一 Swift 入口。Xray 使用 cb0b20ee851d 的受限构建。仓库 f806961 加本地未提交改动，工作区快照 SHA-256 为 5b33dfe4b1036ac8514a1468e17a7059767707a31fc4ce879595b04f9b8c93ea。并行修改涉及共享编译器的 ads.rs。未冻结的工作区验收因摘要变化拒收。本节使用固定快照的运行结果，最新工作区另外复跑 Rust 桥和 iOS 编译器测试。

- 17 组互通、预检和失败路径通过，包含 Go 竞态检测。测试对端的 3 秒单次超时不足以覆盖竞态插桩下的多次往返，改为 30 秒，产品预检仍为 8 秒。模拟双栈客户端分开读取各自的通道。Rust 15 项、Python 25 项及 288 个模型查询符合预期。模型检查不证明实际系统接管。
- Swift 恢复压力测试 1,000 轮、2,000 个回复，周期 P95 407 µs，最大约 25.0 ms。2 ms 间隔连续 60 秒，156,200 包等量回复，最慢一批约 57.0 ms，5 秒与 60 秒物理占用均为 8.33 MiB。另测 100 ms 间隔连续 120 秒，8,984 包等量回复，最慢约 31.9 ms，末次物理占用 8.63 MiB。两次均无批次超过 100 ms。这是短时回归，未覆盖多小时运行及设备内存压力。
- iphoneos 的 Release、Store 与 iphonesimulator 的 Debug、Store 完成未签名双 Target 构建。已回读两份 Store 压缩包并比对可执行文件 SHA-256。iPhone 构建中 App 可执行文件 26.28 MiB，PacketTunnel 17.64 MiB。表中链接探针是独立对照程序，不能等同于扩展包大小。

| 项目 | sing-box | Xray | 相对变化 |
|---|---:|---:|---:|
| iphoneos 链接探针 | 21.049 MiB | 17.292 MiB | -17.8% |
| 首次创建中位数 | 0.858 ms | 0.138 ms | -84.0% |
| 重建中位数 | 293.542 µs | 41.291 µs | -85.9% |
| 重建 P95 | 594.709 µs | 165.166 µs | -72.2% |
| 离线双栈 DNS 单对往返中位数 | 6.500 µs | 5.417 µs | -16.7% |
| 离线双栈 DNS 单对往返 P95 | 44.417 µs | 8.459 µs | -81.0% |
| 千对离线 DNS 的 CPU 时间中位数 | 14.915 ms | 6.784 ms | -54.5% |
| 离线进程物理占用中位数 | 8.524 MiB | 8.211 MiB | -3.7% |
| 离线峰值 RSS 中位数 | 21.117 MiB | 18.336 MiB | -13.2% |
| 回环 DNS 首对中位数 | 722.917 µs | 606.395 µs | -16.1% |
| 回环 DNS 后续单对中位数 | 61.958 µs | 70.750 µs | +14.2% |
| 回环 DNS 后续单对 P95 | 134.166 µs | 121.583 µs | -9.4% |
| 250 对回环 DNS 的 CPU 时间中位数 | 14.852 ms | 17.637 ms | +18.7% |

回环稳定请求的 P50 增加 8.8 µs，P95 降低 12.6 µs。四轮各自的中位数范围为 sing-box 48.3–90.1 µs，Xray 55.9–78.1 µs。波动区间重叠，不能据此断言持续请求有稳定提速。离线响应采用同步端点读取，四轮中位数为 5.33–5.50 µs，基线为 6.38–6.71 µs。

额外做了一次 Xray 内部短批次诊断。旧原型按查询单独 dispatch，测试时将其固定应答端点和报文校验和对齐至与新转发器相同的 .42 / ::42。旧路径连续 250 对的尝试遇到超时，故另起回环服务各 8 轮，按 B A A B 顺序重复 4 次，比较每次首次请求后的前 25 对，合计每实现 200 个样本。旧路径 P50 / P95 为 181.77 / 385.33 µs，新路径为 85.65 / 172.63 µs。该补测使用临时适配器，仅表明完整转发路径的差异，不能单独归因于 UDP 复用。原始短批次数据保存在 target/ios-xray-mobile/reuse25.json。

## 二进制和来源检查

- 审核 29 个 Go 模块锁定项，实际编译外部模块 22 个，另有本地模块。iphoneos 记录 410 个包和 2,410 个源输入。Rust 记录 75 个组件，包含 3 个工作区 crate。两端均检查 Xray 协议标记和旧内核、实验接口、已排除模块的残留。保留 sagernet/gvisor 与第一方 singbox-compiler，前者提供内存栈，后者保留现有配置语言。检查范围不涵盖法务权属背书。
- Store 扩展在已检查的隐私类别只检出 mach_absolute_time。App 另检出 fstat、NSUserDefaults。脚本核对实际导入和声明一致性，不替代对每项实际用途的复核。
- 产物位于 target/ios-xray-mobile。results.json 含原始性能样本，product.json 含二进制摘要和导入项，audit.json、rust-audit.json 含许可证据。源码包 NodalRoute-Xray-source.zip 的 SHA-256 为 5d1ad357771d0f40044cc435f150368174a15b2b5627bdd6d3c6750fadc1a1ad。
- 从 361 项清单的内部包离线重建 Store 双 Target 成功，重新通过符号检查。rebuild.json 显示 Go、Rust 静态库及两个最终可执行文件的 SHA-256 均不同，尚未达成逐字节可复现。

## 交付限制

本机内部审核包包含 App、Extension、配置编译器、移动 Go 包、修改后的 Xray、原始归档和差异、工具链修改、依赖及许可材料。它包含第一方代码，禁止直接当作面向公众的源码下载发布。分发前需按 [MPL 2.0 第 3 节](https://www.mozilla.org/en-US/MPL/2.0/#responsibilities) 复核覆盖文件和通知义务，提供实际可获取的对应源码并告知获取方法。内置 SourceOffer 仍为内部审核说明。未替代法律、上架和隐私审核。

完整验收仍需在有授权的独立设备验证系统接管、真实证书链、DNS 引导、长连接、扩展峰值和长时间运行、异常终止及 Wi-Fi / 蜂窝网络变化。未改动 Ziy 上的 VPN。
