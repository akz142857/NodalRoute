# M4 · iOS 内核替代决策与验证

2026-12-28 · 基线 f806961 加本地 iOS 开发改动 · [当前许可与隐私检查](M4-PRIVACY-DISTRIBUTION.md)

后续进展见 [Xray 精简出站实测](M4-XRAY-OUTBOUND.md)。本页保留接入前的选型和独立原型基线。

## 决策

保留现有内核作内部对照，正式包继续阻断分发。优先尝试保留 Swift 包通道、使用内存 IP 栈、只引入 Xray 的出站与必要路由组件。若能拿到覆盖全部相关权利人的明确授权，复用当前实现有望缩短交付周期。若产品要求所有第三方组件均采用宽松许可，先验证 Rust 组合方案，再决定是否承担自维护协议的成本。

选择依据是保留现有用户配置和路由保护。实验分支只验证最小链路，可以证实部分接口与协议可复用。它尚不能替代商店包，不能以测速或包大小抵消协议缺口。本轮未修改正式 Target、签名、许可文件或商店审核逻辑。

## 商业授权与工程选择

| 方向 | 许可和交付约束 | 可行性、主要成本 |
| --- | --- | --- |
| 当前 sing-box 1.14.9 | 现有 iPhoneOS 清单有 8 个需核权的 GPL 模块。主仓 MIT 不改变依赖条款。上游商业例外的范围、可得性与报价均未确认 | 完整保留当前行为。核权需覆盖 App、扩展、修改版、渠道、地区、更新版本、再分发、签名和内容保护 |
| Xray-core v26.12.22 精简出站 | [核心 MPL-2.0](https://github.com/XTLS/Xray-core/tree/v26.12.22)，[REALITY 依赖](https://raw.githubusercontent.com/XTLS/REALITY/4bb46b2afd8b/LICENSE) 也采用 MPL。按实际版本提供受覆盖文件的对应源代码及修改、获取说明和声明。独立文件可采用其他许可。[libXray](https://github.com/XTLS/libXray) 的 MIT 仅覆盖封装 | 最接近现有协议集。要核对[固定版本依赖](https://github.com/XTLS/Xray-core/blob/v26.12.22/go.mod)和裁剪后闭包、启动内存、公开 API、DNS 行为。尚未链接或测速 |
| [Leaf](https://github.com/eycorsican/leaf) + [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) | 上游分别声明 Apache-2.0 和 MIT。检查 [Leaf 具体特性](https://github.com/eycorsican/leaf/blob/master/leaf/Cargo.toml)、Git 引入的 Reality 实现、TLS 库和所选 IP 栈，单独固定提交及许可 | 可复用 Rust 构建。Leaf 列有 VLESS 出站、Trojan、WS、Reality 和 iOS TUN，仍需证明 Vision、UDP 封装和公开包接口。SS 库只能补足 SS。需重做异步执行、内存所有权和取消 |
| 本轮独立 Go 实验 | [gVisor 分支](https://github.com/SagerNet/gvisor) 与 btree 根许可为 Apache-2.0，[WebSocket](https://github.com/gorilla/websocket/blob/v1.5.3/LICENSE) 为 BSD-2-Clause，Go 与 x 系列以 BSD 为主。仍须检查文件级声明、嵌入代码、工具链改动及 NOTICE | 已有可运行的最小出站与双栈夹具。适合作为对照和后续接口基础。自维护 Reality、Vision、SS2022、抗重放与指纹兼容的长期负担最高 |

[GPLv3 第 5、6、10、12 条](https://opensource.org/license/gpl-3-0)允许收费，需另行判断组合作品范围、对应源码、适用的安装信息和额外限制。[Apple 开发者协议](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/)要求遵守开源许可，并保证与签名和内容保护等条款兼容。分进程、包一层 C ABI、公开一份源码或改用付费 IAP 都不能单独证明合规。MPL 的文件级义务见 [Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/)，宽松许可仍需履行[声明和变更标识义务](https://www.apache.org/licenses/LICENSE-2.0)。以上是工程风险判断，分发需获正式复核。[审核指南 5.4](https://developer.apple.com/app-store/review/guidelines/#vpn-apps)涉及的组织、数据披露与地区许可仍独立适用。

## 迁移边界和协议差距

1. 保留 [PacketChannel 和 PacketPump](../../scripts/ios/m0/PacketFlow.swift)，继续使用 [NEPacketTunnelFlow](https://developer.apple.com/documentation/networkextension/nepackettunnelflow) 的公开读写接口。[Xray Darwin TUN](https://github.com/XTLS/Xray-core/blob/v26.12.22/proxy/tun/tun_darwin.go) 的 iOS 路径预期外部提供文件描述符，不满足当前接入约束。建议经内存 IP 栈处理 TCP 和 UDP，将每条流交给 [core.Dial / DialUDP](https://github.com/XTLS/Xray-core/blob/v26.12.22/core/functions.go)。验证流量确实送达远端隧道端点，按 [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers) 复核用途。一个进程只链接一个 Go 运行时，避免同时打入两个 gVisor 分支。
2. 保留 [Rust 解析与校验](../../crates/singbox-compiler/src/ios.rs)、Keychain、身份摘要与快照。当前编译器产出 sing-box JSON，不能直接交给任意内核。先在已校验的节点和策略之后分离版本化输出，原凭据与身份保持不变。升级失败应回到上一个同内核可读快照，无法恢复时断开并说明原因。禁止静默更换节点、去掉 TLS 或转直连。
3. 同步替换 [App 导入校验](../../apps/ios/NodalRouteApp/NodeCompiler.swift)、[延迟探测与取消](../../apps/ios/NodalRouteApp/Subscription.swift) 和扩展启动。只替换扩展会留下旧内核。切换后重新生成两个 Target 的模块清单、声明、源码包和二进制证据，更新现有针对 sing-box 的固定检查，独立验证旧符号确已消失。
4. 复刻[策略语义](../../scripts/ios/m0/policy.go)。保持 TCP/UDP 53 先走指定代理，按需识别 HTTP、TLS、QUIC，再执行有序域名、后缀、CIDR、端口、网络与策略组规则。区分节点引导解析和隧道内 DNS。用同一组预期结果对照 Rule Lab、内核实际出口及故障场景，固定出口不可用时不得改走默认线路。

| 能力 | 本轮候选 | Xray 后续必须验证 |
| --- | --- | --- |
| SS 传统 AEAD 与 2022 | 拒绝 | [文档](https://xtls.github.io/en/config/outbounds/shadowsocks.html)列出当前三个传统方法与三个 2022 方法。逐个验收 TCP、UDP、密钥长度、错误密钥、重放和多用户语义 |
| [Trojan](https://trojan-gfw.github.io/trojan/protocol)、[VLESS](https://xtls.github.io/en/config/outbounds/vless.html) | TLS、TLS + WS，限定测试 SNI、路径和地址。仅一次请求及对应回复 | 域名、SNI、WS Host 与路径、分段、半关闭、长连接、多目标 UDP，核对新旧包编码 |
| Reality、Vision | 显式拒绝 | 公钥、short ID、五种指纹、Vision 的 TLS 流复用与 UDP/443 行为分别比对，禁止普通 TLS 降级 |
| DNS、IPv4、IPv6 | 双栈承载 A 查询和受限 TCP/UDP 回显 | 补 AAAA、TCP DNS、并发、缓存、NAT64、MTU、分片、系统解析边界、路径切换 |
| 规则、组与自动切换 | 仅允许固定探测模板，拒绝用户策略和多出站 | 新旧结果逐条比较，优先验证 reject、指定出口、DNS 优先级、更新失败和旧代次回调 |

## 工期估算

按熟悉 iOS 和网络栈的工程师人周估算，包含功能对照、回归与一次修正，排除采购谈判、法律意见、排队审核和持续维护。没有实测研发速度基线，区间用于立项取舍。

| 路线 | 预计人周 | 主要工作 |
| --- | ---: | --- |
| 当前内核取得完整授权后 | 2–4 | 权利清单、声明和源码适配、双 Target 重建与回归 |
| Xray 出站 + 内存栈 | 10–16 | 依赖裁剪与许可 1–2、流与生命周期 2–3、协议和配置 2–3、策略与 DNS 2–3、双 Target 和设备稳定性 3–5 |
| Rust 组合 | 14–24 | IP 栈与 FFI 4–6、协议补齐 4–8、策略与 DNS 3–5、设备和分发回归 3–5，若 Vision 不可复用须重估 |
| 全部自行维护 | 24–40+ | 流管理和资源上限、协议与指纹、策略、异常恢复、独立安全评估和跨版本互通 |

建议给 Xray 方案首轮 1–2 人周。先核对实际出站闭包和私有 API，再验证 SS2022 UDP、Reality + Vision 以及保留连接的内存峰值。任一项无法实现或许可不清就停止扩大迁移。正式切换前应重新完成 M3 真机长稳、扩展退出恢复和网络切换，保留分发阻断直至签名产物通过复核。

## 已实现的独立实验

[实验代码](../../experiments/ios-kernel)位于单独 Go module，Xcode 和 Cargo 工作区均未引用。采用相同的内存 MTU 1280、每批最多 8 帧、两字节长度和代次句柄。只有离线 DNS 接口接受 M0 两个固定报文。正式节点、VPN 和远端启动入口一律返回失败。

- [Swift 编译夹具](../../experiments/ios-kernel/Compile.swift) 经现有 nr_ios_compile 生成配置。[适配器](../../experiments/ios-kernel/proxy.go) 校验规范 JSON、完整路由模板摘要、单一出站、TLS 和实验地址。不接受重复键、额外字段、弱化 TLS 或模板漂移。限定点对点的 127.0.0.1、一次性证书与固定的合成凭据。每次完整验证运行生成新的证书，私钥留在应答端内存。
- [双栈协议测试](../../experiments/ios-kernel/kernel_test.go) 在两套 gVisor 虚拟网卡间传递 IP 包。测试程序取出单次请求，调用候选出站，再写回虚拟网络。[参照应答端](../../experiments/ios-kernel/testdata/peer.go) 仅在临时 sing-box 目录里编译为独立 Mac 进程，使用其 Trojan 和 sing-vmess 的 VLESS 服务。应答端不具备转发逻辑。测试用 GPL 进程不进入候选库，也不随产品分发。
- 这条测试链路与 Swift 的离线包基准分开。Swift 另经 NRLabEcho 对四份编译结果逐项发送 IPv4 TCP 回显，并断言正式启动接口不能使用。没有实现能接管任意流量的透明转发、连续多包会话和正式测速接口。
- [验证驱动](../../experiments/ios-kernel/run.py) 记录实际参与构建的 Go 模块、归档和根许可摘要、Go 运行时声明及链接产物摘要。候选闭包共 7 项，含本模块和 6 个外部模块，基线 37 项。候选未链接原 8 个 GPL 模块。对归档和无签名链接库同时检查旧内核标记、受限符号、动态查找、文件时间与容量 API。复用固定 Go 版本的临时 iOS 工具链修补，升级后需重检。模块根声明检查不能覆盖全部文件级权利，例如 gVisor 的部分源码另指向 [BSD 许可](https://developers.google.com/open-source/licenses/bsd)。

### 统一测试

在仓库根运行。需要 Apple Silicon、Xcode、Go 1.26.11、Rust macOS arm64 目标、现有 M0 固定版本归档以及已缓存的模块。验证驱动关闭模块网络下载，回环应答进程随测试结束退出。

```sh
python3 -B -m unittest discover -s scripts/ios/store -p 'test_*.py'
cargo test --offline --locked -p ios-bridge
cargo test --offline --locked -p singbox-compiler ios
python3 -Bu experiments/ios-kernel/run.py
python3 -B scripts/ios/store/check.py beta
```

- 12 项商店检查、1 项 Rust 桥接测试与 14 项编译器 iOS 测试通过。beta 按预期阻断，包含许可、主体、签名、真机验收和未提交源码等缺口。
- 首次竞态回归中，测试用双栈夹具将多组栈累积到子测试结束，IPv6 TCP 出现超时，整轮达到 90 秒上限。调整为按流销毁和等待回收，仅在隔离的测试对中将 TCP linger 与 TIME_WAIT 设为 50 毫秒，过滤 ICMPv6 控制流量，保留 5 秒流超时及 3 秒 TLS 交易上限。三轮总时限调整至 240 秒，最终实际用时 64.9 秒。多项改动同时生效，尚未证明超时的唯一原因或长期并发上限。
- 三轮 Go 竞态回归均通过。每轮 2 种协议 × 2 种传输 × 2 种 IP 版本 × TCP 回显、UDP 回显和 DNS 三种请求，共 72 次。覆盖错误信任根、错误凭据、异常响应、配置变异、错误帧整批拒绝、背压、停止唤醒、旧句柄失效和 96 次会话循环。错误证书场景预期出现 TLS 拒绝。
- arm64 iPhoneOS 与 iPhoneSimulator 的 iOS 17 最低目标均完成无签名归档、Swift 链接及静态检查。没有启动模拟器、安装真机、访问真实节点、修改 VPN 或进行网络切换。

### 性能与体积

Apple M4，macOS 27.4，Xcode 27.2，Go 1.26.11，Swift 6 优化构建。两端各用独立进程链接同一份 Swift PacketChannel，同时限制 GOMAXPROCS 为最多 2、GC 目标 50%。按基线、候选、候选、基线的顺序跑两组。每个进程首次启动后重建 24 次，另启一个常驻通道预热 100 对、串行计时 1000 对双栈 DNS 请求。校验 IPv4/IPv6、ID、应答计数、返回码和 A 记录。每端共校验计时区间内 8000 个回复。CPU 计入用户和内核时间，内存取常驻通道计时结束时的进程数据。

| 指标 | 每端样本 | sing-box | 候选 | 变化 |
| --- | ---: | ---: | ---: | ---: |
| 首次创建中位数 | 4 | 1.946 ms | 0.512 ms | −73.7% |
| 重建中位数 / P95 | 96 | 750 / 1339 µs | 100 / 309 µs | −86.7% / −76.9% |
| DNS 一对往返中位数 / P95 | 4000 | 18.17 / 97.42 µs | 29.25 / 59.50 µs | +61.0% / −38.9% |
| 每千对 CPU 用时中位数 | 4 | 36.29 ms | 45.95 ms | +26.6% |
| 进程物理占用中位数 | 4 | 8.43 MiB | 7.70 MiB | −8.6% |
| 峰值 RSS 中位数 | 4 | 20.77 MiB | 14.52 MiB | −30.1% |
| iPhoneOS 无签名链接库 | 各 1 | 21.37 MiB | 9.13 MiB | −57.3% |
| 模拟器无签名链接库 | 各 1 | 21.36 MiB | 9.12 MiB | −57.3% |

四轮重建中位数范围分别为 694–826 与 80–117 µs，DNS 往返中位数分别为 17.88–18.75 与 24.15–31.56 µs。首次启动仅计通道构造，样本范围为 0.96–2.21 与 0.32–2.77 ms，存在交叠。物理占用范围为 8.00–8.89 与 7.58–7.83 MiB。进程数少，未估计统计显著性。

候选只处理固定 DNS 应答，基线还包含通用路由和协议注册。候选虽小，典型往返和 CPU 用时反而增加。该数据用于评估通道与最小栈成本，不能推出等功能后的速度、代理吞吐、真机功耗、扩展内存上限、商店下载大小或 Xray 的性能。下一轮应在同一台设备对照完整握手、长连接吞吐、并发 DNS、UDP 丢包与休眠唤醒。主机原始样本与声明仅保留在本地 target/ios-kernel/results.json 和 notices.json。
