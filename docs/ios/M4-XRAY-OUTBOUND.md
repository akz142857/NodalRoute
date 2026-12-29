# M4 · Xray 精简出站接入和验收

2026-12-28 · 基线 f806961 加本地未提交的 iOS 工作区 · [上一轮替代方案](M4-KERNEL-ALTERNATIVES.md)

后续的正式双 Target 接入见 [M4 正式数据面与离线验收](M4-XRAY-MOBILE.md)。下文保留独立原型当时的范围和数据。

## 范围与结论

**建议进入完整数据面适配，保留现有内核作为回归基线。** 两轮 168 次跨实现协议互通、14 组 Swift 回显和双栈 DNS 通过。候选在本机的 7 种首次回显中位数均下降，离线 DNS 中位数和 CPU 开销增加。当前证据覆盖合成流量和无签名链接库。

本轮把 Xray 接到独立的 Swift / Go 验证程序中。继续沿用原有 Rust 编译器、公开的 NEPacket、Swift PacketChannel 和 gVisor 内存栈。配置来源和目的地址仅限受控的合成夹具。正式 App 与 PacketTunnel 仍链接现有内核，发布检查保持阻断。此阶段不提供系统接管开关，不引入双 Go 运行时。

- 固定 [Xray-core v26.12.22](https://github.com/XTLS/Xray-core/commit/cb0b20ee851d7fd68a903756b0c6ae3cd6486349)，Go 模块版本为 v1.260327.1-0.20261222153708-cb0b20ee851d。只在独立实验使用 Go 1.27.5。保留原实验的 go.mod 和产品的 Go 1.26.11 构建。
- [客户端选择脚本](../../experiments/ios-kernel/xray_scope.py) 校验原始 ZIP 后在临时树生成可追踪补丁。精简运行时的组件引用，去掉服务端、Lua、浏览器拨号、构建工具和备用 CA 数据路径。只注册 raw 与 WebSocket 拨号器。保留必要的类型声明及 TLS 辅助包。例如 gRPC 凭据相关包仍在编译闭包中，未注册 gRPC 传输。
- [出站适配器](../../experiments/ios-kernel/xray.go) 直接构造 Xray protobuf 和 [outbound.Handler](https://github.com/XTLS/Xray-core/blob/v26.12.22/app/proxyman/outbound/handler.go)，以有界管道向指定处理器分发。此前考虑过 core.Dial，但完整 core 工厂还会引入不需要的全局组件。没有实例化自由出站、通用 JSON 加载器、系统入站或外部管理端口。
- [Xray 原生 Darwin TUN](https://github.com/XTLS/Xray-core/blob/v26.12.22/proxy/tun/tun_darwin.go) 依赖文件描述符。候选沿用 [Apple 公开包接口](https://developer.apple.com/documentation/networkextension/nepackettunnelflow)，通过 C 的调用期缓冲区和数字句柄交接。未使用 KVC、私有 socket 属性或设备 TUN 文件描述符。复用已锁定源码摘要的临时 Go 工具链限制。正式上线前仍需核对 [TN3120](https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers) 的适用场景。
- 实验仅接受 Rust 编译的单一 probe、固定路由模板、127.0.0.1 和受限的测试目标。普通 TLS 只信任临时应答端证书，REALITY 使用 Xray 原客户端认证。认证未通过时关闭连接，不在失败后发起 HTTP 请求。没有绕过认证或转直连。上游默认日志会把合成地址写到 stdout，首轮干扰了计时 JSON。适配器改用丢弃日志的处理器，Swift 正确性回归要求 stdout、stderr 都为空。
- NRLabDNSStart 复用同一代次的出站处理器，IPv4、IPv6 的固定 DNS 报文进入真实 Swift 包通道。内存 DNS 地址仅在实验中映射至固定测试对端。每笔 DNS 查询新建独立的代理交换，持续复用的是处理器和本地通道。NRLabEcho 验证 TCP 单次回显。正式 NRStartVPN、NRStartSelected 和 NRM0StartRemote 仍拒绝启动。

## 协议验证设计

[测试驱动](../../experiments/ios-kernel/run_xray.py) 临时建立独立的 [sing-box 应答进程](../../experiments/ios-kernel/testdata/peer.go)，固定验证消息和 TEST-NET 地址，没有到公网的转发。SS 密钥、TLS 证书和 REALITY 服务端密钥临时生成。普通口令、UUID 和 short ID 为公开的合成测试值。Rust 输入通过标准输入传给临时 Swift 编译程序，私钥留在应答进程。候选和参照端未混编。

| 协议族 | 配置数 | 验证范围 |
| --- | ---: | --- |
| SS2022 | 3 | 2022-blake3-aes-128-gcm、2022-blake3-aes-256-gcm、2022-blake3-chacha20-poly1305 |
| Trojan | 2 | TLS、TLS + WebSocket |
| VLESS | 2 | TLS、TLS + WebSocket |
| VLESS Vision | 1 | TLS + xtls-rprx-vision |
| VLESS REALITY | 5 | chrome、firefox、edge、ios、safari |
| VLESS REALITY + Vision | 1 | chrome + xtls-rprx-vision |

每组在两套用户态 IP 栈之间收发 IPv4、IPv6 的 TCP、UDP、DNS A 请求，单轮 84 次。额外独立运行 Swift TCP 与双栈 DNS 测试。负例包含错误证书、密钥、short ID、TLS 状态、未知指纹、错误 flow、额外字段、重复键、篡改路由、越界目的地址、取消与陈旧句柄。回环 TLS 握手由独立实现验证，Vision 仅覆盖短消息与 UDP 封装，未覆盖大文件、内层 TLS 持续流、UDP/443、会话复用、指纹长期稳定性或公网互通。

## 依赖与许可证据

[锁定清单](../../experiments/ios-kernel/xray-lock.json) 逐项固定模块名、版本、下载归档和根许可摘要、许可标识及是否编入候选。精简前 xray.mod 中 29 个外部模块，精简后 21 个进入编译闭包。另记本地模块和 Go 运行时。按编译依赖归类较按最终符号归类保守，部分代码可能被链接器删除。

| 归类 | 数量 | 处理 |
| --- | ---: | --- |
| MPL-2.0 | 1 | Xray-core。交付准确的受覆盖源文件、修改、许可和获取说明，保留现有声明 |
| Apache-2.0 | 4 | btree、go-proxyproto、gVisor 分支、gRPC。保留许可、NOTICE 和修改标识，另查文件级声明 |
| BSD-3-Clause | 11 | uTLS、miekg/dns、netipx、protobuf 及 Go 扩展模块，保留版权、条款和免责声明 |
| BSD-2-Clause | 1 | gorilla/websocket，保留两项声明义务 |
| MIT | 3 | cpuid、go-brrr、blake3，保留许可和版权 |
| 多许可文件目录 | 1 | klauspost/compress 的根声明同时包含 BSD、Apache、MIT 等分目录条款。保留嵌套文本，按实际进入闭包的文件复核 |

- 8 个排除项包括 quic-go、netlink、netns、备用根证书包、两个 Lua 模块、github.com/xtls/reality 服务端模块和 [juju/ratelimit](https://raw.githubusercontent.com/juju/ratelimit/v1.0.2/LICENSE)。最后一项为带链接例外的 LGPLv3。客户端 REALITY 代码留在 Xray-core 内。若以后重新引入服务端，应复核其许可及例外范围。当前试验对这些排除项实行精确闭包检查。
- 嵌套权利按文件继续追踪。go-brrr 的 internal/encoder/log2.go 标有 Arm 版权和 MIT 或带 LLVM 例外的 Apache-2.0，建议选择 MIT 路径并保留原文。gVisor 部分源文件另指向 BSD。Go 运行时单列 LICENSE 和 PATENTS，另附三个修改过的 Darwin 文件原文与新版本。
- App 端复核 ios-bridge 两个 arm64 平台的 normal 和 build 依赖，包括 72 个锁定外部 crate、3 个工作区 crate，另附 Rust 运行时声明。两个目标依赖树必须一致。注意 Unicode-3.0 与组合许可的声明要求。Rust 清单单列，未把 App 编译器计入扩展体积。
- 实验记录每个 Go 包的输入摘要、头部声明和嵌入文件，拒绝未审阅的模块、替换路径和检测到的 GPL 标记。完整文件和声明扫描属于工程证据，无法自动判定每一份衍生代码的权属或专利风险。对照程序、开发工具、Apple SDK 及未替换的正式应用有各自的义务。不能用该清单替代最终签名包级别审查。

[MPL 2.0 第 3 节](https://www.mozilla.org/en-US/MPL/2.0/)要求分发可执行形式时让接收者能获取受覆盖源代码，并告知获取方式。结合 [Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) 审查新增独立文件和修改过的上游文件，不能只链接上游首页。仍需复核 [Apple 开发者协议](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/)中的许可、签名和内容保护要求。没有向第三方发送源码或提交商店。

## 复现

在仓库根目录运行。需要 Apple Silicon、Xcode、Go 1.27.5 与原 M0 工具链、已缓存的固定依赖、sing-box 1.14.9 归档、Rust macOS arm64 目标和 Cargo 离线缓存。若是新机器，先从可信 Go 模块代理预取 xray.mod 中全部锁定版本，保留校验库验证。正式脚本禁止到网络下载模块。必须使用驱动生成已审计的临时源码，直接运行上游模块不具备相同边界。

```sh
python3 -Bu experiments/ios-kernel/run_xray.py
python3 -B -m unittest discover -s scripts/ios/store -p 'test_*.py'
cargo test --offline --locked -p ios-bridge
cargo test --offline --locked -p singbox-compiler ios
python3 -B scripts/ios/store/check.py beta
```

本地产物在 target/ios-xray 下。results.json 保存输入版本、构建摘要与性能原始样本，audit.json、rust-audit.json、notices.json 和各平台 packages.json 保存依赖证据。source-review.zip 含上游原始包、临时修改后的 MPL 源码树、补丁和审计资料，仅供内审。无测试凭据。发布前还须将真实包的获取说明和对应源码提供机制落实到发布流程。

## 性能对照方法

Apple M4、macOS 27.4、Xcode 27.2，Swift 6 优化构建，两个主机库与两套移动库均使用 Go 1.27.5，同样的并行度上限 2 和 GC 目标 50%。对照为现有 sing-box 1.14.9 经 M0 裁剪后的源码，在实验工具链重建。参照应答进程沿用 M0 工具链。与上轮独立原型测量的功能和编译版本不同，不能跨轮直接比较。每项按基线、候选、候选、基线的顺序执行两组。

1. Swift 通道基准每端 4 个独立进程、96 次重建、每进程预热 100 对再测 1000 对 IPv4/IPv6 DNS。每端计时区间共核对 8000 个回复。首次创建仅计算通道构造。候选离线用固定应答，基线通过正常 DNS 规则引擎应答。CPU 为用户与内核时间之和，内存采样在计时结束时。该测试覆盖通道开销和库装载，不包含远端加密会话。
2. 首次回显每端每种配置各 4 个进程，预热一次再测 10 次，每种 40 次。对相同 Rust 输出依次执行内存栈创建、代理出站创建、新建 TCP 连接、协议握手、4 字节回显和资源关闭。计时不含 Swift 编译、Rust 导入、证书生成及参照服务器启动。基线通过原有 Channel.startChecked 与 probeStream，候选由 Swift 打开内存通道并调用 NRLabEcho。两边均直接调用出站，未测完整 TUN 转发。每端共 280 个计时事务，P95 按第 38 个有序样本计算。不能外推用户网络吞吐、耗电、长连接表现或真机内存上限。


### 通道与移动端体积

| 指标 | sing-box | Xray 候选 | 变化 |
| --- | ---: | ---: | ---: |
| iPhoneOS 无签名链接库 | 21.049 MiB | 17.036 MiB | -19.1% |
| iPhoneSimulator 无签名链接库 | 21.033 MiB | 17.036 MiB | -19.0% |
| 首次创建中位数 | 0.734 ms | 0.123 ms | -83.2% |
| 重建中位数 | 285.812 µs | 43.750 µs | -84.7% |
| 重建 P95 | 439.500 µs | 132.083 µs | -69.9% |
| 离线双栈 DNS 单对往返中位数 | 6.125 µs | 14.084 µs | +129.9% |
| 离线双栈 DNS 单对往返 P95 | 38.709 µs | 16.750 µs | -56.7% |
| 千对 DNS 的进程 CPU 时间中位数 | 14.063 ms | 21.538 ms | +53.1% |
| 进程物理占用中位数 | 8.446 MiB | 8.126 MiB | -3.8% |
| 峰值 RSS 中位数 | 20.836 MiB | 17.984 MiB | -13.7% |

四轮重建中位数范围为 254.9–344.5 与 42.4–45.2 µs，双栈 DNS 为 6.04–6.21 与 14.00–14.23 µs。千对 DNS 的 CPU 用时为 13.44–14.83 与 21.29–21.91 ms，区间没有交叠。物理占用为 8.06–8.81 与 8.02–8.27 MiB，差值较小且区间交叠，不能据此宣布真机内存压力缓解。

### 首次 TCP 回显

下表用毫秒表示中位数与 P95，范围列为四批各自的中位数。ss-128、ss-256、ss-chacha 分别对应 SS2022 的 AES-128-GCM、AES-256-GCM 和 ChaCha20-Poly1305。

| 配置 | sing-box P50 / P95 | 各批范围 | Xray P50 / P95 | 各批范围 | P50 变化 |
| --- | ---: | ---: | ---: | ---: | ---: |
| ss-128 | 0.627 / 1.060 | 0.564–0.912 | 0.403 / 0.605 | 0.382–0.419 | -35.7% |
| ss-256 | 0.571 / 0.831 | 0.538–0.595 | 0.395 / 0.579 | 0.375–0.433 | -30.9% |
| ss-chacha | 0.584 / 0.809 | 0.503–0.675 | 0.397 / 0.544 | 0.333–0.413 | -32.0% |
| trojan-ws | 1.209 / 1.366 | 1.125–1.272 | 0.960 / 1.175 | 0.917–1.046 | -20.6% |
| vless-reality-chrome | 1.309 / 1.685 | 1.240–1.338 | 1.002 / 1.300 | 0.988–1.014 | -23.4% |
| vless-reality-vision | 1.323 / 1.537 | 1.291–1.340 | 1.010 / 1.199 | 0.990–1.070 | -23.7% |
| vless-vision | 1.166 / 1.273 | 1.148–1.198 | 0.867 / 1.009 | 0.791–0.889 | -25.7% |

本机首次回显的改善同时包含内存栈启动和路由初始化工作量差异。候选不加载完整用户策略，不能据此将收益全部归因于 Xray 加密或传输实现。离线 DNS 路径未调用 Xray，故要先在内存通道单独分解网卡注入、两个 UDP 工作协程、出队与 Swift 拷贝的成本，再测复用出站后的实际 DNS 延迟。

## 统一验收与放行条件

- 完整驱动退出码 0。Go 竞态测试两轮，用时 231.442 秒，14 组协议每轮各 6 条路径，共 168 次。每轮包含独立认证失败用例、32 次批处理与会话停止、两种出站的同代次连续 DNS 查询和活动查询期间停止。各组 Swift 程序用同一 Rust 输出分别验证 TCP 回显和 IPv4、IPv6 DNS，均无控制台输出。独立应答进程在负例中出现预期的证书拒绝。
- iPhoneOS 和模拟器 arm64 无签名归档与链接检查通过。两套库均核查禁止标记、动态查找、文件元数据、磁盘容量、进程 API 及候选必需符号。设备端候选含 403 个 Go 包、2386 个清单输入。仍可见系统 getaddrinfo 和计时导入，需在实际扩展复核解析边界及隐私清单。未验证签名归档、Apple 审核或设备行为。
- 原有独立原型额外回归 24 次 IP 互通和 4 组 Swift 用例通过。商店检查 12 项、ios-bridge 1 项、singbox-compiler 的 iOS 测试 14 项通过。beta 验收保持 BLOCKED。实验产物和源代码包未被提升为正式商店候选。
- 下一步先让真实流经同一条公开包路径进入驻留出站，补 TCP 透明转发、半关闭、多目标 UDP、背压、传统 SS、真实证书链和 DNS 引导。按现有规则与策略组逐条对照出口和拒绝结果，特别是 Vision 的 UDP/443。随后同步迁移 App 校验与测速入口和 PacketTunnel，重新对最终二进制和相应源码核权。保留 M3 设备稳定性、Wi-Fi 与蜂窝切换、断线恢复和签名归档的验收要求。未操作 Ziy 的现有 VPN。
