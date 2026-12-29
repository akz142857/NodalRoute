# M0-B · 故障恢复、双栈与切网

2026-12-27 · [开发方案](NodalRoute-iOS-Development-Plan.md) · [上一轮单目标 TCP 真机基线](M0-B-DEVICE.md)

## 当前结论

本轮仅运行 Mac 隔离回环、合成状态测试、无签名构建及模拟器界面检查。未替换已安装的 App，未启动手机 VPN、终止 iOS 进程或切换网络。上一轮真机的 `passed 5 5` 不能用作本轮证据。

| 项目 | 已有证据 | 待真机验证 |
| --- | --- | --- |
| 对端断开与重连 | Mac 应答端确认 NRB4 请求后关闭 TCP，客户端读到 EOF。服务在 3 秒窗口内拒绝新连接。错误启动不产生会话，恢复后重新认证，旧句柄不能停止新会话 | iOS 流量中断时的实际回调、系统状态、重建连接和数据回包 |
| 异常退出 | 测试通过匿名管道向独立子进程提供一次性配置。该进程完成 SS2022 认证并发出就绪信号，宿主再强制终止它并检查 SIGKILL 退出原因。新内核重新认证通过 | iOS 扩展被终止、系统断开、不同进程重新启动以及断开后的路由状态 |
| 配置恢复 | Swift 合成用例验证不同归属、不同扩展、按需状态、旧会话或空计数不能冒充本次成功。设备端实现了重读偏好、归属核对、重建、删除及再次回读 | iOS 真实偏好存储与外部变更。持久配置仅含探测归属，不含密钥，App 被终止后仅支持清理和重新领取凭据 |
| IPv4、IPv6 | Mac 第二套 gVisor 栈通过内存 TUN、sing-box 和 SS2022 验证两种地址族的 TCP、UDP 往返 | iOS 双栈 packetFlow、IPv6-only、DNS64/NAT64 和 IPv6 外层网络 |
| DNS | 隧道内 IPv4/UDP 的 A 与 IPv6/UDP 的 AAAA 请求通过。另将 Swift 生成的两种请求送入 Go 应答逻辑，逐字节核对回答 | 系统 getaddrinfo、分域生效和 DNS 泄漏检查 |
| Wi-Fi 与蜂窝 | Swift 合成路径检查拒绝离线、混合接口、瞬态和旧代证据，接受稳定的 Wi-Fi → 蜂窝 → Wi-Fi 顺序 | 真实切换、期间的失联保护、回切后重新认证和业务往返。当前局域网对端无法证明蜂窝业务连续性 |

## 隔离验证入口

在已有依赖缓存的 Apple Silicon Mac 上，从仓库根目录执行下列命令。仅创建临时回环监听与测试子进程。不会调用设备控制工具、设置系统 VPN 或安装 App。

```sh
python3 -B scripts/ios/m0/verify.py --apps
```

- 实测通过 10 个移动内核用例，各运行 3 轮竞态检测。另有 2 个 Go 应答端用例、2 个 Python 工具用例以及 Swift 自检和状态断言。
- [故障注入](../../scripts/ios/m0/recovery_test.go) 与 [双栈集成测试](../../scripts/ios/m0/remote_test.go) 使用 Go 竞态检测。移动内核不包含测试应答端、进程管理代码或测试子进程。
- [Swift 会话、路径和 DNS 约束](../../scripts/ios/m0/ProbeSupport.swift)由宿主 [Smoke](../../scripts/ios/m0/Smoke.swift) 核对。[应答端测试](../../scripts/ios/m0/peer_test.go)另验非测试域名、错误端口、错误地址和未认证请求。
- [设备工具测试](../../scripts/ios/m0/device_test.py)只使用合成进程表和模拟命令执行器。PID 不符、无有效授权、会话变化或存在多个候选时拒绝故障操作。
- 构建检查包括设备 Release、模拟器 Debug、平台与最低系统、内嵌扩展、静态库及最终产物已知风险符号。签名和安装另行执行。

## 测试范围

[控制端](../../apps/ios/NodalRouteApp/DeviceProbe.swift)保留一个持久化测试配置归属标识。每次启动生成独立会话 UUID，每次异步请求另有标识。扩展只向当前代返回进程和读写计数。重连前重新加载系统 VPN 配置，匹配扩展、服务名称、提供者配置、启用状态、按需状态、全隧道和代理设置。配置不匹配时停止自动操作，留下清理提示。清理只针对该应用创建并仍然匹配的测试配置，不能恢复或替换其他 VPN。

[扩展](../../apps/ios/PacketTunnel/PacketTunnelProvider.swift)维持启动前认证、设置成功后读取、停止取消、看门狗和旧回调隔离。普通、恢复和切网场景只允许 IPv4 测试 TCP。只有 protocols 场景增加 IPv6 单地址路由、UDP 和分域 DNS。没有默认路由、全局 DNS 或通用转发。

| 项目 | 测试值 |
| --- | --- |
| 外层 | 同一可信局域网的 RFC1918 IPv4，SS2022 一次性密钥，接入同一随机端口的 TCP 和按需 UDP |
| 内层 | 192.0.2.1 → 192.0.2.42/32，双栈场景另有 2001:db8::1 → 2001:db8::42/128 |
| 业务 | 41001/TCP 与 41001/UDP，后者只接受带 16 字节随机值的 NRU0 请求和 NRU1 回包 |
| DNS | 53/UDP，限单个 32 位十六进制标签加 m0b.test.，仅 A/AAAA。应答端无递归或外部解析，返回 203.0.113.42 和 2001:db8:1::42，TTL 为 0 |
| 分域 | 依据 Apple [matchDomains](https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains) 仅匹配 m0b.test，关闭后缀搜索。除显式 DNS 报文外，用新的绝对域名单独调用系统解析器 |
| 边界 | MTU 1280，禁用分片、IPv4 选项及 IPv6 扩展头。单批最多 8 包。超限中止测试，尚未验证生产负载 |

## 真机验收手册（本轮未执行）

只有在允许短暂断连的独立测试窗口内才执行本节。需先安装包含本轮改动的开发签名构建。上一轮安装包仅支持单目标 TCP。测试机不应承载当前管理连接或其他需保持的 VPN。每个场景单独申请临时凭据，十分钟超时。参数 DEVICE 为已配对测试设备，LAN_INTERFACE 为明确选定的 Mac 局域网接口。脚本不切换 Wi-Fi。

```sh
python3 -B scripts/ios/m0/device.py --device "$DEVICE" --interface "$LAN_INTERFACE" --scenario recovery
```

在手机确认场景名称并启动。另一个终端用下列命令查看当前阶段，凭据就绪、收到应答或历史状态不构成通过。

```sh
python3 -B scripts/ios/m0/device.py --device "$DEVICE" --status
```

1. **recovery** 先验证首个 TCP，再触发受控对端断开。App 核对新请求失败，断开测试隧道，等待故障窗口结束，读取同一配置重新接入并检查新代。只有状态为 armed 且操作人明确允许终止本次测试扩展时，才在第二个终端执行下方的独立故障命令。工具两次核对授权标识，检查同一安装目录中的唯一扩展和 PID，再请求开发设备终止该扩展并写入回执。App 只在看到断开和本次回执后重启，要求新进程、另一会话和新的 TCP 回答。超时、工具拒绝或用户自行停止不能记为通过。
2. **protocols** 将第一条命令的场景参数改为 protocols，验证 IPv4 与 IPv6 的 TCP、UDP、显式 A/AAAA 查询及系统分域解析。核对 Mac 的 tcp6、udp4、udp6、dns4、dns6 和 finished。逐层区分手工 DNS 报文与系统解析。
3. **handoff** 将场景参数改为 handoff。仅在允许中断 Wi-Fi 时由设备使用者按界面提示操作。先做 Wi-Fi 认证和 TCP 往返。离开 Wi-Fi 后停止测试隧道，在稳定的蜂窝阶段不尝试向原局域网地址发送新探测。回到测试 Wi-Fi 后必须重新认证、验证 TCP 并确认期间路径代次未变。依据 Apple [usesInterfaceType](https://developer.apple.com/documentation/network/nwpath/usesinterfacetype%28_%3A%29)，接口可用只能表示潜在路径。无明确单一接口时本轮不能通过。若需验证蜂窝数据往返及连续性，另需在两种网络都可达的授权测试端点上设计验收。

仅用于上述 recovery 的受控故障步骤，普通启动、查看状态和其他场景不会执行此命令。

```sh
python3 -B scripts/ios/m0/device.py --device "$DEVICE" --terminate-test-extension
```

每轮结束须同时满足 Mac 进程成功退出和设备返回对应的 passed-recovery、passed-protocols 或 passed-handoff，读写计数均为正。恢复场景还需核对 Mac 的 interrupt=1、refused 非零、至少三次预检和三次独立数据请求。最后确认本应用偏好为空、扩展与测试服务退出、手机回到原网络。若中途停止，保留外部变更，单独处理应用提示的残留配置。
