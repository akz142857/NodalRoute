# M1 · 真机离线交付与受控启动

2026-12-27 · [开发方案](NodalRoute-iOS-Development-Plan.md) · [多配置与交付格式](M1-DELIVERY.md)

## 真机结果

**离线交付尚未通过。** 在配对的 iPhone 17 Pro 上验证了签名、临时配置写入与清理。三轮都让临时配置保持停用，没有启动隧道。设备需要保留原 VPN 选择，未进行启用配置的对照实验、故障注入或切网。

| 检查点 | 观测 |
| --- | --- |
| 签名与安装 | 核验两个开发签名及描述文件。目标设备、Team、Packet Tunnel 权限匹配，私有组各自独立，交付组相同。覆盖安装 Debug 版本成功 |
| 输入隔离 | 独立的主 App 私有 Keychain 账号和临时目录，仅使用固定合成 Trojan WSS 样本。通过正常编译、离线加载、加密存储和交付代码，未使用用户节点 |
| 第一次 | 通过 iOS 授权。临时配置停用，连接状态为断开。sendProviderMessage 未同步抛错，12 秒内未收到回执 |
| 第二次 | 从系统重新枚举并加载唯一配置，核对归属、停用状态和断开状态。24 秒内无回执，阶段为 `failed-timeout-unclaimed`，未观察到接收端消费一次性密钥 |
| 第三次 | 仅发 20 字节随机探针，进入 `hello-wait` 后 12 秒无回调，报 `failed-hello-timeout`。等待期间一次采样未见自有扩展进程。未签发本次配置密钥，未发送加密配置 |
| 清理 | 失败路径撤销交付密钥、清理自有配置并回读。第二、三轮 App 状态为 `clean`，检查时自有 Packet Tunnel 进程为 0。未读取其他应用配置，未独立测量全系统网络状态 |

[Apple 的 sendProviderMessage 说明](https://developer.apple.com/documentation/networkextension/netunnelprovidersession/sendprovidermessage(_:responsehandler:))描述了系统按需启动扩展的行为。Xcode 27.2 SDK 的 NETunnelProviderSession.h 同时列出 NEVPNErrorConfigurationDisabled。第三轮已在签发密钥之前复现超时。这个复现不依赖配置大小、共享密钥读取、解密或 Go 内核加载。这些后续步骤仍未在真机验收。

目前未能区分停用状态、当前 VPN 条件、系统调度、扩展冷启动或回调路径。进程采样不能证明扩展从未启动。在允许诊断的设备上，按验证窗口比对扩展初始化、进入消息处理和调用响应回调的固定事件。只有初始化事件时先查消息投递，已调用响应回调时查返回路径及 App 的请求代次。没有日志也需排除采集缺失。保留当前 VPN 时不执行启用对照。

[Apple 的 NETunnelProviderManager 说明](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager)指出系统一次只能启用一份企业 VPN。即使没有启动隧道，启用临时配置也可能改变原 VPN 选择。工具不自动尝试启用，不承诺恢复其他应用的选择。

## 复现与下次验收

使用刚安装且尚未启动的签名 Debug 版。确认没有遗留的本应用 VPN 配置。以下开发入口仅运行停用配置的离线验证。按系统提示确认添加配置。不要用历史状态代替本次结果。

```sh
python3 -B scripts/ios/m0/device.py --device "$DEVICE" --delivery
python3 -B scripts/ios/m0/device.py --device "$DEVICE" --delivery-status "$RUN_ID"
```

第二条命令使用第一条输出的随机验证 ID。状态文件只含该 ID 和阶段，ID 不符或非 passed 均返回非零。成功要求收到与本次密文匹配的 HMAC、核对一次性密钥已删除、连接仍断开、清理并回读系统配置、复核目录版本、清除合成配置。进程被中断时保留归属标识，回到 App 只清理能确认归属的临时配置。

下一步需在允许改变 VPN 选择的空闲设备上进行。先在正常 App 中导入合成样本，打开「活动 → 诊断」执行「在扩展中验证」。仅当停用配置的探针超时、回调为空或系统明确报告配置停用，且自有配置已清理后，才显示手动启用验证入口。再次确认后只验证离线消息，不调用 startTunnel。若仍未获得回执，继续核对系统扩展启动和共享组访问，不能跳过验证直接接管流量。设备上保留的是用于第三轮停用验证的 Debug 构建。回调调用后的日志、订阅界面和测速功能只完成了本地开发与构建。

## 受控启动边界

- [App](../../apps/ios/NodalRouteApp/DeviceProbe.swift) 只对已取得真实扩展回执、仍为同一目录令牌的主 App 配置提供「测试选中节点」。用户另行确认后才会创建新的临时 VPN 配置。模拟器和离线合成样本不能提供此授权。
- [交付层](../../apps/ios/Shared/ConfigDelivery.swift) 为 selected、validate、probe 分离认证上下文。启动使用新的随机密钥、请求 ID、归属和代次。扩展验证加密载荷中的启动代次。改动启动参数不能把离线验证消息转作启动。
- [内核](../../scripts/ios/m0/remote.go) 重新校验出站和完整配置，强制替换为单一受限路由。先通过指定出站与桌面已有的连通性目标 www.apple.com:443 做 TLS 预检。验证服务器证书，失败时关闭内核，不发布会话，不下发系统路由。没有备用出站或直连重试。
- [扩展](../../apps/ios/PacketTunnel/PacketTunnelProvider.swift) 只设置 192.0.2.42/32。仅允许来自隧道地址的 TCP 41001 流量，经受限规则重定向到上述固定目标。没有默认路由、系统 DNS 配置或 UDP 接管。App 绑定隧道源地址，经虚拟地址再做一次带服务器名称校验的 TLS 握手，核对会话代次及正向和反向包计数。该路径不发送 HTTP 请求，不判断出口地区。真机运行时节点会获知目标，目标可见出口地址，节点域名解析还可能经过系统解析器。
- 正常结束和失败都只清理归属匹配的测试配置，重新加载后确认已移除。无法确认归属时保留重试信息。扩展设置阶段另设 30 秒看门狗。离线成功或启动失败均不改写已保存版本，不自动切换节点。此机制验证一次短时连接，不提供后台常驻、任意流量转发或自动恢复其他 VPN 的能力。

## 主机回归

```sh
python3 -B scripts/ios/m0/verify.py --apps
```

[受控节点测试](../../scripts/ios/m0/selected_test.go) 使用回环 Shadowsocks 2022 服务，在服务内模拟固定目标的 TLS 应答，不解析该域名、不连接公网。临时信任根仅用于测试。第二个 gVisor 栈代替系统 packetFlow，覆盖错误密钥、不受信证书、并发启动、越界 DNS、旧代次停止、预检通过后数据连接被拒、清理与重新认证。非 race 轮次另走 Swift → Rust 导入链。Swift 用例验证用途混用、代次错误、重复消费及选中出站的一致性。主机证据不覆盖真机 NETunnelProviderSession 调度、系统路由或真实节点可用性。
