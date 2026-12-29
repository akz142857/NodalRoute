# iOS 代码审查与产品体验回归

本次针对 bde0c97 所在开发工作区，包含尚未提交的 iOS 源码。以当前 Xray 数据面为准。范围覆盖 SwiftUI 交互、配置及密钥存储、订阅和规则任务、Rust 策略编译、VPN 控制器、扩展交付与回报、选路和诊断。桌面只验证备份互通。上架、购买流程、AnyTLS 和 TUIC 不在本次验收内。

## 连接与网络安全

| 风险 | 触发条件与影响 | 修复和证据 |
| --- | --- | --- |
| 高 | 自动重连正停止旧隧道时，界面任务被取消，可能中断恢复或清理 | [VPNController](../../apps/ios/NodalRouteApp/VPNController.swift#L434) 在预检阶段响应取消，确认切换后独立完成连接事务。[模拟后端](../../scripts/ios/m0/VPNChecks.swift#L173) 暂停 stop 再取消父任务，验证只有一次停止和一次重新启动 |
| 高 | 启动失败时读到归属不明的活动会话，仍可能展示可连接 | [失败处理](../../apps/ios/NodalRouteApp/VPNController.swift#L471) 回读本应用管理器和会话记录，无法确认为空闲时禁止连接与停止操作。故障注入验证两种操作均不可用 |
| 高 | 定时规则检查的元数据损坏后，收藏或测速写回可能重新开启更新。迟到的规则下载可能覆盖编辑预览 | [配置库](../../apps/ios/NodalRouteApp/ProfileStore.swift#L382) 保留损坏标志，新建定时规则快照标记必需的元数据。恢复时暂停自动化，发布前复核草稿、快照与任务状态。[回归](../../scripts/ios/m0/ProfileStoreChecks.swift#L70) 覆盖丢失、损坏、冷启动、显式重建和迟到回包。旧快照可不带元数据，缺失和从未创建在旧格式下不可区分 |
| 高 | 只给出 IP 时，Rule Lab 跳过更早的域名规则，可能误报直连 | [Rust 推演](../../crates/singbox-compiler/src/ios_policy.rs#L243) 遇到需要主机名的规则就返回不确定。与 [Xray 路由](../../experiments/ios-kernel/mobile_route.go) 及 [流量处理](../../experiments/ios-kernel/mobile_flow.go) 核对。测试覆盖 IPv4、IPv6、TCP、UDP、53 端口和不适用的域名规则 |
| 中 | 退出页面、更换服务或预期 IP 后，迟到的出口结果可能与新输入并存 | [连接详情](../../apps/ios/NodalRouteApp/ProductViews.swift#L502) 取消旧请求，清除证据并允许手动停止。模拟回包验证失效请求无法再次提交。仅覆盖单次请求，其他应用的并发流量可能影响字节计数 |
| 中 | 原规则集换源时沿用旧更新周期和自动追加授权 | [来源编辑](../../apps/ios/NodalRouteApp/PolicyEditors.swift#L244) 显示来源主机，更换地址后清空相关授权，下载与解析共用 16 KiB 上限。静态核对和编译通过，未访问实际来源 |

## 交互与异常恢复

- [节点列表](../../apps/ios/NodalRouteApp/NodeImportSection.swift#L419) 按配置身份保留搜索、收藏和排序。版本变化时作废旧测速确认。筛选结果为空时可一键清除。删除在用节点需重选，编辑进度改为覆盖层，减少布局移动。
- [路由编辑](../../apps/ios/NodalRouteApp/RoutingViews.swift#L321) 等待持久化结果，失败时在原页展示错误，修改后取消需确认。删除、恢复、重命名在执行前核对打开操作时的目录令牌。恢复版本前明确提示自动更新及监测会关闭。
- [策略组健康](../../apps/ios/NodalRouteApp/PolicyEditors.swift#L482) 从最新历史计算质量并调用实际选择函数。测速中或读取失败时隐藏推荐。当前连接的切换保护仍可能保留健康成员。
- [加密备份](../../apps/ios/NodalRouteApp/ProfileStore.swift#L650) 在目录替换失败时保留可重试的预览，成功后作废。故障注入覆盖首次 Keychain 写入拒绝、重试及成功后防重放。取消系统导出不报存储失败。
- 概览卡片支持辅助功能大字号。App 进入非活跃状态时遮盖主界面，连接详情失效旧出口结果。系统弹窗、所有辅助字号和所有界面语言仍需人工检查。

## 合成性能对照

在 macOS 27.4 arm64 上用 Swift 6 优化构建。两个程序使用相同的 Rust 和 Xray 产物、相同的 [测试入口](../../scripts/ios/m0/ProfileStoreChecks.swift#L54)，只替换本轮修改前后的 ProfileStore。启动测试程序时传入 `--profile-batch`。每组使用独立临时目录、内存索引和 64 个合成节点，连续执行 6 轮。每轮校验 64 份结果及对应历史长度。每个版本 5 组，交替运行。计时包括配置编译、任务调度、加密写盘与回读，测量函数固定返回 23 毫秒且不等待，不访问网络。

| 指标 | 原实现 | 修复后 |
| --- | ---: | ---: |
| 每轮缓存写入次数 | 64 | 8 |
| 每组耗时中位数 | 3828 ms | 3514 ms |
| 每组耗时范围 | 3804–3959 ms | 3444–3572 ms |

中位数减少 314 毫秒，约 8.2%。[批量提交](../../apps/ios/NodalRouteApp/ProfileStore.swift#L909) 会合并最新收藏和设置，主动停止时提交已完成项。若进程被强制终止，最后一批中最多 7 条未提交的测速记录可能丢失。此数据无法推出真实节点延迟、扩展耗电或吞吐变化。

## 验证边界

- 定向 Rust 测试 34 项通过。编译器 17 项、桥接 2 项、编排及备份恢复 8 项、加密备份 7 项。编排和备份分别运行了 `cargo test --locked --offline -p orchestrator --lib backup` 和 `cargo test --locked --offline -p sync-backup --lib`。后者需要监听本机回环端口。
- 306 项模型检查符合预期。离线 Go、Swift、Rust 联调通过，包括 500 轮模拟恢复、双向备份、加密交付、防重放、历史记录、模拟 IPv4 与 IPv6 收发。复现入口见[开发验证](IOS-FEATURES.md#开发验证)。
- Debug 模拟器构建和无签名 iPhoneOS 双目标构建通过。扩展符号、禁止导入项与后台任务标识检查通过。中英文各 642 个字符串键及占位符对应。
- iOS 27.0 临时 iPhone 17 Pro Max 模拟器运行 [testLocalNodes](../../apps/ios/StoreUI/PrivacyFlowTests.swift#L6)，1 条端到端 UI 用例通过，0 失败、0 跳过。新建与重启、追加节点、空收藏清空筛选、收藏后筛选换节点、删除在用节点强制重选、无效 DoT 禁止保存及有效配置读回均已走通。人工复核英文界面的节点列表、概览、路由与 DNS 三张合成截图。临时模拟器已删除。保存失败后的草稿、系统后台唤醒、切换应用时的隐私遮盖和辅助字号未做独立 UI 验收。
- 未在真机启停隧道、修改 VPN 或发布。真实服务协议互通、系统后台调度、切网及电量、长稳等仍需独立验收。
