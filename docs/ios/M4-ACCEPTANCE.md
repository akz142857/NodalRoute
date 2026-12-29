# M4 本地验收与分发差距

2026-12-28 · [10 组任务与运行手册](store/README.md) · [原始方案](NodalRoute-iOS-Development-Plan.md)

开发基线为 main 的 f806961 加本机 iOS 未提交工作区。macOS arm64、Xcode 27.2、Go 1.26.11、sing-box 1.14.9。产品名称和图标沿用 NodalRoute，Store 身份及 0.1.0 (1) 用于本地候选。商店记录、商业主体和定价均未确认。未使用开发 Team 分发权限。

## 实现边界

- Store 首次进入与披露版本升级时先展示数据处理说明。继续后才能进入配置、规则推演和内购。测试票据与试验入口移出 Store 界面。扩展只接受带正式 VPN 用途和代次的启动请求。
- 产品 ID 为 `com.claycosmos.nodalroute.ios.unlock`。仅解锁用户自己的节点连接。按[当前权益](https://developer.apple.com/documentation/storekit/transaction/currententitlements)和交易更新核验非消耗型商品。配置、备份和停止连接不要求购买。用户请求重连时先核验，再执行选路和切换。切换过程中权限失效会拒绝后续启动，不能保证已停止的旧隧道自动恢复。
- `target/ios-store/inventory.json` 包含 Go 38 个模块与运行时、Rust 73 个包与运行时。对应 113 项均找到声明文件。许可证清单匹配当前编译集合，包含本仓库组件。依赖归档、编译入包的源码、复制或裁剪的代码、最终链接的二进制范围各不相同，仍需逐项确认分发权和完整的源码交付方式。
- 两份清单均声明用于计时的 35F9.1。App 另声明 CA92.1、容器文件元数据 C617.1、用户授权文件 3B52.1，分别关联本机偏好、受保护快照、文件选择器导入。以 [Apple 的必要原因定义](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitypereasons) 与归档实际行为复核。

## 隐私阻断

用 `xcrun nm -u` 和 `xcrun otool -tvV` 检查 Store-iphoneos 的 PacketTunnel。发现文件元数据符号 `_stat`、`_lstat`、`_fstat`、`_fstatat`。静态调用点包括 Go 的 os.Getwd、net.(*resolverConfig).tryUpdate、net.(*nsswitchConfig).tryUpdate，以及 fswatch 与 sing-box DNS 的 readResolvConfig。调用点存在不代表运行时一定执行，不能据此一律声明访问应用容器。

`PacketTunnel.FileTimestamp` 作为本地工程检查阻断项保留。下一步逐条证明可达性与访问路径，优先移除无用的文件监听与系统配置回退路径。只有符合实际用途才添加声明。App 链接的同一内核须复核同一问题。静态扫描只覆盖部分符号，仍需验证最终归档和第三方组件的隐私报告。

## 验收边界

首轮模拟器直接调用购买接口时出现系统登录提示，未登录或付款，随后终止该测试。首轮界面测试点击开关行未触发状态变化，截图仍为拦截。后续改为精确点击开关并通过 SKTestSession 在本机创建交易。首轮构建过程中补充了 App 清单，旧检查器拒绝该变更，重新统一构建。

保留 Ziy 当前 VPN，未在真机安装或新建 VPN。未做断网、切网、真机扩展崩溃或七天自用验收，未重复 M3 两小时浸泡。未经验证的真实支付、沙盒账号恢复、地区许可、书面授权、签名、受控审核端点、TestFlight、审核与销售状态均不能从本地报告推断。

## 本轮测试记录

| 范围 | 本地结果 |
| --- | --- |
| Rust | `cargo test --offline --locked -p ios-bridge` 1 项通过，`cargo test --offline --locked -p singbox-compiler ios` 14 项通过 |
| 主机与回环 | Go 竞态三轮、设备操作保护 4 项与报告 9 项通过。Swift 合成配置、策略、加密交付、断开恢复、过期响应和 256 个 IPv4/IPv6 回包通过 |
| 商业检查 | `python3 -B scripts/ios/store/test_check.py` 6 项通过。以合成记录逐项撤去 65 个分阶段证据，并检查 12 个工作区、声明、候选标识反例，均按预期拒绝 |
| iOS 27.0 模拟器 | `python3 -Bu scripts/ios/store/simulator.py` 3 项通过。拒绝错误商品、Bundle ID、商品类型、已撤销和已升级标记。SKTestSession 本地创建交易，核对 Xcode 环境、有效权益、新建对象重读与退款后重新上锁。没有走实际购买确认框或 Apple 账户同步 |
| 界面 | 同一台临时 iPhone 17 Pro Max 模拟器检查简中、英文首屏和免费入口。英文操作验证开关从阻断切到代理，并验证重启后保留披露版本。人工复查四张截图。仅使用新建临时模拟器，结束后已清理 |
| 对照 | 547 个 Localizable 键和一个网络授权文案键成对匹配。仅代表资源键匹配，尚未逐屏验收深色、高对比度、动态字体、VoiceOver 和所有机型 |

## 阶段检查

第一次连续运行各阶段时发现审核报告与审批输入同名。复现只用了空模板，无真实审批资料。已将可选输入改为本地 `target/ios-store/approvals.json`，输出固定为 `stage-beta.json`、`stage-external.json`、`stage-review.json` 与 `stage-release.json`。回归检查先后使用空模板和独立的合成证据，重复执行审核与发布，核对原始输入未变。缺任一证据时只列缺项，拒绝推进。

测试交易与披露截图仅用于本地核对，最终截图覆盖中英文披露、英文空首页与规则推演。正式截图、内购审核画面与不可逆业务操作仍按[运行手册](store/README.md)逐项验收。

## 重复运行发现的问题

1. Go 的 TestM0StopAndRestart 原先用 TryLock 轮询读锁，测试代码自身可能占锁并让首个 Receive 返回 ErrBusy。追加回归三轮中两次超时。临时给旧测试增加早退观测，`go test -race -run '^TestM0StopAndRestart$' -count=100` 复现 12 次首读忙碌。改为在接收端拿到锁、为超时上下文订阅取消时发送信号。原来的一秒启动期限、第二读必须忙碌、停止必须取消首读、代次不可串包等断言保留。同样三项构建标签下 100 轮全过。仅改测试，不改变内核锁或生产超时。
2. 另一次 SKTestSession 创建交易后，紧接着的两次读取都没有解锁，导致退款提示断言也失败。模拟器日志无法确定是通知时序还是测试环境的其他原因。现对刚收到的有效购买允许最多 25 次、间隔 100 毫秒的补查，每次都读实际权益。仍无有效权益时不给予连接权限。普通前台检查和连接前检查没有额外等待。退款更新直接撤销后续连接权限，保留当前隧道和断开入口。

## 最终结果

`python3 -Bu scripts/ios/store/check.py build` 成功。iPhoneOS Release、iOS 模拟器 Debug 和两平台 Store 的 App、内嵌扩展、身份、API 与符号检查均通过。两份 Store 产物均含图标、隐私清单、声明和配对的 548 个本地化字段。最终 `simulator.py` 三项通过，模拟器报告和无签名构建的源码摘要一致。该次本地测试只能确认覆盖到的状态，不能证明所有购买时序均已解决。

阶段报告按当前空审批模板执行。内部 Beta 18 项、外部 Beta 21 项、提审 25 项、发布 29 项检查未满足，四个阶段均为 BLOCKED。重复执行提审和发布后结果相同。各阶段复用前置条件，数量不能相加，也不等于开发任务数。没有执行签名分发、线上审批、提交审核或上架。
