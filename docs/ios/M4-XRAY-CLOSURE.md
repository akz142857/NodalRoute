# M4 · Xray DNS、源码交付与候选检查

[开发方案](NodalRoute-iOS-Development-Plan.md) · [正式数据面与上一轮基线](M4-XRAY-MOBILE.md)

## 2026-12-28 最终候选

**未签名 iphoneos 四项重建一致，分发仍受阻。** 基线提交 `bde0c97075247aaa888708fb49c2d3c02baaed74`。当前工作区内容、工具链及锁文件共同确定产物。设备 SDK 的 Release 和 Store、模拟器的 Debug 和 Store 均完成编译和静态检查。Store 扩展在检查的隐私类别中只检出 mach_absolute_time，App 另有 fstat、NSUserDefaults。声明匹配还需要人工确认使用目的。

| 对象 | SHA-256 |
| --- | --- |
| 工作区快照 | `aad0597fca1465c6e39d1c02cfb4856482ab659b6c075d54dfe38bb1c2bbea63` |
| 内部包（364 项） | `b4bf687ff87aa1589d0a493ad2bee605cb00b0761e86cdd72c8aa3dbe1982597` |
| 用户源码包 | `2bcd77e4fdd4609ca1af37ea51b6ba8698963f8aa3b9dfa2b905c349717c682f` |
| Go 静态库 | `0977f2b6c87d1c9ab246f192cf02baea2c6469096f224db72d895a7155c03ee9` |
| Rust 静态库 | `f311098c398d6ff2883086f449c5fed03e036bea25b14b397d6acb66c64b2c87` |
| App | `558800130e69e1972e7a59156974bef7f9a1c4bf396bfb219d0c60373fbe8388` |
| Packet Tunnel Extension | `4367fd5ef1dec0229e35cdfe3a501b485f7c4214d153a4b818b52ead8f14cf45` |

用户源码包为 2,081,703 字节，包含 1,182 个清单项，记录 13 项上游文件差异。审核 29 个锁定的 Go 模块，其中 22 个参与编译，另审计 75 个 Rust 组件。两轮内部包摘要有变化时，四个未签名文件仍可相同。不要用单个二进制哈希代替整个候选的身份。

1,000 次主机故障恢复收回 2,000 份预期应答，P95 为 382 µs，最长 8.28 ms。60 秒离线浸泡发出并收到 181,816 个包。两项均使用主机内存通道，不代表真机系统接管、扩展内存预算或长时间稳定性。

### 性能对照

主机编译与模拟器任务停止后，使用此次候选绑定的五个测量工具，独立执行三组完整轮换。每种实现 36 个进程，各 9,000 对持续请求。P95 为合并原始样本的最近秩分位数。CPU 是每进程发完 250 对的 CPU 时间中位数。

| 实现 | 首对 P50（µs） | 持续 P50（µs） | 持续 P95（µs） | CPU（ms） |
| --- | ---: | ---: | ---: | ---: |
| sing-box | 1,222.04 | 122.17 | 279.29 | 31.73 |
| Xray 旧管道 | 1,012.96 | 131.71 | 260.63 | 38.22 |
| Xray 新路径 | 944.40 | 127.54 | 261.29 | 36.26 |

相对旧管道，持续 P50 降 3.2%，CPU 少 5.1%，P95 增 0.3%。相对 sing-box，持续 P50 高 4.4%，CPU 多 14.3%，P95 低 6.4%。新旧 Xray 的三组 P50 分别为 120.52 / 122.25、133.54 / 143.04、130.04 / 131.23 µs。对应 CPU 为 34.39 / 35.76、37.97 / 40.37、37.02 / 38.87 ms。该复测保存于 `dns-repeat.json`，按 `series` 保留执行次序和样本。

同时保留较低进程优先级下随构建执行的初测，每实现各 3,000 对。sing-box、旧管道、新路径的 P50 分别为 69.85、72.79、79.00 µs，P95 为 186.17、172.42、189.46 µs，CPU 为 22.42、24.03、25.38 ms。初测和独立复测的相对方向存在差异，主机负载波动明显。不能据此断言普遍加速，也不能推断 iPhone 上的耗电变化。固定应答离线路径另测各 4,000 对，sing-box 与 Xray 的 P50 为 6.67 和 5.46 µs。

### 模拟器与发布检查

iOS 27.0 临时模拟器 5/5 通过。覆盖双栈内存通道、内嵌 ZIP 读取和摘要核对、本地购买与退款、无效购买声明，以及隐私页、许可页和 Rule Lab 的 UI 流程。已查看帮助页截图，确认 MPL 说明、分享按钮和第三方声明可见。没有实际选择系统分享目标或将文件保存至“文件”。两个临时模拟器已删除。未操作 Ziy、真实 VPN 或切网。

候选指纹为 `db07fb3e209f1e07dcb343ae20d984be018a43b38b95b0a974a89af3922c95f0`。四阶段检查均返回 BLOCKED，内部测试、外部测试、提审和发布分别有 29、32、36 和 40 个未满足字段，存在跨阶段重复，不代表独立开发任务数。源码一致性、完整重建、性能样本和模拟器凭据检查已通过。未补造任何审批记录。当前主要缺口包括法律与主体确认、可用的支持及隐私网址、区域与出口审查、签名归档、真机验收、实际购买恢复、商店资料和阶段授权。

## 如何复核

在仓库根目录使用已有工具链和锁定依赖缓存。snapshot_mobile.py 固定输入，遇到并行编辑时保留快照摘要。最后一条命令默认逐项检查内部测试、外部测试、提审和公开发布。有阻断项时退出码为 1。

~~~sh
xcodegen generate --spec apps/ios/project.yml
python3 -Bu experiments/ios-kernel/snapshot_mobile.py
python3 -Bu experiments/ios-kernel/rebuild_mobile.py
python3 -B -m unittest discover -s scripts/ios/store -p 'test_*.py'
python3 -B -m unittest discover -s scripts/ios/m0 -p '*_test.py'
cargo test --offline --locked -p ios-bridge
cargo test --offline --locked -p singbox-compiler ios
python3 -B scripts/check-invariants.py --summary
python3 -B scripts/ios/store/simulator.py
python3 -B experiments/ios-kernel/release_check.py all
~~~

产物均在 `target/ios-xray-mobile/`。对外只提供 `Xray-MPL.zip`。内部包 `NodalRoute-Xray-source.zip` 含第一方源代码，仅用于本地复核。历史 `target/ios-store/` 中的 sing-box 许可记录和模拟器结果无法用于本候选。

模拟器检查使用全新临时 iPhone 模拟器，保留 Xcode 模拟器本地 ad hoc 身份以加载钥匙串权限，不使用 Apple 账号或开发证书。先核对候选与源码，运行后清理临时模拟器，保留本地测试报告。测试只读取合成夹具，StoreKit 使用本地商品。此项不负责授权系统 VPN、访问节点或验证真实交易。

独立内审机取得可信的内部包摘要后，可在隔离工作区解压，使用包内说明和同版本工具链执行下列命令。摘要必须来自独立的候选记录。不要执行未知来源压缩包中的构建脚本。

~~~sh
python3 -Bu experiments/ios-kernel/rebuild_mobile.py --kit "$KIT_PATH" --sha256 "$TRUSTED_SHA256"
~~~

## 持续 DNS

[新转发路径](../../experiments/ios-kernel/mobile_dns.go)只处理经路由判定走主代理的 VPN UDP/53。gVisor 连接端点限定客户端和目标。Xray 既有请求和响应任务直接消费或写入数据报，去掉两条中间管道和两个额外复制任务。保留协议认证、超时、会话取消、数据报边界和长度限制。拒绝超长请求，消费后释放响应缓冲区。其他 UDP、TCP、显式拒绝和直连规则继续走原路径。没有响应缓存，也没有系统 DNS 回退。

[测量程序](../../experiments/ios-kernel/Measure.swift)使用相同实现的回环 SS2022 AES-128 对端，每个进程启用独立服务和随机密钥，比较 sing-box、保留旧管道的 Xray 和当前 Xray。后两者共用栈、编译参数和代码，仅在临时 macOS 对照构建禁用新 DNS 分支。三种实现的六种次序各跑两遍。每进程先发一对冷请求，随后连续处理 250 对，预生成不同事务 ID 及对应 UDP 校验和，逐次校验 IPv4 与 IPv6 应答。延迟从提交一对查询至收到两份有效应答。CPU 为进程用户态与内核态之和，排除独立对端。计时前完成对端启动和夹具编译。对照超时会让本次测量失败，不补样本。保留绑定摘要的主机测量工具，可使用 `python3 -Bu experiments/ios-kernel/mobile.py --measure-only` 完整复测。原始数据见 `results.json` 的 `remoteDNS`。离线固定应答的 `benchmark` 单独统计。

## 重建与源码交付

- Go 两次构建共用相对路径替换、裁剪路径及确定性归档参数。重建在独立工作目录使用内部包的 file proxy、独立模块缓存和编译缓存。Rust 两次均从同一精简工作区、离线 registry 和锁文件构建，在 rustc 包装层映射临时路径。Swift 只映射源码路径，保留 SDK 模块查找路径。Xcode 的普通 build 会留下含临时对象路径的 N_OSO 调试记录。单独执行 strip -S 后，链接时调试记录的字符串长度仍会影响 LC_UUID。仅对未签名 Store 验证构建关闭调试信息，链接器前置 -S，打包再执行 xcrun strip -S，保留原始 LC_UUID，检查构建根目录没有进入产物，再进行导入、导出、隐私和完整文件摘要检查。直接比较打包后的可执行文件，不在比较器里屏蔽任何字节。
- [重建脚本](../../experiments/ios-kernel/rebuild_mobile.py)比较 iphoneos 的 Go 静态库、Rust 静态库、App 和 Packet Tunnel Extension。任一不符均以失败退出，差异文件留在 `rebuild-diff/` 用于定位。结论范围限本机同工具链的未签名文件。不改变正式 Archive 的 dSYM 设置。资源编译、带符号 Archive、签名、商店重打包和跨工具链一致性另行验收。
- [源码包生成器](../../experiments/ios-kernel/mpl.py)以固定上游归档为输入，提供裁剪和修改后的 Xray 源码、原许可证、变更清单、差异文件及说明。按两个 SDK 的编译文件清单逐项比对内部审核包和用户包。Store 的「设置 → 帮助与许可 → 分享 Xray 源码」可调用系统分享面板保存至“文件”，无需购买。源码包和摘要说明均随包提供。
- 法务需按 [MPL 2.0 第 3 节](https://www.mozilla.org/en-US/MPL/2.0/#responsibilities)复核覆盖文件、修改、声明、使用与再分发权利，并检查其他依赖、商标与 [Apple 审核指南](https://developer.apple.com/app-store/review/guidelines/)。内置源码和工程检查不构成法务或 Apple 审批。

## 发布门槛

[本地检查](../../experiments/ios-kernel/release_check.py)回读两个未签名 Store 压缩包的所有文件，核对产品目录摘要、二进制、静态库、隐私原因、声明、源码包与内部清单。检查当前提交和源码快照，复核协议矩阵、恢复、浸泡及独立重建。候选指纹包含提交、源码摘要、双 SDK 产品、内部包及用户包摘要。未通过时查看各 `stage-*.json`。

将 [空白模板](store/approvals.json)复制到产物目录的 `approvals.json`，审批记录仅填已核实的内部编号。使用 `candidate.json` 中的指纹，分发路径为 `mpl`。核对组织、地区、有效日期、两个源码包摘要、Xray 精确模块版本、源码获取和使用权、组合分发、第三方依赖、商标和 Apple 条款。旧 GPL 或额外授权记录不能替代这些证据。另需与版本关联的真机和模拟器验收、商店资料、付费及恢复、签名包与各阶段批准。全部录入后最多得到 `CHECKLIST_ONLY`，工具没有上传或发布功能。


## 异常样本和复核边界

开发过程中有三次未通过的回环检查。一次是旧的 SS2022 AES-256 探针，单独复查 30 轮通过。另一次是旧逐查询解析器的生命周期测试，独立复查 50 轮通过。还有一次是双管道对照进程在接收时超时。这三次都计为失败，未加入成功轮的时延分布。保留原超时和断言，将正式数据面、旧探针、旧 DNS 和故意认证失败的用例分组，分别启用新回环服务。未证实超时的共同根因。仍需独立设备做长连接和弱网验证。

另做了负向交付测试。对用户包替换许可证或补丁、加入第一方文件，再生成包内清单，交叉校验均拒绝。用合成文件替换 Store 包后，回读检查拒绝该候选。构建脚本发生变动时，旧内审包的重建流程也按预期拒绝混用新脚本。


## 本地回归范围

本轮使用 Apple M4、macOS 27.4、Xcode 27.2（27B52）、Go 1.27.5、Rust 1.95.0，目标为 arm64，最低 iOS 17。移动代码位于包含未提交工作的 Monorepo。第一轮检查期间有其他任务提交桌面改动，因此后续按新的 HEAD 与工作区摘要重新固定输入。不能只凭 Git 提交还原这一候选。

- 发布及来源测试 15 项、M0 脚本测试 13 项、ios-bridge 测试 1 项、singbox-compiler 的 iOS 测试 14 项通过。当前工作区模型脚本报告 306 项查询符合预期，其中 154 项 SAT、152 项 UNSAT。模型只验证脚本中定义的性质。
- 移动数据面 17 组测试覆盖 SS、SS2022、Trojan、VLESS、WebSocket、Vision 与 REALITY 组合。每组以虚拟 IPv4 和 IPv6 客户端测试 TCP、UDP、连续 DNS，另有 Go 竞态检测、错误认证、退出与生命周期验证。回环证书和对端均为本地夹具。
- 先前一次高负载下的无签名模拟器检查有 4 项通过，UI 未找到演示入口。随后终止该临时模拟器。检查该构建时发现模拟器程序没有钥匙串权限段。改回仅用于模拟器的本地 ad hoc 身份，并将分享入口的验证放在演示入口之前。不能据此把失败完全归因于单个变量。
