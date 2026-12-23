# Service Routing P0 开发验收

普通代理单节点出口的发布范围见 [1.2.12](releases/1.2.12.md)。以下是发布前的历史验收记录。

**当时结论　P0 单节点主流程已完成开发与代码评审。服务路由与 TUN、Kill Switch 共存默认关闭。验证构建通过本地编译、授权范围与回环转发验证，真实 TUN 与 PF 联动尚未实机验收，暂不发布。**

2026-12-22 · macOS · 本机应用内置 sing-box 1.14.9 · 基线 `f8337f4` · 分支 `codex/service-routing-p0`。对照[设计与验收矩阵](SERVICE-ROUTING.md#10-验收与发布)。Agy 实现了编译、编排、IPC 和界面的首版，并编写回归用例。Codex 复核实现、修复问题并独立执行以下检查。

## 默认构建与开放条件

- 未配置服务策略时，沿用原有 TUN 和 Kill Switch 流程。已有服务策略时，默认构建在管理员授权前拒绝启用 TUN 或全机保护。若保护已启用或状态不明，只允许预览服务变更，不自动解除保护。
- 已核对桌面端与编排层的 Cargo 特性。默认依赖树均未启用 `service-tun-preview`，显式指定后两层才同时启用。以下 4 项默认构建回归测试全部通过。

```sh
cargo test --locked --offline -p orchestrator --lib -- \
  service_routing_tun_tests::default_build_rejects_tun_start_when_service_routes_active \
  service_routing_acceptance::service_routing_prevents_tun_and_every_pf_scope_before_authorization \
  service_routing_acceptance::service_routing_preview_cannot_outlive_protection_change \
  service_routing_acceptance::service_routing_startup_leaves_unverified_tun_and_proxy_ledger_alone
```

暂缓搭建本机 macOS 虚拟机，不在当前宿主机切换网络或保护。开放共存前仍须在隔离 Mac 上完成以下验收并记录证据。

- [ ] 实际加载 TUN 与 PF，核对系统代理交接、授权取消、允许范围、越界拒绝与恢复。
- [ ] 在物理接口抓包，对照目标服务和其他流量，检查 DNS、IPv4、IPv6 与 QUIC 是否存在未授权出口。
- [ ] 覆盖内核崩溃、应用重启、睡眠唤醒、切网和外部改写 PF 规则，确认无法核验时保留保护并提示用户。

## PR #31 复核 · 默认关闭时的启动兼容性

在 `6a4d09f` 上复现两个问题，修复后在默认构建和显式预览构建中执行回归。

| 场景 | 修复后核验结果 |
|---|---|
| 普通订阅使用 `__nr_svc_legacy` | 重启可恢复原 TUN 控制器、出口保护和系统代理。保留原代理恢复记录。仅完整的编译器别名及服务拒绝兜底规则触发残留策略检查。编译新策略仍检查保留前缀冲突 |
| `service-routes.json` 损坏、悬空链接、符号链接、硬链接或目录 | 应用能打开，策略进入待恢复状态，禁止新启动和新授权。macOS 不跟随链接。刷新中断时从原备份原子恢复，链接目标不变 |
| 策略待恢复且普通 TUN 仍在运行 | 仅在没有绑定、待处理操作或服务计划，进程和接口明确，控制器、混合端口及出口保护计划核验通过时恢复。已有保护仍受原 PF 策略和节点范围约束。PID 不匹配时拒绝，缺少策略时不走旧版单节点接管路径 |
| 发现服务残留或无法核验待恢复会话 | 不接管、不自动停止，不改系统代理或恢复记录。消费一次性启动及升级请求，防止以后重放 |

自动化用例使用临时目录、回环控制器和模拟系统代理。另用本机 sing-box 在临时目录复测普通标签、旧前缀、损坏 JSON、悬空链接四种重启场景。四次均恢复原代理，后两次保留待恢复提示。该复测使用回环监听替代虚拟网卡，模拟 launchd 与保护状态。两种构建另行通过真实 PF 标记只读检查。未切换宿主机 TUN、PF 或系统代理。

- 默认工作区 457 项通过、53 项默认忽略。预览构建编排层复测 217 项通过、32 项默认忽略。两组有重叠。两组 Clippy 和桌面预览构建检查通过。macOS 发布脚本的特性组合未启用 `service-tun-preview`。
- 预览构建首轮有一项既有迁移测试失败，单项和全套复测通过。该测试检查整个响应中是否含 `abc`。临时重复 1,500 次，8 个随机 UUID 含该片段，其余字段均未命中测试中的敏感样本。首轮未记录具体命中字段，未改动迁移代码或断言。
- 上一轮记录的 `check_tun_controls` 间距问题已在 `6a4d09f` 修正测试的滚动位置并复测。本轮未改动前端。

```sh
cargo test --locked --offline -p singbox-compiler --lib -- service_plan_detection
cargo test --locked --offline -p orchestrator --lib -- legacy_prefix_resumes damaged_service_store unsafe_service_store orphan_service_tun service_routing_refresh_crash
```

## 本机在线抽测 · 正式版 1.2.11

2026-12-22，macOS 27.4。保留现有全局 TUN、单节点 Kill Switch 和系统代理。当前内核没有服务专用出站。以下结果仅覆盖已有会话的 IPv4 流量，**不计入 Service Routing 共存构建的实机验收**。

| 检查 | 结果 |
|---|---|
| TUN 与 PF | 两轮开始与结束时 PF 均已启用，实际锚点规则与会话记录一致。两条 TUN 规则、一条节点规则、一条阻断规则，PF 状态表为空。保护心跳与运行记录一致 |
| 正常路径 | 停用测试请求的应用层代理后，HTTPS 连接的源地址为 TUN 地址。经本地 HTTP 代理对照，两者均返回 200 且 TLS 校验成功。指定解析器的 UDP 和 TCP DNS 查询均为 NOERROR |
| 接口对照 | 第二轮按目标地址与端口过滤，`utun9` 到测试目标的 TCP 443 或 UDP 53 共 17 条记录。`en0` 到同一目标和端口组合为 0 条，到授权节点地址为 1,777 条，含后台流量 |
| 物理网卡阻断 | 普通用户将套接字绑定 `en0`，向文档保留地址 `198.51.100.77` 测试 UDP 53、UDP 443 和 TCP 443。该接口上对应过滤器为 0 条。PF 阻断计数在各窗口均增长，含后台流量，无法逐包归因 |
| PR 保护检查 | 在临时配置中分别跑默认与 `service-tun-preview` 构建的 `service_routing_live_pf_marker_blocks_preview_and_forged_submit`。两者读取真实 PF 标记后均未发放提交令牌，拒绝伪造提交，未写入策略 |

采样未保存报文。两轮采样进程未按预期退出，经核实身份后强制结束，已确认无残留采样进程和临时目录。首轮没有完整计数，表中使用第二轮逐行统计，缺少抓包程序正常退出时的丢包统计。0 条只表示采样中没有观察到匹配流量。UDP 443 探针未执行 QUIC 握手。当前没有 IPv6 出口，未测崩溃、断网、切网、重启或解除保护后的恢复。

验收前后 TUN 进程和运行次数、系统代理开关与端口保持一致。PF 会话和规则、应用设置、订阅索引、恢复记录、TUN 配置和 launchd 配置摘要均未变化。

## macOS 共存验证构建

适用于显式启用 `service-tun-preview` 的 macOS 开发构建。Agy 实现受管 TUN 编译、运行期状态、重连约束与模拟控制器。Codex 复核并补充节点复用、保护授权、特权操作前检查、恢复限制、交互及独立测试。验证构建仅供隔离验收，当前机器仍运行原应用。

先在「出口保护」保存服务策略，再开启受管 TUN。选择全局模式，按原入口预览断线保护。确认框显示核对过的服务数。已有 TUN 或保护会话期间只允许预览服务修改。若当前配置超出范围，保留现有会话和策略，不自动授权新节点、不切换模式、不主动解锁。

| 已保存策略 | 受管 TUN | 固定节点锁定 | 代理范围 | 区域锁定 |
|---|---|---|---|---|
| 仅阻止服务 | 可冷启动 | 沿用原检查 | 沿用原检查 | 沿用原地区实测要求 |
| 固定到当前全局节点 A | 可冷启动 | 仅可复用 A | A 须属于授权成员 | 拒绝 |
| 全局 A，服务指向同一授权集合中的 B | 可冷启动 | 拒绝 | 可复用 B | 拒绝 |
| 独立订阅的 B 未包含在基础范围内 | 通过编译与内核校验后可用 | 拒绝 | 拒绝 | 拒绝 |

多项服务取交集。服务节点与基础节点须除标签外配置完全相同且唯一，包括凭据、协议和传输参数。固定公网 IP、端口、传输、非中转、无歧义和基础全局组成员资格继续由原保护逻辑核验。不同账号共用同一 IP 不能通过。新增的服务专用标签没有防火墙授权资格。跨订阅引用不等于自动把整个订阅加入允许范围。

### 深度评审和修复

1. **防止扩权。** [编译器](../crates/singbox-compiler/src/service_routing.rs)只对受管 TUN 复用完整匹配的节点。保持原有相同物理入口的歧义检查。先由原逻辑计算授权成员及 PF 规则，[服务检查](../crates/orchestrator/src/protection_service.rs)只核验子集，没有添加成员的权限。区域监测无法证明各服务独立出口的地区，固定出口与区域锁定暂不共存。
2. **防止过期确认。** 暂存配置经过结构和路由核验、内核检查、摘要复核。特权启动与 PF 操作共享锁，检查保护标记、已有进程、plist、内核及配置摘要。启用保护前重新计算确认凭据，校验服务版本、进程、控制器、模式和运行文件。特权助手在管理员确认后、启用 PF 前比较实际固定的配置摘要。授权后核验失败保留保护并报告待核实。文件检查不能排除同用户恶意进程在检查与加载间换写文件。
3. **避免误接管。** 仅凭可写的运行文件和控制器返回同名节点，无法证明旧进程加载了相同规则。应用重开时遇到服务策略与残留会话，暂停自动接管。当前进程内核验替代 TUN 仍需 PF 证明、当前配置摘要和服务成员检查。无法核实则保持保护，禁止自动切到普通内核。
4. **保护交互。** 模式切换、手动选择和自动选择沿用原保护检查，服务变更在 TUN 下只读。控制器缺少预期出站时不能显示已应用。没有放宽全局模式锁、DNS 防漂移、局域网或 Tailscale 例外。

### 本轮验证与未通过项

- 默认工作区 450 项通过，0 项失败，53 项默认忽略。共存构建编排层 211 项通过，0 项失败，32 项默认忽略。两组有重叠，不能相加。另行通过共存构建中默认忽略的回环控制器、真实内核交接、PF 标记、凭据隔离及普通内核回环转发用例。工作区编译检查及四个相关包在两种构建下的 Clippy（`-D warnings`）通过。首次并发运行中端口计时断言得到 10.25 秒，预期 10 秒。未修改该断言，单独复测及限制并发后的回归通过。
- [真实内核隔离用例](../crates/orchestrator/src/tun_session_tests.rs)对原始 TUN 候选运行内核预检，再为非特权子进程替换虚拟网卡为本地监听、替换上游与 DNS 为回环测试设施。通过 mixed 入口建立 CONNECT，Claude 到 B、OpenAI 到 A，两条连接均完成双向字节传输。模拟 launchd 身份只用于只读授权预览。代理范围允许 A、B，严格锁 A 拒绝 B，全局改选 B 后严格锁 B 只允许一个节点。配置换写和策略版本变化拒绝。没有把业务流量发给公网服务。
- [模拟控制器](../crates/orchestrator/src/service_routing_tun_tests.rs)覆盖冷启动、凭据隔离、只读变更、模式切换、关闭旧连接、无证明恢复和缺失出站。PF 规则测试覆盖原生解析、授权前后规则不变及配置摘要漂移。特权脚本只测试纯文件比较和语法，未调用实际安装、启停或解锁操作。
- 桌面构建与前端 60 项测试通过。Chromium 模拟 IPC 的共存确认、取消、越界提示、服务编辑及原出口保护三个场景通过。旧 `check_tun_controls` 在 1080×890 的底部间距断言失败，改动前后同为 −34.59 px，预期 24 px。未改动该布局或断言，后续步骤未执行。
- **发布仍被阻止。** 未在隔离 Mac 上真实装载 PF 和 TUN，未验证物理接口无越权包、授权取消、真实系统代理交接、内核崩溃、睡眠唤醒、切网、IPv6、QUIC 及外部 PF 改写。Windows 不在本次共存范围。通过以上门槛前，不把此特性加入默认构建。验收前后宿主机 PF 标记均在，PF 会话和策略文件、应用设置、订阅索引及 TUN 运行配置的内容摘要分别一致。

### 共存复现

在仓库根目录使用临时目录和本机内核执行。最后一项只读取宿主机已存在的保护标记，缺少标记时跳过。其他用例不需要修改宿主机保护。

```sh
cargo check --locked --offline -p nodalroute-desktop --features service-tun-preview
cargo test --locked --offline -p orchestrator --features service-tun-preview --lib -- --test-threads=3
cargo test --locked --offline -p orchestrator --features service-tun-preview --lib service_routing_tun_tests -- --ignored
export NODAL_ROUTE_TEST_SING_BOX=/Applications/NodalRoute.app/Contents/MacOS/sing-box
cargo test --locked --offline -p orchestrator --features service-tun-preview --lib service_tun_real_core_handoff -- --ignored
cargo test --locked --offline -p orchestrator --features service-tun-preview --lib service_routing_live_pf_marker -- --ignored
```

## 前一轮普通代理及默认互斥验收

Rust 工作区回归共 443 项通过、0 项失败、53 项默认忽略。其中 3 项另行显式运行并通过，分别覆盖真实 PF 标记、真实内核凭据隔离和真实内核回环转发。其余 50 项未运行。工作区编译检查、三个相关包的 Clippy（`-D warnings`）、桌面生产构建、前端 60 项测试和 Chromium 两项定向场景均通过。

### 可以试用的范围

在「出口保护」的服务行选择出口，按订阅区分同名节点，查看域名范围和变更影响。普通内核停止时可保存意图，运行时须确认重载。重载会中断其他连接，客户端在空窗期间是否自行直连取决于客户端。可选「阻止该服务」或恢复「沿用原分流」。直连期间固定服务暂停。只控制进入该内核且主机名可识别的流量。P0 不包含双跳。

| 组合 | 实现与验收结论 |
|---|---|
| macOS 普通内核 | 真实子进程、临时目录、回环监听和控制器验证通过。未切换当前机器的系统代理，未证明任意应用会使用代理 |
| TUN 已开启、启动中、残留或状态不明 | 只预览。模拟状态下无提交令牌，旧令牌与恢复请求均被拒绝。原快照和策略文件不变 |
| macOS Kill Switch | 真实主机有 PF 保护标记。使用隔离实例读取标记并确认拒绝提交，未加载、重写或解除 PF 规则。标记存在不能证明实际包过滤效果 |
| 已配置服务策略后申请 TUN 或全机保护 | 重开临时配置，分别调用 TUN 普通与确认入口、固定节点、区域及代理范围的预览与授权入口。全部返回 `protection_conflict`，不进入提权执行。原策略字节、模式和快照不变 |
| 恢复时检测到两种策略重叠 | 模拟只有网卡、只有进程、只有保护标记三种情况。暂停自动接管，未启动第二个内核或建立系统代理租约 |
| Windows、非内置内核 | 未做真实平台验收，不据此声明支持。自定义内核能力尚未形成经过验证的版本清单 |

宿主机验收前后，PF 标记均存在。设置文件、订阅索引和 TUN 运行配置的内容摘要分别一致。未操作在线应用的控制器。测试中的主机名用于本地 CONNECT，测试代理在回环接收请求，不向对应公网服务转发。

### 发现与修复

- **切模式和旧连接。** 单独发送模式切换请求后，旧 CONNECT 仍能传输字节。真实内核测试随后调用关闭连接并由上游确认断开。应用在切直连后检查残留并在无法确认时给出提示。新连接由预先安装的模式规则处理。
- **拒绝与私网。** 服务规则不能抢在显式拒绝之前。保留简单拒绝条件，遇到无法证明安全的后置拒绝就停止编译。保留全局模式下的解析并拒绝服务域名命中私网的交集。实际测试用本地 hosts 把私网样本指向回环，监测普通、专用和直连三个方向。
- **凭据与依赖。** 只在受限运行文件中组装借用出站。核对普通归档、LKG、目录、预览、诊断与批准记录没有测试密码。改名时在内存中比较除标签外的完整节点。存在未核验的证书固定、外部证书文件、跳过证书验证、链式依赖或不兼容覆写时保守拒绝，禁止拆链或降级。
- **保存与恢复。** 订阅原文和引用更新共用刷新恢复记录。两个并发预览只能成功提交一次。测试中断写入后连续两次重开，源文件和批准版本均恢复。内核替换时检查实际暂存字节、控制器模式及目标出站，区分旧实例仍在与新实例已运行但保存失败。未核实的恢复记录阻止自动启动。
- **界面。** 保护期间只显示预览动作。节点搜索支持分页，失效搜索结果不能直接提交。概览和托盘提示服务例外与直连影响。连接观测排除无法确认进程身份及已知本机探测的记录，不能将未观测到连接解读为直连。此处仍依赖内核提供的进程信息。
- **宿主机相关回归。** 测试中的固定端口与在线内核冲突，改用动态回环端口。原有集成测试先断言端口占用，在有 PF 保护时实际更早被保护拦下。受保护环境现检查释放端口前后都拒绝启动、未写候选文件且保护标记仍在。该用例后续的模拟转发、CJK 选择和看门狗分支仍需在无保护的隔离主机上执行。

### 验收证据与缺口

| 用例 | 已验证 | 尚未覆盖 |
|---|---|---|
| T01、T02、T18 | 空绑定产物一致。真实内核同名节点分离、全局 A1 切 A2、Claude 保持 B、OpenAI 跟随。独立编排用例验证确认重载、重启、解除和运行文件回读 | 旧版安装升级、全协议与全部暂存组合，真实订阅兼容率 |
| T03、T04、T12、T13 | 规则、直连、全局、恢复规则，另一服务的临时放行别名，大小写、末尾点、伪后缀、后置拒绝、私网解析，以及 B 停止监听时无回退 | 真实认证/证书故障、IPv6、QUIC、Fake-IP、Wi-Fi 自动化和无法识别主机名的流量 |
| T05、T06、T11、T14、T15 | 并发提交、损坏存储、待完成记录、引用改名/移除/认证变化、覆写、归档与回滚时来源漂移 | 任意阶段强杀、磁盘写满、真实远程刷新并发、跨版本降级与备份恢复全流程 |
| T07、T10、T16 | Tauri 主窗口权限与脱敏，Chromium 模拟 IPC 在 880×600 验证同名搜索、只读取消、停机保存和既有保护交互。拒绝共享入口 | 原生 WebView、真实应用流量归属、跨页面深链、屏幕阅读器、输入法与全部语言/主题 |
| T08、T17 | 上表双向拒绝及只读宿主机检查 | 真实 PF 放行集合与物理接口抓包、TUN 正向共存、休眠唤醒、断网恢复、取消授权与 Windows |
| T09 | P1 范围 | 未实施 |

尚未完成性能基线、资源预算和真实用户兼容率统计。不要用模拟连接数推算生产可用率。

### 复现

在仓库根目录执行。真实内核测试需要本机受信任的可执行文件和回环套接字。带 `live_pf_marker` 的用例仅在已有保护标记的 macOS 主机上按需运行。无需为测试改变主机保护状态。

```sh
cargo check --locked --offline --workspace
cargo clippy --locked --offline -p singbox-compiler -p orchestrator -p nodalroute-desktop --all-targets --no-deps -- -D warnings
cargo test --locked --offline --workspace --no-fail-fast
export NODAL_ROUTE_TEST_SING_BOX=/Applications/NodalRoute.app/Contents/MacOS/sing-box
cargo test --locked --offline -p orchestrator --lib service_routing_real_kernel -- --ignored
cargo test --locked --offline -p orchestrator --lib service_routing_live_pf_marker -- --ignored
cargo test --locked --offline -p orchestrator --test service_routing_loopback -- --ignored --nocapture
pnpm --dir apps/desktop test
pnpm --dir apps/desktop build
```

桌面场景使用 [desktop-smoke.py](../scripts/desktop-smoke.py) 的 `check_service_routing` 与 `check_exit_guard`，通过本地 Chromium 和模拟 IPC 定向运行。真实流量证据见[回环用例](../crates/orchestrator/tests/service_routing_loopback.rs)和[编排验收用例](../crates/orchestrator/src/service_routing_acceptance.rs)。
