# A1–A6 代码审查与修复记录

2026-12-17 · macOS Apple Silicon · 分支 `codex/service-exit-evidence` · 首轮基线 `7ab994f` · #11 合并基线 `2bb3702` · 1.1.0 基线 `38c4c14`

本次审查覆盖[开发方案](CLAUDE-CAGE-DEVELOPMENT-PLAN.md)的两个工作包，包括尚未提交的新文件。表中的修复前行为指分支上首轮实现，历史验收记录见 [A1–A3](SERVICE-EXIT-VALIDATION.md) 和 [A4–A6](CHAIN-APPLICATION-VALIDATION.md)。

## d24b6b3 后的真实环境验收

2026-12-17，macOS arm64。使用独立临时数据目录、1.1.0 双平台更新包和 sing-box 1.14.9。核对了官方 darwin-arm64 压缩包 SHA-256，并确认执行文件与包内二进制一致。保留原有系统代理、TUN、Wi-Fi 与睡眠状态。

| 场景 | 证据 |
| --- | --- |
| 补齐此前 33 项 | 第一轮 Rust **290/290**，含原有 288 项和 B4 离线 2 项。此前未跑的 23 项默认忽略和 10 项过滤用例均执行，包含真实内核、TLS/QUIC、回环测试、系统网络诊断、只读 Tailscale 共存和模拟 TUN 会话。 |
| 链路和恢复 | [真实链路用例](../crates/orchestrator/src/chain/tests.rs)另行重复 **30/30**，覆盖共享拒绝、切换、失败补偿和用户手选优先。控制器丢响应、重启不重放在工作区另有覆盖。[四协议回环](../scripts/protocol-loopback.py)的 VLESS、Trojan、Hysteria2、AnyTLS 请求均到达对应接收端，错误密钥、证书、凭据及不可达 UDP 对照通过。 |
| 公网服务出口 | 临时复制同一版本 net-probe，仅加入调用私有 `ServiceTrace::probe` 的测试入口。通过机器原有本地 HTTP 代理，禁用重定向，分别向 claude.ai、chatgpt.com 请求公开 Trace，三轮共 **6/6** 返回有效地址和地区。只记录是否有效，无登录、无完整 IP 记录。本项不验证账号权限、其他 API 主机或指定落地。 |
| 原生 Tauri 窗口 | 普通构建可以启动，系统辅助功能未返回 WebView 控件。改用临时 QA 构建，独立应用标识，在真实 macOS WebView 内由脚本选择控件，调用真实 IPC，无模拟后端。手工鼠标、键盘操作和视觉效果未验收。另有 Chromium、WebKit 两套模拟 IPC 回归。 |
| 真实接管边界 | 按用户要求不切换系统代理、不启停全机 TUN，不操作实体 Wi-Fi 或睡眠。未验证真实接管恢复、物理切网或唤醒。未使用 Windows 实机。Windows 的更新包验签与原生安装分开统计，[Windows TUN](../crates/tun-provider/src/lib.rs) 当前明确不可用。 |

### 窗口遮挡导致链路选择丢失

1. 独立订阅配置包含 AI 组、Base、Exit、Relay。关闭自动启动、自动更新和自动评估。在「偏好设置 → 链式代理」选择 Relay → Exit、目标 AI，取消后通过 `chain_preview` 确认规则为空。重新保存，确认只写入一条规则且内核未启动。
2. 返回应用进入「网络检测 → 核心 AI 评估」。修复前原生 WebKit 报告 `document.hidden=true` 时不挂载编辑器。另在 Chromium 选择三个值后模拟遮挡和恢复，两个节点变为空值，目标组消失。原生测试驱动初次未区分托盘窗口和主窗口，另有等待退出超时。限定主窗口并采用异步退出后，单独定位到可见性问题。
3. [页面状态](../apps/desktop/src/App.tsx)区分当前页面与窗口可见性。[网络检测面板](../apps/desktop/src/components/NetworkProbePanel.tsx)按页面和订阅决定编辑器生命周期，后台检测仍按可见性暂停。切走页面或更换订阅时继续隔离上下文。
4. 修复后，原生 WebView 在相同隐藏状态下可从第二入口查看规则、点击「检查规则」并回读 Exit。退出后用同一临时目录重启，确认 Relay → Exit 仍存在且内核未启动。[浏览器回归](../scripts/desktop-smoke.py)验证遮挡前后三个选择一致，未产生链路写入。

### 修复后全量回归

- Rust 工作区 **291 通过，0 失败，0 忽略，0 过滤**。对照此前日志中的 23 个忽略用例名和离线命令中的 10 个过滤名，均出现在本轮执行记录中。291 项包含 A 阶段的 288 项、B4 的 2 项离线测试和 1 项真实演练。演练内的重复轮次不累加到用例数。
- [B4 真实故障演练](B4-VALIDATION.md#真实内核演练)修复后另行重复三批共 **270 轮**，正确保护、移除保护、错误 DNS 各 90 轮。全量命令再运行一批 90 轮，单独计入工作区用例。
- 前端 Node **19/19**（另有 7 项未纳入本提交的 B5 实验测试通过），TypeScript、Vite、全目标严格 Clippy、macOS arm64 嵌入前端调试构建、CLI 构建、清理脚本 **4/4**、两份 macOS 脚本语法、1.1.0 版本一致性及 Z3 **146/146** 通过。Chromium、WebKit 均通过新增遮挡用例及原有全套交互。B5 离线任务页没有进行真人试用。

- 双平台更新包验签、一次性密钥签名及篡改拒绝测试均通过。四协议复跑有 4 个接收端成功请求，负对照均被阻止。结束时复核 HTTP、HTTPS 和 SOCKS 开关与端口、默认接口均与测试前相同，测试桌面和 sing-box 进程均已退出。

在仓库根目录使用空的临时 `NODAL_ROUTE_HOME`，`NODAL_ROUTE_TEST_SING_BOX` 指向可信本机内核，`NODALROUTE_UPDATE_DIR` 指向含 macOS 和 Windows 清单及签名产物的 1.1.0 目录。不要覆盖内置公钥。依赖已缓存时可按下列命令复跑。Cargo 离线选项不阻止测试创建回环连接。原生窗口驱动和公网 Trace 检测是独立临时验收，未加入默认测试。

```sh
cargo test --locked --offline --workspace --no-fail-fast -- --include-ignored --test-threads=1
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
node --test apps/desktop/tests/*.test.mjs
pnpm --dir apps/desktop build
cargo build --locked --offline -p nodalroute-desktop --features tauri/custom-protocol
cargo build --locked --offline -p cli
python3 -B scripts/protocol-loopback.py
python3 -B scripts/desktop-smoke.py
BROWSER=webkit python3 -B scripts/desktop-smoke.py
python3 -B scripts/check-invariants.py
python3 -B scripts/test_clean_build.py
CARGO_NET_OFFLINE=true python3 -B scripts/update-smoke.py
```

以下保留合并时的离线记录。

## 1.1.0 合并后回归

当前分支从 `2bb3702` 快进到 `origin/main` 的 `38c4c14`，合入 4 个版本文件和 2 份发布说明，无冲突。更新本记录前核对了合并前后的 68 个未提交路径，文件摘要和删除状态均一致。本轮在合并后的工作区直接运行，包含 A1–A6 的未提交改动。

| 检查范围 | 结果 |
| --- | --- |
| Rust 工作区 | 共 288 项，去重后 **255 通过，0 失败，33 未执行**。沿用下方离线命令，首轮 250 项，另跑 3 个调试微基准和 2 个更新验签用例。 |
| 前端和桌面 | Node **19/19**，TypeScript、Vite、嵌入前端的 macOS arm64 调试构建、工作区测试编译、全目标严格 Clippy 和差异检查通过。用模拟 Hooks 和 IPC 复测了链路编辑器的地址隐藏、取消与确认。 |
| 模型与脚本 | Z3 单步检查 **146/146**，含 73 个可满足见证及 73 个不可满足条件。清理脚本测试 **4/4**，版本一致性和发布脚本语法检查通过。 |
| 1.1.0 更新 | 将 `NODALROUTE_UPDATE_DIR` 指向主干同一提交的双平台签名产物。两份校验清单、macOS 通用包架构和提交号、Windows 安装包与 CI 的摘要比对均通过。当前工作区的更新器通过双平台验签及篡改拒绝测试。 |

按此前的环境限制，未执行需要真实内核、回环监听、网络请求、系统网络诊断或外部 Tailscale 的用例，未启动 GUI、浏览器或代理，也未进行实机升级。主干的 [macOS CI](https://github.com/akz142857/NodalRoute/actions/runs/50005040774) 和 [Windows 构建](https://github.com/akz142857/NodalRoute/actions/runs/50005040617) 均通过，仅覆盖 `38c4c14`。以下保留此前各轮记录。

## 合并后第二轮复审

本轮以 `2bb3702` 和工作区 A1–A6 的全部改动为基线，包括新增文件。对照主干 #11 检查了启动和退出、Wi-Fi 场景、系统代理恢复、TUN 与 Tailscale 共存、逐站点路径、VLESS 导入，以及服务证据、详情缓存、守护、订阅隔离、链路事务和两个编辑入口。

| 风险 | 复现条件及影响 | 修复与证据 |
| --- | --- | --- |
| P1 · A5 自动恢复 | 启动时存在待确认记录。尽管启动恢复已经暂停，后到的 Wi-Fi 事件仍可能启动另一订阅、切换模式或开启代理。 | [编排层](../crates/orchestrator/src/lib.rs)在操作锁内逐项检查，保留关闭代理的能力。[双订阅测试](../crates/orchestrator/src/tun_session_tests.rs)覆盖有效记录、损坏记录和解除阻塞后的新事件，代理后端使用内存替身。 |
| P1 · A4–A5 备份 | 新增的恢复接管开关跟随备份进入本机，其他设备的设置可能让本机在下次启动时接管代理或 TUN。 | [备份恢复](../crates/orchestrator/src/backup.rs)保留本机选择，导入设置不能代替用户授权。测试覆盖首次导入、重启、旧备份和通过备份重新开启自动启动。 |
| P1 · A5 复测 | 目标或对照被设为内网解析时，链式代理仍会尝试复测。网络改变后旧复测也可能继续执行。 | [事务](../crates/orchestrator/src/chain.rs)复用主干的域名检查，核对当前端口和出口保护，路由改变时取消等待，补偿前比较完整恢复记录。[测试](../crates/orchestrator/src/chain/tests.rs)覆盖当前设置中的目标、运行配置中的对照和错误端口。 |
| P1 · A3 迟到的详情 | 评估失败清空缓存后，同一地址恢复，旧请求能通过输入比较。出口 A → B → A 也有相同风险。 | [详情缓存](../crates/orchestrator/src/service_detail.rs)在发布评估时撤销不再匹配的条目，完成时核对原条目身份。清空缓存用例修复前断言失败，修复后通过。另测同址复用、满容量和强制刷新。 |
| P2 · A1–A2 地区与地址 | 服务探测可接受部分 HTTP 内容，未知地区码可能被当成受支持地区。旧 IPC 的错误地址能更新提醒基准。 | [服务探测](../crates/net-probe/src/ai.rs)与[概览路径](../crates/orchestrator/src/link_monitor/target.rs)共用完整响应和地区码校验。拒绝 206、Content-Range 和挑战页作为地区证据。无有效地区码时仍保留可信 IP。[前端](../apps/desktop/tests/serviceExit.test.mjs)覆盖错误地址和双地址族基准。 |
| P2 · A2、A6 地址隐藏 | 导入的节点标签含 IP 时，历史、守护提示、链路确认或 PTR 悬停文字可能暴露地址。 | [显示函数](../apps/desktop/src/ipPrivacy.ts)统一识别标签内的 IPv4 与 IPv6。[编辑器](../apps/desktop/src/components/ChainEditor.tsx)对脱敏选项加序号，提交时仍使用原标签。隐藏 IP 时不显示 PTR 原文。用 Node 检查字符串，用 TypeScript 检查调用方。 |

[VLESS 导入回归](../crates/orchestrator/src/migration_tests.rs)从编码后的订阅预览走到保存和链路预览，核对两个节点及其类型，并断言链路预览不返回测试 UUID、公钥、服务器地址或原始编码。

### 本轮回归范围

- Rust 工作区共 288 项。首轮命令通过 250 项，默认忽略 28 项，按环境限制过滤 10 项。随后单独运行了默认忽略的 3 个微基准及已有 1.0.9 双平台签名产物的 2 项验签。去重合计 **255 项通过，0 失败，33 项未执行**。微基准使用调试构建，仅确认功能，未对性能作结论。
- 33 项未运行用例包括真实内核、回环监听和网络请求、系统网络诊断及外部 Tailscale 测试。编译器 DNS 用例仅执行离线断言，当前环境没有为它提供可选的 sing-box 二进制。未启动桌面 GUI、浏览器、代理或公网业务探测，未改变系统代理、TUN、Wi-Fi 或睡眠状态。
- 前端 Node **19/19**，TypeScript、Vite 和嵌入前端的 macOS arm64 调试构建通过。全工作区测试编译、全目标严格 Clippy 和差异检查通过。发布脚本测试 **4/4**，版本与脚本语法检查通过。[Z3 单步模型](../scripts/check-invariants.py) **146/146**，含 73 个可满足见证和 73 个不可满足条件。模型不覆盖真实内核和操作系统。
- 另用一次性密钥完成签名和篡改拒绝冒烟测试。该脚本复用了已统计的 macOS 验签用例。编辑器另在临时 Node 脚本中用模拟 Hooks 和 IPC 执行同网段两节点选择、取消、确认和关闭隐藏，核对确认框可区分两个节点且提交保留原标签。该检查未运行浏览器或原生窗口。
- 复审期间 `origin/main` 新增 `38c4c14`，只改变版本号和两份发布说明。将本轮代码覆盖到该提交的临时副本，保留全部 6 个发布文件，验证 1.1.0 版本一致性、Node **19/19**、前端构建和 `cargo check --locked --offline --workspace --all-targets`。未将该发布提交引入当前分支，也未在该副本重跑 Rust 运行时测试。

### 本轮 Rust 离线复跑

以下命令对应工作区 250 项、3 个微基准和 2 个验签用例。使用空的临时 `NODAL_ROUTE_HOME`，签名用例的 `NODALROUTE_UPDATE_DIR` 指向本地已有的 1.0.9 双平台签名产物。本次未设置 `NODAL_ROUTE_TEST_SING_BOX`，编译器用例的可选内核路径也不存在。`--offline` 只约束 Cargo 的依赖访问，不能阻止测试代码联网。

```sh
cargo test --offline --locked --workspace --no-fail-fast -- --test-threads=1 \
  --skip trace_preserves_timeout_after_http_headers \
  --skip public_only_resolver_rejects_names_that_resolve_to_loopback \
  --skip rejects_oversized_chunked_subscription_before_response_ends \
  --skip wrapped_source_uses_proxy_connect_without_exposing_path \
  --skip e2e_kernel_forwarding_cjk_api_rollback_and_crash_watchdog \
  --skip proxy_required_never_falls_back_and_new_remote_scripts_stay_disabled \
  --skip e2e_vault_compile_rulelab_and_redacted_diagnostics \
  --skip allocates_unique_loopback_ports_and_secret \
  --skip log_stream_recovers_and_delivers_sparse_events_before_close \
  --skip rejects_oversized_webdav_header_before_waiting_for_body
cargo test --offline --locked -p orchestrator --lib -- bench_ --ignored --test-threads=1
cargo test --offline --locked -p nodalroute-desktop -- --ignored --test-threads=1
```

以下各节保留历史结果，不能据此认定当前工作区已完成全环境验收。

## 关键发现与修复

| 优先级 | 触发条件与原行为 | 修复与回归证据 |
| --- | --- | --- |
| P1 · A4 | 两个订阅都包含 `AI = [base, exit]`。在 A 选择 `exit` 后，B 首次启动也读到 `exit`。两份编译结果的规则相互独立，内核仍共用选择缓存。 | [编译器](../crates/singbox-compiler/src/lib.rs)把订阅 ID 和原 DNS 缓存标识组合成独立的 `cache_id`。真实 sing-box 依次启动 A、B、A，B 保持 `base`，A 仍为 `exit`。[回归用例](../crates/orchestrator/src/chain/tests.rs) |
| P1 · A5 | 外部控制器在目标复测期间把内核切换到全局模式，应用内快照仍为规则模式。注入目标 503 后，旧操作返回 `rolled_back`。 | [链路事务](../crates/orchestrator/src/chain.rs)在写入、重载、复测和回滚阶段核对实时模式、选择、版本及恢复记录。真实内核切换模式后再注入相同结果，返回 `superseded` 并保留恢复材料。 |
| P1 · A5 | B 的预览能确认 A 的恢复记录，删除 A 又可能留下无人能确认的记录。 | 只接受归属订阅的当前预览版本。阻止删除待核实订阅，暂停守护和推荐切组。两处界面提示所属订阅，禁止跨订阅确认。[编排测试](../crates/orchestrator/src/chain/tests.rs)和[浏览器测试](../scripts/desktop-smoke.py)覆盖错误订阅与正确订阅。 |
| P1 · A1–A3 | 探测主机与服务错配时仍能显示 IP。旧样本回放可能改变提醒基准。历史统计把通用 IP 归给 AI 节点，即使该节点只服务部分域名。 | [数据模型](../crates/core-model/src/probe.rs)和[界面](../apps/desktop/src/serviceExit.ts)校验服务、主机和时间。提醒只比较同一上下文中更新的有效样本。[节点统计](../crates/orchestrator/src/eval_engine.rs)不再填入通用 IP，服务历史仅展示该服务已核实的节点。节点名本身是 IP 时仍遵循隐藏设置。 |
| P2 · A1–A2 | 收到响应头后读取正文超时会报无效地址。地理库补充的地区可能被当成 Trace 原始地区，通用 Trace 与通用 IP 也可能走不同线路。 | [探测层](../crates/net-probe/src/ai.rs)区分超时、读失败和无效内容，补充特殊用途地址反例。单独保留 Trace 原始地区，按地址匹配机房和信誉信息。回环测试先发响应头和半截正文，再保持连接。 |
| P2 · A3 | IP 相同但机房发生变化时，迟到的详情仍能发布。整轮评估失败后，再次检测可能重用旧报告。 | [详情缓存](../crates/orchestrator/src/service_detail.rs)核对完整输入和返回 IP，[界面](../apps/desktop/src/components/AiServiceDetailView.tsx)绑定报告时间。[评估失败](../crates/orchestrator/src/evaluation.rs)时撤下当前报告、详情和建议，旧报告仅供回看。 |
| P2 · A4、A6 | 编辑器漏计 DNS、独立路由及部分上游节点。节点改名导致已保存规则无法编译，界面又要求先选有效组合才能删除。 | [编译器](../crates/singbox-compiler/src/chain.rs)只把引用类别和节点拓扑交给[共用编辑器](../apps/desktop/src/components/ChainEditor.tsx)。回退预览禁止应用，内核及 TUN 停止后可删除匹配的失效订阅规则。剩余配置仍须编译通过。 |

## 合并主干 #11 后的离线回归 · `2bb3702`

本轮验证包含主干的目标站点路径和启动恢复功能，以及本分支工作区中的 A1–A6 改动。合并时处理了英文文案和启动恢复逻辑两处冲突，并复核了自动合并的接口。

- [启动恢复](../crates/orchestrator/src/lib.rs)优先处理未确认的链路记录。记录存在或读取失败时暂停自动启动，消耗上次退出保存的一次性会话，避免日后重放。内核和 TUN 均停止且记录归属有效时，显示对应订阅，方便用户核对。[双订阅用例](../crates/orchestrator/src/tun_session_tests.rs)验证了订阅归属、会话清除、保留恢复记录和代理状态。
- [概览路径](../crates/orchestrator/src/link_monitor.rs)和服务详情复用[同一套 Trace 校验](../crates/net-probe/src/ai.rs)。保留地址、主机不匹配、重复地区字段或未知地区 `XX` 均不展示地区。独立链路复测不继承其他请求的地区。

| 检查 | 合并后的结果 |
| --- | --- |
| Rust 离线测试 | **146 项通过，0 失败**。编排层 42、macOS 网络层 17、桌面后端 13、网络探测 23、编译器 40、订阅迁移 11。仅统计实际执行的用例，重复运行按一项计。 |
| 桌面与前端 | Node **17/17**，TypeScript、Vite 和 macOS arm64 嵌入前端资源的调试构建通过。桌面命令使用模拟窗口。 |
| 编译与静态检查 | Rust 工作区全部测试目标编译通过，全目标 Clippy 按警告即错误通过。`git diff --check` 通过。 |
| 模型与脚本 | Z3 **141 项符合预期**，含 70 项可满足、71 项不可满足。清理脚本测试 **4/4**，版本一致性和脚本语法检查通过。 |

本轮未执行全工作区运行时回归、原生窗口或浏览器交互、真实 sing-box 回环与公网探测，未切换系统代理、TUN、Wi-Fi 或睡眠状态。下文的完整回归数据来自合并前的版本。

## 追加验收 · macOS 原生构建与离线命令

后续在[桌面命令测试](../apps/desktop/src-tauri/src/offline_ipc.rs)复现了一个删除失败问题。先保存链路、重开数据目录、停用规则，再将订阅里的落地节点改名。旧规则仍在，但已经没有包含原落地的策略组。删除请求会被拒绝并提示「请明确选择包含该落地的目标策略组」。

[编排层](../crates/orchestrator/src/chain.rs)现在按订阅返回可离线删除的落地名称。[两个入口](../apps/desktop/src/components/ChainEditor.tsx)共用删除确认和成功反馈。只有内核和 TUN 均停止、没有待确认记录时，才允许按最新预览删除该订阅已停用的对应规则，或修复无法编译的本地绑定。保存前重新编译剩余配置。测试同时验证普通启用规则不能跳过选组、旧版本提交被拒绝、另一订阅的同名绑定仍保留。

- macOS arm64 嵌入前端资源的调试构建通过，已核对 AppKit、WebKit 和 SystemConfiguration 链接。Tauri 模拟窗口调用实际 Rust 命令，使用临时数据目录，不启动代理。桌面后端 **13/13**，含两个新 IPC 用例和已有签名产物验签。
- 编排层的链路、服务详情与评估测试 **20 项通过**，按默认标记忽略 4 项真实内核测试和 1 项微基准。前端 Node **17/17**，TypeScript、Vite、全工作区全目标严格 Clippy 和差异检查通过。
- 本次只做离线验收。未运行原生 GUI、浏览器交互、回环代理或公网业务，未切换系统代理、TUN、Wi-Fi 或睡眠状态。下表记录此前版本的完整回归，不包含本次追加改动。

## 首轮审查修复后的完整回归

| 检查 | 结果 |
| --- | --- |
| Rust 工作区，含默认忽略项 | **267 通过，0 失败，0 忽略**。包含桌面后端、订阅迁移、更新验签、回环集成和 TUN 会话夹具。 |
| 真实 sing-box 1.14.9 | `real_chain_paths_rollback_and_manual_override` 另行重复 **30/30**。使用临时证书与独立接收端，覆盖共享拒绝、应用、失败补偿和手选优先。控制器丢响应等故障注入在工作区套件中单独验证。 |
| CLI 协议回环 | VLESS、Trojan、Hysteria2、AnyTLS 的 4 个请求到达受控端点。错误密钥、凭据、证书和不可达 UDP 对照均被阻止。 |
| 前端 | TypeScript 和 Vite 构建通过，Node **17/17**。Chromium、WebKit 模拟 IPC 全套通过，覆盖两处链路入口、取消确认、恢复归属、失效规则删除、地址隐藏和超时提醒。 |
| 静态检查与模型 | 全工作区全目标 Clippy 按警告即错误通过。`git diff --check` 通过。Z3 单步模型 **141 项符合预期**，含 70 个可满足见证和 71 个不可满足条件。模型结论限于[脚本](../scripts/check-invariants.py)的假设。 |
| 发布工具 | 清理脚本测试 **4/4**，macOS 脚本语法、版本一致性、一次性密钥签名和篡改拒绝检查通过。工作区另用已有的 1.0.9 双平台签名产物验证兼容性。 |

首次工作区运行有 3 项订阅迁移失败，涉及测试订阅来源的读取和后续状态。同期签名冒烟脚本重新编译了同一路径的测试程序，尚未证明两者的因果关系。迁移组单独重跑 11/11。补充响应正文超时用例后，将工作区与签名冒烟分开运行，完整工作区通过。未跳过失败用例，也未放宽迁移断言。

## 兼容性与边界

- 旧共享缓存没有可靠的订阅归属，不将其选择复制到各个订阅。升级后首次启动可能回到订阅默认值，需核对各组，尤其是含直连选项的组。旧缓存文件保留。
- 内核控制接口不提供跨请求原子比较交换。外部客户端在两次观测之间切换后又切回，仍可能无法识别。HTTP 响应和路径回读不能证明固定公网出口或账号可用。
- 测试使用临时目录、回环服务和受控证书。未验收公网 AI 账号、全机 TUN 接管、实体 Wi-Fi 切换、睡眠唤醒、Windows 实机或原生 Tauri 窗口。浏览器使用模拟 IPC。未执行远端 CI、发布或降级安装。

## 复跑方法

沿用[链式代理验收记录的环境和命令](CHAIN-APPLICATION-VALIDATION.md#复跑)，工作区测试增加 `--locked`。另行执行 `bash -n scripts/release-macos.sh`、`bash -n scripts/verify-macos.sh`、`python3 -B scripts/github-release.py check` 和 `python3 -B scripts/update-smoke.py`。一次性签名测试会调用 Cargo，宜与工作区运行分开。
