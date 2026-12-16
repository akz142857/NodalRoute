# 2026-12-16 评估刷新与连接连续性审查

基线为 `c3d20e1` 和本地已有修复。本次跟踪从系统通知、线路控制、探测、缓存，到 Tauri 与桌面展示的路径。截图中的「未测」和分数清空可以由失效流程解释。两张截图无法证明公网断线，也无法单独确定哪条系统通知触发了失效。

## 结论与行为

- 保留一份带「上次结果」标识的旧报告。当前线路的有效报告、详情缓存、连续告警、切换建议和旧线路检查结果在失效时清空。旧报告不参与新评分、自动切换和线路操作。
- 后端负责定时评估。启动和变更通知在最后一条通知后等 2 秒再测，普通周期到期直接测。重叠请求共享本次结果。手动模式不会因切网排队新一轮自动评估。已经开始的写操作仍执行自己的验证和回滚。
- 后台只读探测遇到已观测的线路改变会取消或丢弃结果。切换标签页仍保留同一线路的结果。测速不会在切网后自动重启。
- 确认模式未变的重复请求直接返回，不再关闭现有连接。上次切换结果不确定时允许重新确认。真正改变模式仍沿用内核的连接清理逻辑，可能中断已有会话。
- 自动评估启用、普通内核就绪且 TUN 关闭时，启动约 5 秒后开始检查。每轮结束约 30 秒后再用新连接直连和经本机代理端口访问 Apple 测试地址，遵守域名检查。失败约 3 秒后复查，同一线路、同一监测周期的两次同类失败才提示。关闭自动评估会停止后续比较。比较只说明该地址和路径当时的可达性，规则模式下代理端口也可能走直连。不会据此重启内核。
- 详情缓存最多 16 项，有效期 120 秒。只有成功且有出口 IP 的已完成结果可复用。强制刷新可加入正在进行的相同任务。相同证据允许不同服务共享底层查询，返回时使用各自的服务名。端口相同不能证明线路相同。

## 不变量、反例与实现对应

[Z3 脚本](../scripts/check-invariants.py)合计 114 个查询，其中 57 个 SAT（符合预期的反例）、57 个 UNSAT（在模型前提下不存在违规输入）。回归用例另行检查实现。没有对整个 Rust、WebView、操作系统或外部网络做形式化验证。

| 编号 | 反例或边界 | 修复与证据 |
| --- | --- | --- |
| I31 | A 的版本 10、B 的版本 0、迟到的 A 的版本 11。只要实例不同就接受会复活旧进程。手动请求失败也可能只读到相同版本。 | [版本检查](../apps/desktop/src/snapshotOrder.ts)拒绝已退役实例和同实例非递增版本。[状态仓库](../apps/desktop/src/evalStore.ts)分别记录本地请求与后端运行状态。[桌面回归](../scripts/desktop-smoke.py)覆盖重启、重复版本、失败后重新启用刷新。 |
| I32 | 旧键写入 IP 和端口，读取又加线路前缀。同一个请求无法命中自身写入。 | [详情缓存](../crates/orchestrator/src/service_detail.rs)使用同一结构比较线路、端口、IP、地理信息、国家和机房。任务结束后重新验证。覆盖并发、强制刷新、失败、过期和端口复用。 |
| I33 | 设置页在间隔写入排队时更换端口，过早读取的整份设置会恢复旧端口。 | [编排层](../crates/orchestrator/src/lib.rs)在操作锁内读取并修改。普通设置不覆盖专用评分和守护配置。队列出锁后重新检查自动评估开关。 |
| I34 | 线路 A 到 B 再回 A，即使端口相同，旧探测也已无效。 | [评估调度](../crates/orchestrator/src/evaluation.rs)在只读探测、写历史、守护结束后分别核对线路。若有当前报告则替换展示副本，否则保留既有副本。重复失效的归纳步不再丢失副本。测试让慢订阅者跳过 100 次发布，另测在返回结果的最后一次轮询中切网。 |
| I35 | 用户重复点当前模式，本来正常的活动连接也会被关闭。未确认的模式不能套用该优化。 | [集成测试](../crates/orchestrator/tests/integration_e2e.rs)先确认模式和现有连接，验证重复操作保留连接。模拟控制接口返回 500 后，再请求原模式仍尝试控制操作。 |
| I36 | 指定经本地代理拉取策略但没有代理端口。两次失败恰好跨线路或跨监测开关。 | [策略更新](../crates/orchestrator/src/eval_engine.rs)在发请求前报错。[链路检查](../crates/orchestrator/src/link_monitor.rs)在发起与发布时检查条件，样本标识包含线路和开关代次。 |
| I37 | 15 时整（UTC+8）比当天 UTC 07 时零 0.1 秒早，字符串排序却相反。 | 历史裁剪和节点最新值均比较解析后的 RFC 3339 时间。测试还颠倒输入顺序。相同瞬间的不同内容仍按输入顺序处理。 |
| I38 | 四个 IPv4 出口各有 13 个 DNSBL 源，旧实现能同时启动 52 个查询。 | [情报查询](../crates/net-probe/src/intel.rs)按进程共享 8 个许可。初态占用为零，只有未满时才可增加，完成和取消释放许可。排队包含在 20 秒预算内。测试观测 52 个模拟任务的峰值为 8。此上限只适用于 DNSBL。 |
| I39 | 13 个查询都超时时，总数减命中数仍会得到 13 个「纯净」。 | 只计算成功应答。拒绝和超时保留在明细中。缺失或部分结果不再显示为全量通过。[详情展示](../apps/desktop/src/components/AiServiceDetailView.tsx)区分未完成和零命中。 |
| I40 | 主定位服务在备用查询启动后失败，可能再启动一次相同备用请求。 | [定位查询](../crates/net-probe/src/lib.rs)只创建一个备用 future，提前失败立即使用，延迟失败继续等待原请求。验证返回地址与目标匹配。多个出口的地理查询和风险查询并发执行。 |
| I41 | 跨实例但缺少 `revision` 的畸形消息，或 `NaN`/负版本号，在被拒绝前就先退役了当前存活实例或污染单调性。 | [版本检查](../apps/desktop/src/snapshotOrder.ts)在修改任何状态前完成全部校验，仅接受非负安全整数版本。[前端单测](../apps/desktop/tests/experience.test.mjs)覆盖原子拒绝与重启切换。 |
| I42 | 失败快照保留旧报告 `R0`，下一次探测开始时 `running=true` 清空 `last_error` 会把 `R0` 重新灌回采样窗口；缩短周期后尾部过期样本仍参与加权平均；过期样本期间运行中显示「未测」而非「待更新」。 | [状态仓库](../apps/desktop/src/evalStore.ts)记录报错对应的 `generated_at` 并在新一轮结果到达前禁止复活；[链路质量](../apps/desktop/src/quality.ts)整链裁剪采样历史；[展示钩子](../apps/desktop/src/useLinkDisplay.ts)以 `!current && !lastError` 判定待更新并在页面隐藏时暂停定时器。 |
| I43 | 后台监测在 2 秒防抖循环前捕获 `requested`，失败后的新触发可能被合并到旧错误；持续通知可无限饿死复测；探测任务 panic 会使 `eval_running` 永久卡死。 | [评估调度](../crates/orchestrator/src/evaluation.rs)每次收到触发即推进 `requested`、设置 8 秒防抖上限，并用 RAII `RunningGuard` 保证异常退出也重置运行态；非自动模式下不再无效唤醒调度器。 |
| I44 | 详情缓存满 16 项时对已有键强制刷新会误驱逐其他有效键。 | [详情缓存](../crates/orchestrator/src/service_detail.rs)先移除同键再检查容量上限，覆盖满载强制刷新单测。 |
| I45 | 远程策略包仅校验初始 URL，默认重定向策略可在后置检查前把请求发往非 HTTPS 或内网/IPv4-mapped IPv6 地址；DoH 查询直接拼接参数。 | [策略校验](../crates/orchestrator/src/eval_engine.rs)通过自定义重定向策略逐跳前置校验 HTTPS、凭据、本地/内网域名与 bogon IP；[IP 判定](../crates/net-probe/src/lib.rs)封堵 `::ffff:127.0.0.1` 等映射地址与文档网段；[DoH](../crates/net-probe/src/intel.rs)改用结构化查询参数。 |
| I46 | 分流服务的实测出口 IP 与默认出口不同，详情页却把默认出口的归属地、ASN、运营商与滥用评分套用到该服务。 | [详情页](../apps/desktop/src/components/AiServiceDetailView.tsx)仅在出口 IP 一致时回退默认出口元数据，并消除初始评估并发与切页重复拉取。 |
| I47 | 每 30 秒新建 `reqwest::Client` 会重建 TLS 根证书库。 | [链路检查](../crates/orchestrator/src/link_monitor.rs)复用客户端但关闭空闲连接池，每次检查仍走新的 TCP 和 TLS 连接。 |
| I48 | 13 个 DNSBL 源全部超时的 IPv4 出口，应答数为 0，被标成「IPv6 / 未覆盖 DNSBL」。详情页对 IPv6 出口始终显示「检查未完成」。 | [评分证据](../crates/net-probe/src/ai.rs)另记查询数：查询数为 0 才是不适用，有查询但无应答为未完成。[详情展示](../apps/desktop/src/components/AiServiceDetailView.tsx)对 IPv6 显示「不适用」，使用中性色。 |
| I49 | 详情请求进行中，同一线路上的周期评估换了 CF 机房或地理数据来源，后置检查把它当成线路变化并报错。 | [详情缓存](../crates/orchestrator/src/service_detail.rs)只在线路或端口变化时拒绝结果。展示层只在结果 IP 等于预期出口时显示。新增同线路换报告的回归用例。 |
| I50 | panic 兜底在拿不到写锁时异步复位 `eval_running`，但单飞许可先释放。下一轮可能先置 `running=true`，再被迟到的复位清掉。 | [评估调度](../crates/orchestrator/src/evaluation.rs)让 `RunningGuard` 持有单飞许可，复位发布后才释放。`publish_eval_locked` 改为接收 `&mut OrchestratorData`，由类型系统保证所有发布者都持有写锁，修订号单调。 |
| I51 | 策略包 URL 校验只看字面量。公网样式的域名解析到 `127.0.0.1` 或 `169.254.169.254` 仍可直连（DNS rebinding）。 | [HTTP 客户端](../crates/net-probe/src/lib.rs)提供只解析公网地址的解析器，每一跳重定向都过滤。经本机代理时由代理解析目标。 |
| I52 | macOS 自带 LibreSSL 3.3.6 的 `x509` 不支持 `-ext`，证书解析整体失败：主题、签发者、有效期和 SAN 全部为空，主机名校验因此对所有目标失败，每次 TLS 检查都提示「可能存在 MITM」。修好解析后仍有两个反例：SAN 只取前 12 个，后面才匹配的证书会误报；IP 目标从不收集 `IP Address:` SAN。 | [TLS 检查](../crates/local-net/src/toolbox.rs)改用 `-text`，只读取 SAN 扩展那一行；匹配用完整列表，展示仍截 12 项；IP 目标只比对 IP SAN。用真实主机验证：YouTube（证书 CN 为 `*.google.com`）、`1.1.1.1`、example.com 通过，`wrong.host.badssl.com` 和自签名证书被拒绝。 |
| I53 | WebDAV 接受公网 `http://` 地址，Basic Auth 密码明文发送，而且默认跟随重定向。 | [备份同步](../crates/sync-backup/src/lib.rs)公网地址只允许 HTTPS；本机、私有网段、`.local`、`.lan`、`.home.arpa` 可以继续用 HTTP（常见 NAS）。关闭重定向。 |

模型假设实例 ID 唯一、已知旧实例先被观测过、版本可被 JS 精确表示、线路计数不回绕、操作锁覆盖建模的写入。缓存命中假设项目仍在缓存中，没有被驱逐。时间比较假设输入可解析。查询计数假设任务遵守许可约束。按键复用无法发现系统未通知的外部节点变化。持续不断的切网通知可能推迟自动复测。仅靠这些性质不能保证任意网络条件下的完成时间。

## 性能与复现

使用四个服务、十二个端点的同一份合成报告。两条路径序列化后逐字节相同，共 4,904 字节。Release 构建交替计时：

- `bench_eval_snapshot`（4,904 字节共享快照）：1,310.5 ns → 5.3 ns（约 **248.6×**）。
- `bench_eval_history`（300 条历史点，233,007 字节，逐字节一致）：86,238.8 ns → 40.1 ns（约 **2,152.6×**）；冷路径亦改为单遍时间戳解析与零键分配统计。
- `bench_public_probe_context`（2,000 条规则的运行时配置）：403,102.7 ns → 10,402.9 ns（约 **38.8×**，随配置规模线性扩大；仅解析 `dns.rules` 并按打开文件 `fstat` 身份缓存，避免每 30 秒重读整份配置与重建 `reqwest::Client`）。

详情模拟测试中，两个并发请求和随后 100 次相同证据读取只调用一次底层函数。强制刷新重新调用。失败结果允许立即重试。这是请求次数，不能换算成公网吞吐量。

```sh
python3 -B scripts/check-invariants.py
node --experimental-strip-types --test apps/desktop/tests/experience.test.mjs
cargo test --offline --locked --workspace --no-fail-fast
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo test --offline --locked --release -p orchestrator --lib bench_ -- --ignored --nocapture
(cd apps/desktop && pnpm build)
uv run --offline --no-project --with playwright==1.56.0 python -B scripts/desktop-smoke.py
```

## 最终回归记录

工作区默认 163 项通过，另外单独启用 13 项环境相关测试并通过。覆盖真实 sing-box 回环转发、分流模式、自动切换与回滚、临时放行与撤销、规则热更新时保留打开的隧道、重载回退、TLS 异常响应、私有 DNS、模拟取消 TUN 交接及 macOS 与 Tailscale 只读共存检查。另行运行了上面的性能基准。未运行需要签名发布归档的更新安装测试。

桌面前端构建、模拟 IPC 的 Playwright 回归、net-probe、orchestrator 和桌面目标的 Clippy 严格检查均通过。本地 Debug 应用通过 codesign 校验，使用本机临时签名。未替换正在使用的安装包，未在用户的实际代理连接上执行切网、断网或真实 TUN 交接试验。
