# NodalRoute 出口情报与可信度评估方案

**状态　待评审，尚未实施**　·　基线 v1.2.16（`c85e373`）　·　macOS / Windows

## 1. 产品决策

建议先修正出口证据的采集、解释和展示，再增加外部数据源。首个可交付版本只解决三个问题。

1. **我看到的是哪条连接的出口？** 区分配置意图、默认探针、指定服务的代表主机实测，以及未能观测的路径。
2. **风险提示依据是什么？** 每项结论可查看来源、对象、观测时间、有效性和冲突。证据不足时允许没有结论。
3. **它会改变我的连接吗？** 新增情报只提供诊断。信誉标签、位置分歧、来源失联均无权单独触发切换、直连、解除保护或修改 DNS。

首版不建立云端用户画像，不承诺预测账号限制，不新增一级导航。继续使用[出口保护](AI-EXIT-PROTECTION.md)、网络检测与网络医生。

### 用参考截图检验设计

假设多个地理库把一个数据中心出口定位在新加坡，注册地在美国，某来源提示历史滥用，其他来源未命中代理或黑名单。页面应给出如下解释。

> **新加坡 · 数据中心出口 · 历史滥用待复核**
>
> 多个来源对出口国家判断一致。注册地与部署地分别展示。一项来源报告历史滥用，另一份名单未命中。尚无该服务本次请求的出口证据。

不继承外部网站的“59 分”“AI 不推荐”或人机流量比例。先核对指标的统计对象是单个 IP、前缀还是 ASN。邻居域名、网段热度不能归因到当前用户。地区探针到机房的延迟也不能替代用户到服务的端到端延迟。示例仅用于设计，测试使用合成数据，仓库不保存原始截图和真实 IP。

## 2. 基线评估与优先级

| 优先级 | 已核对的现状 | 风险与实施决策 |
| --- | --- | --- |
| P0 | [地理查询](../crates/net-probe/src/lib.rs) 的 fetch_ip_geo 优先请求明文 ip-api.com，延迟启动备用请求。该模式通常选出一份结果。 | 明文返回缺少传输完整性保障，备用成功也不能证明多源一致。默认只使用经验证的 HTTPS 接口，将快速查询与独立复核分开。 |
| P0 | [网络检测页](../apps/desktop/src/components/NetworkProbePanel.tsx) 将 is_hosting 缺失落到“非机房”。[AI 分类](../crates/net-probe/src/ai.rs) 的 classify_ip_type 可从 false 推出住宅，且分类与计分分别合并来源。 | 同一出口可能呈现相互矛盾的结论。统一分类结果，缺失、明确否定和冲突分别表达。同步清理“保号推荐”等超出证据的文案。 |
| P0 | [评分引擎](../crates/net-probe/src/scoring.rs) 对机房、代理风险、滥用等信号分别计分。网络总分平滑条件未直接比较 ipapi_abuser、abuseipdb_confidence 等全部风险输入。 | 多源相关信号有重复扣分风险，旧分数可能延迟反映新证据。按事实去重，只平滑性能分量。具体影响用录制的合成样本验证。 |
| P0 | [服务采样](../crates/net-probe/src/ai.rs) 对 Claude、OpenAI 采集代表主机 Trace。该评估路径下 Gemini、Antigravity 有端点探测，未传入独立 Trace。 | 保留现有[服务证据边界](SERVICE-EXIT-VALIDATION.md)。没有可信回显时显示“实际出口未知”，不得使用默认出口、节点标签或其他服务的信誉补位。 |
| P0 | [自动选路](../crates/orchestrator/src/ai_guard.rs) 的 plan 会使用服务分数、传输阶段、对照服务与验证状态，候选选择也读取历史分数。 | 评分改版可能间接改变自动化行为。先隔离展示分与决策输入，核对告警、候选排序、连续计数和历史兼容。 |
| P1 | [现有情报模块](../crates/net-probe/src/intel.rs) 与 AI 探测已有 RDAP、PTR、DNSBL、ProxyCheck 和可选自备密钥查询。 | 优先完善来源状态、时效、配额和授权。需要证明增量价值后再接入额外供应商。 |

[IP-API 免费接口说明](https://ip-api.com/docs/api:json)列出了 HTTPS 与商业使用限制。切换供应商前核对许可、请求配额、缓存与再分发政策。[AbuseIPDB](https://docs.abuseipdb.com/) 的举报置信度保留原始口径，现有查询窗口为 90 天。它不能换算为账号受限概率。

## 3. 架构选择

| 方案 | 准确性 | 隐私与运行成本 | 迁移成本 |
| --- | --- | --- | --- |
| 仅修 UI 文案 | 能消除部分误导，后台仍可能推断住宅 | 外发与明文链路不变 | 低，适合先独立交付 |
| **在现有 Rust 探测与编排层统一证据，按需复核** | 同一份判断供 UI、评分和诊断引用，可追踪来源 | 本机归并，限制并发和外发对象 | 中，可用增量字段和分阶段开关过渡 |
| 独立云端聚合服务 | 可统一供应商适配，仍需客户端证明请求路径 | 集中持有查询关联，新增运维、授权、可用性依赖 | 高，暂缓 |

选择第二种。待多设备共享确有需求、供应商许可与隐私成本明确后再评估云服务。

### 3.1 数据流与责任

| 模块 | 建议改动 |
| --- | --- |
| [core-model](../crates/core-model/src/probe.rs) | 为报告增加可选的版本化证据摘要。保留旧字段反序列化，未知值不填 false 或 0。 |
| [net-probe](../crates/net-probe/src/ai.rs) | 拆分出口观测、供应商适配、事实合并和评分。合并器只接收已校验的结构化输入，不做网络请求。 |
| [orchestrator](../crates/orchestrator/src/evaluation.rs) | 持有请求代次、权限快照、限额和内存缓存。提交前复核当前网络、配置、运行实例、服务及路由身份。 |
| [ai_guard](../crates/orchestrator/src/ai_guard.rs) | 将展示评分与操作判据分开。新旧分数历史分版本，旧样本不得凑够新策略的连续触发次数。 |
| [桌面端](../apps/desktop/src/types.ts) | 增量更新类型与中英文展示。托盘只读脱敏摘要。深度查询限主窗口，后端复核目标和权限，不开放任意 URL 转发。 |

普通读取沿用已有报告，展开详情不自动联网。切换节点、网络或策略后，旧报告可标为历史，但不得写回新会话、刷新当前基线或参与自动选路。相同 IP 也要重新核对路径身份。

### 3.2 最小证据契约

| 字段组 | 含义和约束 |
| --- | --- |
| 观测对象 | 默认探针、直连对照、具体服务或手动查询。记录代表主机、地址族、探测方式和路由代次。手动查询不能证明实际出口。 |
| 证据粒度 | 单地址、前缀、ASN、服务端点或官方状态。供应商给出的标签与本地推断分开记录。 |
| 结果 | 成功且有值、明确未命中、未启用、不支持、超时、限流、无效响应。过期和跨源冲突另标，不吞掉原始有效证据。 |
| 来源与时效 | 来源标识、观测时间、数据窗口、有效期及失败原因码。有效期不等于历史举报统计窗口。 |
| 归并结论 | 基础网络类型、代理属性、位置、信誉、服务响应分列。展示参与判断的来源和覆盖数，不伪造精确置信百分比。 |

**归并示例**　来源 A 指示 Hosting，B 明确指示住宅，C 超时，展示“类型冲突，2 个来源有结果，1 个超时”。若 B 仅返回 hosting=false，则只表示 B 未将其标为机房。保留 A 的正向证据与分歧说明，不升级为已证实住宅。ASN、组织名和 PTR 指向同一云商时只形成一条机房判断。VPN、公开代理和 Tor 独立标注。

## 4. 采集、隐私与性能预算

以下为首轮工程预算，需通过基线测试校准。限额只针对情报补充，不能挤占已有连通性探针或改变保护动作。

| 模式 | 触发与数据范围 | 建议预算 |
| --- | --- | --- |
| 快速 | 现有评估流程内复用可信观测和缓存。缺失时按设置查询一个 HTTPS 来源，仅允许一个备用来源。 | 每个目标最多 2 次地理查询，整体等待上限 3 秒。超时先展示已有结果。 |
| 深度 | 用户在网络检测页主动选择目标与来源，确认将提交的 IP、查询用途、密钥需求和配额。 | 每次只查一个目标，最多 4 个外部来源、并发 2、总时限 8 秒。首版不自动重试。 |
| 本地 | 禁用外部情报时仅呈现本地规则、已有授权范围内的观测及其时效。 | 新增第三方情报请求为 0。已有网络诊断是否联网单独说明。 |

- 逐项清点已存在的外发，包括 IP 自查、直连对照、PTR、DNSBL、按 IP 查询与外部链接。升级说明列出默认行为变化。新来源与深度模式默认关闭，既有自备密钥的授权不扩展到其他来源。隐藏 IP 是显示设置，另设外部查询开关。
- 直连对照可能暴露本机公网地址。在保护策略禁止或无法确认允许时跳过。查询失败不得绕过既有路由重试。DNS 泄漏专用探针单独评估，不将明文探针结果用于可信地理判定。
- 对供应商固定目标主机，校验证书、响应大小、字段类型、地址族和回显地址。禁止跨站转发密钥和降级重定向。无地址绑定能力的来源不能证明当前出口。拒绝向第三方提交内网、回环、保留地址。密钥沿用项目密钥存储，禁止记录完整 URL、头部或原始响应。
- 观测缓存按服务、主机、网络代次、路径和地址族隔离。情报缓存仅在相同授权范围内按地址、来源和查询类型复用。相同在途请求合并，成功默认缓存 15 分钟，失败退避 60 秒，限流尊重 Retry-After。取消授权立即停止新请求，丢弃迟到结果并清空对应缓存。
- 出口变化检测先用会话内记录。跨会话历史默认关闭，开启后建议保留 7 天，上限 30 天。使用设备私有密钥生成本地地址标识，只保存变化类别、时间、服务与必要的粗粒度归属。禁止明文地址历史、默认同步和未经确认的导出。清除时同步失效待提交写入。

## 5. 评分、告警与用户体验

**评分规则**　保留网络性能、基础属性、历史信誉、地区一致性、路径稳定性、隐私暴露与服务响应的独立结论。区分明确命中、查询无结果及没有权限。来源缺失不奖励、不自动视为安全。风险证据不足时隐藏相关分项，展示覆盖数。低延迟不得覆盖风险提示。

- 将同一事实归并后再评分。首版同类别取最高有效惩罚并设上限，保留全部来源。未知口径的综合分只展示，不与同类细项叠加。使用同一组固定样本验证重复输入、顺序变化和超时不会制造新的命中。
- 仅对同路径、同代次的延迟和抖动做平滑。新滥用记录、名单变化、地区冲突、保护状态和出口变化立即重算。旧的明确风险在复查失败时显示“上次命中，本次未能确认”，不显示“已解除”。
- 先以旁路计算比较新旧展示结果，禁止新字段参与自动切换。固定其他输入，仅改变信誉时，自动化决策、候选和连续次数必须与对照一致。若旧评分中的信誉因素仍影响控制判据，单独拆分传输判据并回放验证后再启用。固定服务失效仍按原保护策略处理。
- 传输故障、TLS 失败、HTTP 401/403/429、明确挑战、地区拒绝与官方故障分开呈现。状态码单独不足以证明原因。代表主机实测不扩展到所有 API、应用进程或账号。

| 入口 | 核心信息和动作 |
| --- | --- |
| 网络检测 | 当前观测对象、脱敏出口、地址族、最近成功时间、证据缺口。展开后展示各来源及手动深度复核。 |
| 出口保护 | 按服务并列预期节点、实际观测、最近变化与保护状态。区分用户切换、意外变化和原因未知。节点名不等于出口 IP。 |
| 网络医生 | 按时间展示异常、证据、影响范围和可执行的复核建议。合并重复提醒，拒绝用“保号”“绝对安全”表述。 |

## 6. 交付拆分与停止条件

| 顺序 | 范围 | 合并前证据 |
| --- | --- | --- |
| PR 1 · P0 | 修正未知类型与住宅推断，统一分类和文案。将默认地理查询迁至 HTTPS，隔离直连对照。 | 旧实现可复现误判，新实现通过 E01–E03。先建立 E09 决策对照，分类展示修正不改权重。若更换来源会改变选路，先完成 PR 3 的控制判据隔离再启用；期间停用不可信源，不恢复明文查询。 |
| PR 2 · P0 | 引入版本化证据、覆盖状态与合并器，区分服务实测和默认出口。 | E04–E06、E10 通过，既有报告仍可读，默认不增加供应商。 |
| PR 3 · P0 | 隔离展示与操作判据，旁路比较去重评分和性能平滑。 | E07–E09 通过。切换、阻断、保护和回滚决策逐例对照，经评审再启用新展示。 |
| PR 4 · P1 | 按需深度复核、会话漂移提醒、可选本地历史与清除。 | E11–E13 通过，复测请求数、页面响应、后台资源及隐私边界。 |
| 后续 · P1/P2 | 按需求补 RPKI、已授权自建服务器只读体检，地图和区域延迟延后。 | 先证明能解释实际故障或改善用户决策。暂不做邻居枚举、人机比例或账号概率。 |

[RPKI 起源验证](https://www.ripe.net/manage-ips-and-asns/resource-management/rpki/bgp-origin-validation/)只解释地址前缀与起源 ASN 授权关系。Valid、Invalid、NotFound 和查询失败分别展示。独立于历史信誉和服务可用性。

**回退**　保留采集、深度复核、新展示和历史写入的独立关闭路径。异常时先关闭新增查询与历史写入，回到已验证的基础观测，保留 HTTPS 和未知状态修复。新字段使用可选值，历史独立版本存储，旧版忽略新文件。若出现未经授权的外发、真实地址进入诊断、错误归属或非预期选路，停止扩大范围，保留脱敏复现样本，修复并复跑相应验收。

## 7. 验收矩阵

以下是实施要求，尚未运行新增用例。默认使用模拟供应商、虚拟时钟、合成身份和隔离回环。外发验证以请求记录为准，同时断言无意外副作用。

| 编号 | 场景 | 通过标准 |
| --- | --- | --- |
| E01 | hosting 缺失、false、true，叠加 ISP 和云商冲突 | 未知不会显示为非机房，否定机房不会单独推出住宅，前后端结论一致。 |
| E02 | 证书错误、HTTP 降级、跨域重定向、错误回显、超大响应 | 拒绝异常数据，无密钥转发、无明文回退，其他有效结果仍可用。 |
| E03 | 固定出口离线、保护状态未知、禁用外部情报 | 无新增旁路直连。禁用后外部情报请求为零，服务原有阻断继续有效。 |
| E04 | 默认出口 A、Claude 出口 B、另一个服务无 Trace | A 与 B 不串用，无 Trace 的服务只展示端点结果。 |
| E05 | 同一网络双栈、单栈失败、注册地与实际位置不同 | IPv4/IPv6 各自展示，缺失一族不推断泄漏，注册地差异不触发漂移。 |
| E06 | 切网、切配置、撤权后旧请求才返回 | 旧结果无法刷新当前报告、告警、缓存或历史基准。 |
| E07 | 重复来源、打乱顺序、同一机房事实由 ASN 和 PTR 同时支持 | 不重复扣分。展示来源完整，合并结论可复现。 |
| E08 | 同 IP 仅改变滥用状态、授权、来源超时，再单独注入 RTT 抖动 | 风险即时出现，失败不伪装为解除，仅性能项平滑。 |
| E09 | 固定传输样本改变信誉，另做真实传输失败的授权正对照 | 信誉变化不改变控制决策，真实故障仍须满足既有授权、验证与保护条件。 |
| E10 | 升级旧报告、切换评分版本、重开应用 | 保留旧字段可读，缺少证据标为未知，不跨版本累计触发。 |
| E11 | 并发点击、429、超时、窗口隐藏 | 请求合并，预算和退避生效，恢复后不重放过期请求。 |
| E12 | 历史关闭、过期、清除与后台写入并发 | 默认不落盘新增历史，清除后旧写入不能恢复记录，导出无真实敏感字段。 |
| E13 | 中英文、亮暗主题、880×600、键盘、隐藏 IP、托盘 | 关键警告可达，辅助文本和复制路径按权限脱敏，托盘不能发起深度查询。 |

实施时执行[项目验证矩阵](VALIDATION.md)中的 Rust、前端、Z3、模拟桌面与分平台检查。新增网络路径用本地请求计数器验证，模型查询不能替代实现测试。性能比较固定同一机器、构建和输入，记录冷暖缓存、样本数、请求总量、p50/p95、CPU 与常驻内存。真实网络接管只在授权的隔离环境复验。

**本轮证据边界**　现有六项定向测试覆盖机房识别、Vultr 评分对照、服务 Trace 失败、回显有效性、地区及挑战证据、同 IP 平滑。它们只支撑基线描述，不构成 E01–E13 的完成证明。未查询参考截图的真实地址，未更改路由或产品代码。

## 8. 评审修订与实施约束

本节基于分支 `codex/exit-intelligence-pr1`（基点 `31aa03f`；`v1.2.16` 标签为 `448545c`，`c85e373` 为工作流提交）的静态代码核对，对第 2–7 节作如下修订与补充，实施时以本节约束为准。

### 8.1 前置修订（P0）

| 修订项 | 代码核对依据 | 修订后的实施约束 |
| --- | --- | --- |
| 控制判据隔离前置到 PR 1 | [ai_guard.rs](../crates/orchestrator/src/ai_guard.rs) 的 `plan` 与 `candidate` 直接使用含信誉/地理扣分的 `s.score`；[ai_guard/path.rs](../crates/orchestrator/src/ai_guard/path.rs) 的 `epoch` 仅含字面量 `"host-exit-v1"` 与 `ScoringPolicy`。切换 `ip-api.com` 到 `ipwho.is`/`ipinfo.io` 会直接改变分数并影响触发与候选排序。 | 将控制判据与展示分隔离移至 PR 1（或 PR 0 前置）：`ai_guard` 只消费纯传输指标（可达性、阶段、RTT），不再读取含信誉/地理扣分的展示分，并同步升级 `epoch` 版本标识，避免 30 分钟窗口内混算新旧样本。 |
| 现有自动外发清点与预算对齐 | [ai.rs](../crates/net-probe/src/ai.rs) 每次评估自动并发请求 `proxycheck.io`、DoH PTR、13 源 DoH DNSBL 及已存 BYOK；[AiServiceDetailView.tsx](../apps/desktop/src/components/AiServiceDetailView.tsx) 挂载即调用 `probeAiServiceDetail` 触发 RDAP 与多端点 RIPEstat；[NetworkProbePanel.tsx](../apps/desktop/src/components/NetworkProbePanel.tsx) 首次访问 `exit`/`matrix`/`cloudflare` 标签页自动发探测；`fetch_ip_geo` 同时被 `exit.rs`、`intel.rs`、`leaks.rs` 与 [cli](../crates/cli/src/main.rs) 直接调用。 | 实施前逐项定案各既有外发的模式归属（保留在快速模式并调整预算口径，或迁入深度模式并明确升级变化与概览/托盘降级展示）。展开服务详情不得自动触发外部深查；CLI 直调 `net-probe` 须明确不绕过默认安全约束。 |
| 直连门禁、防重定向与撤权失效 | [exit_protection.rs](../crates/orchestrator/src/exit_protection.rs) 的 `check_ai_probe(None, port)` 在代理端口存在时放行，未阻止 `ai.rs`/`exit.rs` 的 `direct_client` 直连地理查询；`probe_leaks`/`probe_ip_intel`/`probe_rdap` 传 `contacts_ai=false`。`ai.rs` 的重定向策略仅拦截 Trace 与状态页，未阻止 `ipapi.is`（URL `key=`）和 `AbuseIPDB`（`Key` 头）的重定向转发；[orchestrator/src/lib.rs](../crates/orchestrator/src/lib.rs) 的 `set_intel_api_keys` 未清缓存或递增代次。 | 新增显式 `direct_probe_allowed` 门禁（`confirm`/`block`、TUN 或断线保护启用时默认跳过直连对照）；所有情报客户端强制 `Policy::none()`、仅 HTTPS 与公网解析器（`PublicOnlyResolver`）；引入 `intel_auth_generation` 与 `eval_route` 联合校验，撤权/改密立即中止或丢弃在途结果并清空相关缓存。 |
| 历史明文 IP 与既有漂移检测收口 | [ai_guard.rs](../crates/orchestrator/src/ai_guard.rs) 与 [eval_engine.rs](../crates/orchestrator/src/eval_engine.rs) 已在每次评估后将明文 `exit_ip` 持久化到 `eval_history.json`；[exitProtection.ts](../apps/desktop/src/exitProtection.ts) 已实现会话级出口变化检测 `observeExit`。 | 禁止另起第二套明文/会话漂移实现：改造 `eval_history.json` 停止写入明文 `exit_ip`（并给出旧文件迁移与清理路径）；将 `exitProtection.ts` 的会话漂移逻辑下沉至 `orchestrator` 作为单一权威来源，供“出口保护”和“网络检测”共用。 |

### 8.2 设计补充与既有缺陷纳入（P1）

- **既有 RPKI 修复而非延后**　[intel.rs](../crates/net-probe/src/intel.rs) 已调用 RIPEstat `rpki-validation` 并在 [AiServiceDetailView.tsx](../apps/desktop/src/components/AiServiceDetailView.tsx) 展示，但把 `not-found`、缺少前缀和网络失败都折叠成 `"unknown"`。将该修复前移至 PR 2/PR 4，不再列为后续新增功能。
- **补齐遗漏的计分与分类缺陷**　PR 1 同步清理 [intel.rs](../crates/net-probe/src/intel.rs) 中 `probe_ip_intel` 的独立 `trust_score`（缺证据起评 92 分“纯净可信”），以及 [ai.rs](../crates/net-probe/src/ai.rs) 中 `classify_ip_type` 漏检 `extra_hosting_keywords`、`ipapi.is` 提前返回“住宅”覆盖机房证据、ProxyCheck `Business` 误标为机房等问题。PR 3 同步修复 [scoring.rs](../crates/net-probe/src/scoring.rs) 中 `stabilize_same_ip_report` 的两处回归：用 `>=70 / >=45` 覆盖 `svc.status`（可能把 `Warning` 误改为 `Ok`）以及将 `risk_score` 由 4 项均值改写为 5 项最小值。
- **双栈采集边界（E05）**　经 `sing-box` 混合代理发请求时，常规域名由内核远端解析决定单一地址族。方案将通用双栈出口探测（通过纯 IPv4 / 纯 IPv6 端点分别观测）与服务代表主机单次实测（如实记录本次命中的地址族，不强求单主机双栈）明确区分。
- **网络医生与诊断导出边界**　[Doctor.tsx](../apps/desktop/src/pages/activity/Doctor.tsx) 与 `run_doctor()` 负责本机系统代理、内核、端口、DNS 与 TUN 的即时故障检查与恢复，并被 `export_redacted_diagnostics` 与本地 AI 工具消费。出口情报与漂移时间线不混入本机恢复流程，若在网络医生中引用，仅提供已脱敏的只读摘要，避免未脱敏情报进入诊断导出。
- **策略兼容、托盘脱敏与跨平台差异**　PR 3 须定义旧版自定义/远程 `scoring-policy.json`（v3.1）及 3 种 `ScoringProfileMode` 的兼容或版本拒收规则。核对 [main.rs](../apps/desktop/src-tauri/src/main.rs) 中 `TRAY_COMMANDS` 放行 `probe_ai_readiness` 与完整 `get_eval_state` 的边界，并在 PR 1/E13 一并修复 [NetworkProbePanel.tsx](../apps/desktop/src/components/NetworkProbePanel.tsx) 在 `hideIp` 开启时仍复制原始 IP / RDAP JSON 及外链 `href` 携带明文 IP 的问题。Windows 端补齐环境一致性检测（当前 `detect_local_timezone` 依赖 `/etc/localtime`、`detect_local_locale` 依赖 macOS `defaults`），并明确 [sync-backup](../crates/sync-backup/src/lib.rs) 在 Unix 回落 `.secrets` 与 Windows DPAPI 下设备哈希密钥缺失/重置时的历史失效与不同步规则。

### 8.3 修订后的交付顺序与实施前阻塞项

| 顺序 | 修订后范围 |
| --- | --- |
| PR 1 · P0 | 隔离 `ai_guard` 控制判据与展示分并升级 `epoch`；统一分类、清理“非机房/保号推荐”与 `probe_ip_intel` 空证据 92 分；迁至已核定许可的 HTTPS 地理源，全情报客户端禁用重定向与非公网解析，收紧 `direct_client` 门禁；修复 `set_intel_api_keys` 撤权清缓存与 `hideIp` 复制/外链脱敏（E01–E03、E09 前置对照）。 |
| PR 2 · P0 | 引入版本化证据结构、覆盖状态与纯函数合并器；区分服务实测与默认出口；修复现有 RPKI `not-found` 与失败区分；落地通用双栈与服务单栈观测契约（E04–E06、E10）。 |
| PR 3 · P0 | 旁路比较按事实去重评分与性能平滑；修复 `stabilize_same_ip_report` 的 `risk_score` 口径与 `status` 覆盖缺陷；落地旧版 `scoring-policy.json` 兼容规则，并在 [check-invariants.py](../scripts/check-invariants.py) 中扩展对应不变量（E07–E10）。 |
| PR 4 · P1 | 落实既有自动外发迁出与按需深度复核；下沉统一 `exitProtection.ts` 会话漂移检测；移除 `eval_history.json` 明文 `exit_ip` 落盘并落地可选本地哈希历史、清除与托盘脱敏摘要（E11–E13）。 |

**PR 1 实施前须拍板**　(1) 替代 `http://ip-api.com` 的 HTTPS 主/备地理供应商、许可条款及共享代理出口 429 退避策略（当前 `ipwho.is` 与 `ipinfo.io` 免费层缺少权威 `proxy`/`hosting` 标记且共享出口易限流）；(2) `proxycheck.io` 与 13 源 DNSBL 在快速模式与深度模式之间的最终归属。

### 8.4 PR 1 实施决策与验收边界

本节记录 PR 1 的取舍，8.1–8.3 中的风险清单保留作为基线。

| 入口 | 本次行为 | 预算、降级与后续 |
| --- | --- | --- |
| 快速地理查询 | 仅启用 [IPWhois 免费接口](https://ipwhois.io/documentation)，通过 HTTPS 访问 ipwho.is。[官方说明](https://ipwhois.io/)允许免费方案商用，遵守[服务条款](https://ipwhois.io/terms)，仅用于应用内诊断，不提供数据再分发。 | 每次地理查询最多一次请求、最多 3 秒、响应上限 64 KiB。按供应商文档每出口每天 1,000 次，多个用户可能共享额度。遇 429 在本进程内按 Retry-After 秒数暂停该来源，缺失或无效时暂停 24 小时，重启不保留。暂停时地理信息缺失，保留独立的服务观测。 |
| 备用地理来源 | 暂不启用。旧匿名 IPinfo 接口与[需要令牌的 Lite 接口](https://ipinfo.io/developers)不能等同，产品集成还需核对[许可范围](https://ipinfo.io/terms-of-service)。 | 备用只用于合成回环测试。生产失败不会上传给另一家地理供应商或回退到 HTTP。 |
| 自动 AI 评估 | PR 1 保留既有 ProxyCheck、PTR、IPv4 DNSBL 和已配置密钥的查询，受外部情报开关约束。默认沿用开启状态，开关独立于“隐藏 IP”。 | 地理预算不包括这些既有请求。每个去重公网目标最多一次 ProxyCheck、一次 PTR 逻辑查询、13 个 IPv4 黑名单逻辑查询、两项密钥查询。DoH 备用会产生额外请求。PR 4 将 ProxyCheck 与 DNSBL 迁到主动深查，迁移前不承诺整个评估只发一至两次请求。 |
| 服务详情和网络检测 | 展开详情只读已有观测，主动刷新才允许深查。手动 IP、RDAP、泄漏检查受开关和路径约束。隐藏 IP 时不生成原始复制按钮或含 IP 的第三方链接。 | 关闭情报不等于离线。出口、矩阵、Cloudflare 标签仍保留原有服务连通性与 Trace 测量。独立 DNS 泄漏检测仍有明文 EDNS 测试，仅作提示。RDAP 引导站返回重定向时停止，该来源可能不可用。 |
| 直连和 CLI | 只有无保护且运行状态可确认时允许额外直连对照。CLI 的出口、AI、情报、RDAP、矩阵和状态检查须指定非零代理端口，并核对设备策略。CLI 不持有桌面会话，直连泄漏检查须由桌面端发起。 | 直连 HTTPS 使用公网解析器。混合代理上的远端解析由内核执行，应用不能证明远端 DNS 返回的全部地址。禁止为了校验代理目标而向本地 DNS 额外发起旁路查询。 |
| 撤权与选路 | 更改密钥或开关同步推进授权代次和路由代次，清除当前、上一份报告与服务详情缓存，丢弃旧回包。守护使用独立传输分和新版样本作用域。 | 已发出的请求无法收回。旧记录可读，缺少传输分时不能授权切换。IP 情报不再返回独立信任分，trust_score 为 null。展示评分权重未调整。 |

**验收方法**　在仓库根目录运行 `cargo test --locked --workspace --no-fail-fast`，重点查看 E01–E03、E09、授权变化和空证据用例。HTTPS 测试需要 Python 3 和支持 `req -addext` 的 OpenSSL，在本机回环生成一次性证书，不修改系统信任库。运行 `pnpm --dir apps/desktop test`、桌面构建及 [桌面模拟验收](../scripts/activity_smoke.py)，同时验证隐藏前后的外链、复制入口和 RDAP 内容。测试不需要生产 API 密钥。

**后续边界**　PR 2 处理 RPKI 缺失与失败、双栈与服务身份，PR 3 处理评分平滑、策略兼容和模型扩展。PR 4 迁移现有历史与漂移逻辑并收窄托盘数据。现有历史仍可能含明文出口，托盘仍可调用完整评估接口。不要将本次复制保护解释为存储或 IPC 已全量脱敏。Windows 环境一致性与设备密钥迁移仍待专项验证。

### 8.5 PR 2 实施决策与验收边界

- **证据与身份（E04、E10）**　保留旧报告字段，新增可选的版本化证据摘要。无摘要的旧报告仍按原 Trace 契约读取，缺少的证据保持未知。存在摘要时核对版本、时效标记、服务、主机、地址族与 IP。手动输入和通用出口均不能填补缺失的服务实测。控制状态的版本边界包含证据版本。
- **双栈（E05）**　允许外部查询时，通用探测并发请求 [ipify](https://www.ipify.org/) 的 IPv4 和 IPv6 专用端点。单侧无响应只说明本次未测得。服务沿实际路由请求代表主机，记录本次返回的地址族。注册地与观测地分别展示。
- **详情与失效（E06）**　区分浅层、深度和未测得出口。只在实测地址、地理信息、机房、路由和授权等输入一致时共享查询。返回前再次校验缓存项和当前输入，按调用方绑定服务及代表主机。模拟验收包含同 IP 切换路径后旧请求晚到。
- **RPKI**　核对网络前缀包含目标地址，使用网络公告的起源 ASN，校验 [RIPEstat](https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation) 回显的前缀和 ASN。将有效、无效、未找到 ROA、缺少前缀与查询失败分开展示。失败不构成安全背书。
- **验证范围**　沿用 8.4 的本地 HTTPS 夹具和工作区测试，另跑服务 TUN 预览测试、Chromium 与 WebKit 模拟验收。模拟结果不证明实际运营商双栈可达性或系统接管行为。评分权重、历史迁移和托盘权限仍按 8.3 分期处理。

### 8.6 PR 3 实施决策与验收边界

- **策略兼容与版本校验（E10）**　`ScoringPolicy` 缺失 `version` 时反序列化为空串而非继承内置版本；`validate_scoring_policy` 仅接受显式 `v3.1`（对齐 `SCORING_ENGINE_VERSION`），并校验全部 20 项 `*_penalty`（`0..=100`）、延迟/抖动区间、EMA 系数与 HTTPS 端点。本地 JSON 更新、远程 JSON 拉取与启动加载共用同一校验规则：校验失败时不覆写 `scoring-policy.json`、活动策略、`scoring_policy_url` 及当前 `eval_route`；启动遇到无效/旧版磁盘文件时安全回退内置 `v3.1` 且不破坏原文件。`Balanced`、`AiRiskFirst`、`LowLatencyDev` 三模式与有效自定义权重均保留兼容。
- **旁路去重评分（E07）**　在 `AiReadinessReport` 与 `AiServiceReadiness` 上新增可选 `shadow_score`（独立算法版本 `shadow-dedup-v1`，旧报告缺省为 `None`），直接复用 PR 2 合并证据 `ExitEvidenceSummary`。同类事实通过 `deduplicate_category_penalties` 取带上限最大值并保留排序后的全部来源：ASN、组织名、策略关键词与 PTR 已归并为单一 `local_hosting_heuristic` 机房事实，与 `ipapi.is`/`proxycheck.io` 机房结论不再叠加；DNSBL、`ipapi.is` 滥用与 AbuseIPDB 按 `abuse_reputation` 类别取上限最大值；未知口径的 ProxyCheck 综合风险分仅写入 `display_only_signals` 展示，不与细项叠加；来源缺失/超时贡献 0 扣分且无有效信誉证据时 `ip_purity_score` 为 `None`（桌面端同步通过 `visibleIpScore` 隐藏 `IP —`）。在合成 Vultr 机房 + 多源滥用（DNSBL 2 项 + ipapi 滥用 + AbuseIPDB 80% + ProxyCheck 66）回放中，现行 v3.1 叠加扣分高于旁路去重分（如 Claude 场景下旁路仅计一次机房上限与一次滥用类别最大值，避免综合分与多源重复扣分）。评审完成前旁路分不替换正式展示分，不参与自动控制。
- **仅性能平滑与风险复查未确认（E08）**　`stabilize_same_ip_report` 移除旧整分平滑，改为仅在同 IP、同路径、同 `route_generation`/`auth_generation`、同评分版本、同模式、同服务代表主机与地址族且非性能风控状态一致时，对延迟与抖动做 EMA 平滑，并按共享的 `ScoringEngine::service_status` 与 `ScoringEngine::overall_risk_score` 维持与首次计算一致的 `Warning`（`<75`、`cf_challenged` 等不再被旧 `>=70/45` 覆盖为 `Ok`）和四服务均值（不再被改写为含网络的五项最小值）。同 IP 的滥用、黑名单、地理冲突、WAF、保护状态或出口变化立即重算不平滑。同上下文下前次明确命中而本次来源超时/失败时，在 `ReputationVerdict` 标记 `prior_risk_unconfirmed=true` 与 `prior_risk_sources`，清除伪“无风险”状态并在中英文界面展示“上次命中，本次未能确认”，不误报解除，也不跨路径/代次/版本/地址族沿用。
- **纯传输控制隔离与代次边界（E09、E10）**　`orchestrator/src/evaluation.rs` 保持在性能平滑前提取原始传输样本 `ai_guard::samples`。`ai_guard` 的触发、候选排序、连续计数、阻断/保护门禁与回滚均只消费 `transport_score` 与传输阶段，固定传输下改变信誉、`shadow_score` 或 `prior_risk_unconfirmed` 均不改变控制决策；真实传输故障在满足授权、对照服务与路径验证时仍按原策略触发。`control_epoch` 纳入 `intel_auth_generation`（叠加网络 UUID、证据版本、策略与模式），且失效/失败/清空历史时同步清零 `ai_guard.streak`，确保切换策略、模式、网络、授权与重启均不跨代次累计。
- **验证与剩余边界**　已执行 Z3 不变量（覆盖去重上限、状态/均值回归、上下文隔离与纯传输模型）、Rust 工作区与 `service-tun-preview` 编译测试、Clippy、桌面端生产构建、前端单测、隐私与工作流检查，以及 Chromium/WebKit 合成桌面冒烟验收。本轮未提前实施 PR 4 的历史明文迁移或托盘数据收窄；模拟验证与本地回环夹具不涵盖 Windows WebView2、系统托盘原生权限、真实运营商双栈/RPKI 与真实网络接管。

### 8.7 PR 4 精简收敛决策与不实施项标记

本轮按投入产出比与实际隐私/安全风险，仅实施 PR 4 中**确有必要**的核心收敛项，其余低收益或超范围设计明确标记为**暂不做 / 不实施**：

- **已实施（必做收敛项）**
  - **历史去明文 IP 与清除并发隔离（E12）**　[ai_guard.rs](../crates/orchestrator/src/ai_guard.rs) 停止向 `eval_history.json` 写入明文 `exit_ip`（恒为 `None`）；[eval_engine.rs](../crates/orchestrator/src/eval_engine.rs) 在启动加载和定期清理时自动清除历史文件中的旧明文 `exit_ip` 并即时落盘；引入 `eval_history_generation`，确保 `clear_eval_history` 后在途评估无法将清除前的记录写回。
  - **自动快速评估外发收敛与深度查询缓存/退避（E11）**　[ai.rs](../crates/net-probe/src/ai.rs) 新增 `AiProbeControl::deep_intel_enabled`（默认 `false`），自动/常规快速评估不再主动外发 `proxycheck.io` 与 13 源 DNSBL，仅在用户主动触发服务详情深查或 IP 情报页时执行；[service_detail.rs](../crates/orchestrator/src/service_detail.rs) 将成功缓存 TTL 提升至 15 分钟并增加 60 秒失败退避，结合既有 `OnceCell` 并发合并与路由/授权变更即刻失效，避免重复点击与 429 重试风暴。
  - **托盘权限与数据脱敏收窄（E13）**　[probe.rs](../crates/core-model/src/probe.rs) 新增 `EvalStateSnapshot::redact_for_tray` / `AiReadinessReport::redact_for_tray`，[main.rs](../apps/desktop/src-tauri/src/main.rs) 对 `tray-popover` 窗口的 `get_eval_state`、`probe_ai_readiness` 及 `nodalroute://eval-state` 事件推送统一脱敏（仅保留掩码 IP、国家码、Colo、分数与链路摘要，剥离直连 IP、PTR、原始服务 IP、完整证据与守护建议）；[offline_ipc.rs](../apps/desktop/src-tauri/src/offline_ipc.rs) 核对托盘禁止调用深度查询与策略修改命令。
  - **Windows 环境一致性检测补齐（§8.2）**　[net-probe/src/lib.rs](../crates/net-probe/src/lib.rs) 补齐 Windows 下 `detect_local_timezone`（`tzutil /g` + CLDR-to-IANA 映射）与 `detect_local_locale`（`LocaleName` 读取与规范化），并附跨平台映射单测。

- **明确标记不做 / 延后（避免过度设计）**
  - **不做：跨会话本地哈希历史数据库**　已彻底禁止 `eval_history.json` 落盘明文 IP，当前产品无跨会话漂移回溯界面与多设备同步需求，不再另建带设备密钥轮换与独立版本的哈希历史库。
  - **暂不做：前端会话漂移下沉至 `orchestrator`**　当前 [serviceExit.ts](../apps/desktop/src/serviceExit.ts) 的会话内漂移检测逻辑简洁、单测完备且不参与控制决策，无多窗口强一致需求前不增加额外 IPC 状态复杂度。
  - **暂不转正：旁路评分替换正式展示分**　维持 `shadow_score` 旁路对比，待线上/实测对照评审后再单独决定是否切换。
  - **不做 / 延后：第 6 节远期 P1/P2 项**　地图与区域延迟、自建服务器额外体检扩展暂不排期；邻居枚举、人机流量比例、账号受限概率预测永久不做。
