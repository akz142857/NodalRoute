# Service Routing 产品与技术方案深度评审

**结论　保留跨订阅单节点路由，先验证执行与恢复边界。** [修订后的方案](SERVICE-ROUTING.md)作为实施依据。P0 首次试用限普通代理。跨订阅双跳留在 P1，TUN 和全机保护按实测组合开放。

本记录保留开发前的设计评审，源码行号指向基线 `f8337f4`。Agy 以完整初稿及相关 Rust 源码节选独立评审，Codex 对照仓库核查、补充反例并修订。以下风险针对拟议功能接入现有代码的方式。表中用例为当时提出的验证要求。P0 实现后的修复、实测结果与剩余风险见[开发验收记录](SERVICE-ROUTING-VALIDATION.md)。

## 1. 优先处理的风险

| 风险 | 触发条件与实现依据 | 方案决定与验收 |
|---|---|---|
| 阻断 · 切模式改道 | [模式切换](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/lib.rs#L2766)调用控制器切换模式，不重新编译。[临时放行](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/singbox-compiler/src/exit_protection.rs#L229)还会扩展模式别名。单条无条件规则无法同时满足直连暂停与全局例外 | 同一候选预置明确的模式分支及兜底拒绝。已绑定服务不可新建直连放行。T03、T13 分别测新连接和旧长连接 |
| 阻断 · 越过原有拒绝 | [结构化设置](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/singbox-compiler/src/lib.rs#L131)早于覆写，[全局 LAN 例外](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/singbox-compiler/src/global_lan.rs#L111)含解析和直连。直接前插或后插都可能改变原有限制 | 只接受已验证结构。动态拒绝的交集不明就提示冲突。T03、T12 必须含内网解析、进程阻止和后置拒绝 |
| 阻断 · 撤权后旧配置复活 | [回滚](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/lifecycle.rs#L420)按前一运行订阅核验归档，证书恢复读取该订阅的原文。基础配置哈希无法证明其他来源仍获授权 | 回滚前核对现行绑定与来源授权。普通失败允许恢复仍获准的旧计划，明确撤权后禁止重放。T06、T15 |
| 阻断 · 非活动订阅变化 | [刷新](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/refresh.rs#L806)按活动状态选择重载或落盘。[手动保存](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/lib.rs#L1594)与[删除](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/lib.rs#L1780)另有入口。B 被 A 引用时，直接更新 B 会造成运行与磁盘不一致 | 所有写入都检查依赖。破坏性更新先暂停，先完成改绑或阻止，再独立更新来源。T05、T11、T14 |
| 阻断 · 全机保护冲突 | [普通内核替换](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/lifecycle.rs#L123)与[保护计划](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/protection.rs#L278)对运行模式、受管入口和权限有约束。原授权未必包括另一订阅的第一跳 | 首次试用双向拒绝不兼容组合。保护状态未知时保留系统限制。T08、T17，后续正向共存另行实测 |
| 阻断 · 借用凭据越界 | [保存归档](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/lifecycle.rs#L385)会移除控制器口令，再写 LKG 和编译文件。若直接传入合并后的文档，其他来源的凭据也可能一并保存。[共享入口](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/singbox-compiler/src/lib.rs#L1385)还可能接收 LAN 请求 | 基础归档与运行副本分离，按来源重建。用唯一测试凭据扫描未授权载体，验证外部客户端无法调用专用出口。SR6、T15、T16 |
| 高 · 预检与启动内容不同 | [暂存](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/retention.rs#L293)既可复用已序列化内容，也可重新注入保护。只改内存对象可能丢失服务规则 | 核对最终启动字节、规则来源与接收端，不把控制器健康当成路径证明。T18 |
| 高 · 应用流量误判 | [线路探测](../crates/net-probe/src/ai.rs)可能经代理成功，真实终端未必使用它。共享登录域与[服务目录](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/singbox-compiler/src/exit_protection.rs#L28)范围也不同 | 主动检测和应用连接分开展示。证据缺失不推定直连。观测异常不自动重载。T07、T16 |
| 高 · 用户无预警断连 | [普通内核切换](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/lifecycle.rs#L275)替换进程，端口重新就绪前存在空窗。客户端是否自行直连需分别实测 | 在应用按钮旁披露影响。后台刷新不擅自重载，自动场景不能代为确认。T08、T10、T14 |
| 高 · 引用条件不明确 | [传输注入](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/singbox-compiler/src/lib.rs#L969)发生在覆写前。借用副本可能漏掉必要约束，也可能继承不兼容的默认选项 | 明确覆写资格和传输选项来源。无法保留安全要求时不可选。T04、T18 |

## 2. 取舍与未采纳的建议

- **简化首版。** 取消持久化草稿和独立草稿命令。停机时保存批准意图，运行时内联预览。合并待完成记录与策略存储。复用[单来源刷新恢复](https://github.com/akz142857/NodalRoute/blob/f8337f4003aa565ae217991884f379e207c49d1d/crates/orchestrator/src/vault.rs#L443)，避免同时改写两份订阅、服务策略和运行实例。
- **保留安全检查。** 不按节点名称自动迁移，不静默忽略可能改变出站的全局覆写。允许与节点无关的可证明安全变化。密钥管理不另起体系，也不把含口令的普通摘要交给前端。无法确认身份时要求核对。
- **限定放行。** 未采纳简单跳过全部模式别名的建议。另一个服务获得临时放行时，已绑定服务仍须执行原模式下的专用路径。未知模式拒绝。以最终编译产物和实际流量验证。
- **收窄恢复承诺。** 切换 A 到 C 失败时，现有流程尝试恢复先前运行的 A。评审以 A 的旧归档和当前批准状态冲突为反例。不能在未验证旧计划时盲目恢复，也不能以停止内核代替已验证的服务阻断。
- **保持独立。** 只在服务路由范围内处理节点和规则。工作空间继续暂停，不为会话管理预建运行时。

## 3. 进入开发前的判断标准

优先跑[第 9 节的三个实验](SERVICE-ROUTING.md#9-开发顺序)并记录兼容率分母。还需统计有多少目标用户正在使用 TUN 或全机保护。若主要用户无法在保持原保护的前提下试用，应优先解决受管模式的安全共存，再扩大试用，不引导用户解除保护。

本轮只完成方案与源码对照。客户端重载期间的行为、真实配置冲突率、节点参数轮换频率、跨平台性能和真实保护共存均未实测。后续以[验收矩阵](SERVICE-ROUTING.md#10-验收与发布)记录每项通过、失败和未覆盖的证据。
