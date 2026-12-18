# Claude-Cage 对 NodalRoute 的深度借鉴分析

**我的结论是，Claude-Cage 非常值得借鉴，尤其是它的网络安全架构、出口稳定性管理和故障恢复机制。**

NodalRoute 目前已经具备相当完整的代理管理、智能选路、AI 网络评估、链式代理和出口保护能力。下一阶段最有价值的方向，是把这些相对独立的能力整合起来，让用户能够明确知道：

- 当前应用实际上从哪里访问互联网？
- 网络环境发生变化后，出口是否仍然符合预期？
- 代理出现故障时，受保护的服务是否会意外直连？
- 软件显示的安全状态，有哪些实际检测证据支持？

Claude-Cage 在这些问题上有不少值得参考的工程实践。

本次分析基于 Claude-Cage `0.2.6` 的[源码快照 4dcedab](https://github.com/Lee-xeo/Claude-Cage/tree/4dcedab296423102b83c7cd9737497b8739bf45d)，以及当前 NodalRoute 本地 `main` 分支 `71834ad`，包含 1.0.8 版本相关改动。

---

# 一、两个项目的核心差异

| 维度 | Claude-Cage | NodalRoute | 建议 |
|---|---|---|---|
| 产品定位 | AI 专用隔离工作环境 | 通用智能代理客户端 | 保持现有定位 |
| 网络内核 | Mihomo + 自有网络控制层 | sing-box | 保留 sing-box |
| 网络隔离 | 轻量 Linux 虚拟机 | 系统代理、TUN | 增强应用级保护 |
| 故障处理 | 关键验证失败后关闭业务外网 | 按配置及服务规则处理 | 增加严格保护能力 |
| 出口稳定性 | 静态 IP、动态地区约束 | 出口变化提醒 | **重点借鉴** |
| 链式代理 | 固定最终出口、动态中转 | detour、策略组 | **重点借鉴** |
| DNS 保护 | 分离引导解析与业务解析，支持多备用端点 | DNS 覆写、私域 DNS、泄露检测 | 增强故障恢复 |
| 网络检测 | 关键检查决定联网授权 | 多维度网络质量与风险评分 | 两者结合 |
| 自动选路 | 中转稳定性及出口策略 | 基于服务表现的智能切换 | 保留并增强现有优势 |
| 网络故障演练 | 主动模拟代理不可用 | 主要通过集成测试验证 | **重点借鉴** |
| 命令行 | 面向 Agent 的结构化控制协议 | 已有诊断和管理 CLI | 扩展现有 CLI |
| 多账号工作台 | 内置 | 无 | 暂不引入 |
| 浏览器、编辑器、虚拟机 | 内置 | 无 | 暂不引入 |

Claude-Cage 的核心优势是能够控制整个隔离环境的网络边界。其公开文档也明确说明，当前隔离环境主要支持公网 IPv4 TCP，并限制普通 UDP、IPv6 和 ICMP。

NodalRoute 面向整个操作系统，需要兼容浏览器、IDE、局域网、视频会议、开发工具和各种网络协议。因此不能直接照搬它的全局限制策略。

参考 [Claude-Cage 网络与数据边界](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/docs/getting-started.md#网络与数据边界)。

---

# 二、最值得借鉴的十项能力

## 1. 网络放行机制 Egress Gate

**推荐指数：★★★★★　优先级：P0**

这是整个 Claude-Cage 最值得深入学习的设计。

### Claude-Cage 怎么做

它在代理核心与虚拟机业务网络之间增加了独立的 `EgressGate`，负责决定当前环境是否有权访问外网。

```mermaid
flowchart TD
    A[启动代理核心] --> B[业务外网保持关闭]
    B --> C[允许专用诊断请求]
    C --> D{关键检查是否全部通过}
    D -->|否或证据不足| E[保持关闭并展示原因]
    D -->|是| F[签发限时联网授权]
    F --> G[正常访问互联网]
    G --> H[周期性复检]
    H -->|符合策略| F
    H -->|明确违反策略| E
    H -->|检测暂时超时| I[在已有授权期内重试]
    I -->|授权到期| E
    I -->|重新验证成功| F
    E --> C
```

源码中有几个非常好的设计：

- 网络检查期间只允许指定的诊断通道。
- 每份检查报告绑定运行实例和配置版本。
- 缺少关键检查、检查重复、报告过期均不能放行。
- 联网授权有效期为 90 秒。
- 完整检查报告最长有效期为 24 小时。
- 网络授权被撤销时，处理已有连接和正在建立的连接。
- 同时使用单调时钟与系统时间判断有效期。

核心源码：

- [gate.go](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/cage/gate.go)
- [safety.go](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/cage/safety.go)
- [网络恢复测试](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/workbench/network_recovery_test.go)

### NodalRoute 当前情况

现有出口保护已经做了不少正确的设计：

- 提示、确认、拦截三种模式。
- 支持单项服务临时放行五分钟。
- 检查策略组是否包含直连成员。
- 使用真实内核拒绝规则。
- 支持 TUN 保护策略在线更新及版本确认。
- 临时放行结束后尝试关闭对应的存量连接。

相关实现：

- [exit_protection.rs](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/src/exit_protection.rs)
- [内核保护规则编译](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/singbox-compiler/src/exit_protection.rs)
- [TUN 在线策略验证](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/src/exit_protection/live_tun.rs)

当前核心判断仍然偏向于**路由是否经过代理**。

可以进一步扩展到**实际出口是否满足用户设定的条件**。

### 建议 NodalRoute 引入

在已有出口保护中增加可选的严格验证能力。

| 网络状态 | 普通网站 | 受保护 AI 服务 |
|---|---|---|
| 代理正常，出口符合策略 | 正常访问 | 正常访问 |
| 正在切换节点 | 原有策略 | 等待验证 |
| 出口地区不符合策略 | 原有策略 | 暂停 |
| 固定出口 IP 发生变化 | 原有策略 | 暂停 |
| 检测服务临时超时 | 原有策略 | 已有授权期内重试 |
| 无法确认实际出口且授权到期 | 原有策略 | 暂停 |
| 用户主动暂停 | 不受影响 | 保持暂停 |

这样可以保护 Claude、ChatGPT、Codex 等服务，同时不影响用户浏览其他网站。

**技术边界必须明确。** 如果只依靠桌面应用的定时任务撤销授权，桌面进程崩溃后无法保证独立运行的内核及时停止放行。真正有期限的强制保护，需要由持续运行且直接控制流量的组件执行。系统代理模式仍然无法覆盖主动绕过代理的程序。

---

## 2. 固定出口 IP 与动态地区保护

**推荐指数：★★★★★　优先级：P0**

我认为这是最适合成为 NodalRoute 下一阶段核心卖点的功能。

### Claude-Cage 的实现

它允许为最终出口节点绑定独立的出口策略。

| 策略 | 允许的变化 |
|---|---|
| 静态 IP | 必须保持指定 IP |
| 同一城市 | 地址可变化，城市、省州和国家保持一致 |
| 同一省州 | 允许城市变化 |
| 同一国家或地区 | 允许区域内变化 |
| 不限地区 | 放宽地区约束，保留其他检查 |

更重要的是，它将策略绑定在最终落地节点上。

切换节点时恢复对应策略，重新检测不会静默覆盖用户确认过的基准。

参考 [出口策略实现](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/exitpolicy/policy.go) 和 [节点级策略保存](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/workbench/proxy_exit_policy.go)。

### NodalRoute 当前情况

目前出口变化主要通过前端会话内的 IP 比较产生提醒。

[exitProtection.ts 第 108 行](/Users/ziy/Code/ClayCosmos/NodalRoute/apps/desktop/src/exitProtection.ts#L108)

存在几个产品上的限制：

- 重启后没有持久化的可信出口基准。
- 不同出口节点没有独立的预期 IP 或地区。
- 用户无法要求同一项服务始终保持指定出口。
- 当前设计明确规定 IP 变化只提醒。

### 建议设计

直接整合到现有「出口保护」页面。

```text
出口保护

Claude                                      已保护
通过美国专属节点访问
出口要求                 固定 IP
当前出口                 104.***.***.28
最近验证                 12 秒前

ChatGPT / Codex                             已保护
通过美国策略组访问
出口要求                 保持同一国家或地区
当前地区                 美国

Gemini                                      已保护
出口要求                 仅使用代理

Antigravity                                 未启用
```

首版建议只提供三个层级：

- 仅使用代理
- 保持指定国家或地区
- 保持固定 IP

暂缓城市级别保护，因为不同 IP 地理数据库之间的城市识别误差容易造成不必要的中断。

还需要遵循三个原则：

1. 用户确认过的出口基准不能被后台检测自动覆盖。
2. 节点身份不能仅依靠节点名称判断，订阅更新可能保留名称并更换实际服务器。
3. 固定节点不等于固定公网 IP，最终仍需通过实际出口采样验证。

---

## 3. 固定落地节点，智能切换中转节点

**推荐指数：★★★★★　优先级：P0**

这一点与 NodalRoute 已有能力匹配度非常高。

Claude-Cage 支持多个中转节点组成自动选择组，同时要求最终出口是单个固定节点。

```mermaid
flowchart LR
    A[Claude / Codex] --> B[智能中转组]
    B --> C[香港节点]
    B --> D[日本节点]
    B --> E[新加坡节点]
    C --> F[固定美国落地节点]
    D --> F
    E --> F
    F --> G[目标服务]
```

当中转节点出现问题时，可以切换中转路径，同时尽量维持最终出口不变。

源码还会检查中转组是否包含最终落地节点，以及订阅刷新后固定链路是否被移除。

参考 [relay.go](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/managedproxy/relay.go)。

### NodalRoute 已具备大部分基础

当前已经支持：

- 链式代理 `detour`
- 中转策略组
- 环路检查
- 订阅刷新链路保护
- 节点测速
- AI 服务质量历史
- 自动切换与失败回退

涉及代码：

- [chain.rs](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/singbox-compiler/src/chain.rs)
- [refresh.rs](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/src/refresh.rs#L212)
- [AI Guard](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/src/ai_guard.rs)

但目前智能守护为了确保归因明确，会排除包含 `detour` 的候选节点。

[ai_guard/path.rs 第 113 行](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/src/ai_guard/path.rs#L113)

因此两套能力还没有真正结合起来。

### 建议升级

增加一种受约束的智能选路方式：

- 锁定最终落地节点。
- 优先优化中转路径。
- 每次切换后重新验证目标服务和出口。
- 只有用户授权时才允许切换最终落地。
- 找不到符合条件的候选时暂停自动切换并说明原因。

可以复用 sing-box 的 [Selector](https://sing-box.sagernet.org/en/docs/configuration/outbound/selector/)、[URLTest](https://sing-box.sagernet.org/en/docs/configuration/outbound/urltest/) 和 [Detour](https://sing-box.sagernet.org/en/docs/configuration/shared/dial/) 原生能力。

需要额外验证中转组变化对内核内部连接、既有长连接的影响，不能直接承诺无损切换。

---

## 4. 区分真实出口证据与推测结果

**推荐指数：★★★★★　优先级：P0**

这是本次源码对照中，我认为当前版本最应该优先解决的问题。

### Claude-Cage 的处理

Cage 会分别采集：

- 宿主代理出口
- 虚拟机终端出口
- 浏览器出口

每条路径必须提供自己的检测证据。缺失样本时明确显示未确认及具体原因。

[exit_samples.go](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/workbench/exit_samples.go)

### NodalRoute 当前存在的证据混用问题

我检查了当前 AI 网络检测的数据链。

Claude 和 ChatGPT 会分别请求：

```text
https://claude.ai/cdn-cgi/trace
https://chatgpt.com/cdn-cgi/trace
```

但是当服务专属 Trace 未取得 IP 时，`resolve_service_geo` 可能返回默认出口信息。

[ai.rs 第 540 行](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/net-probe/src/ai.rs#L540)

随后 `build_ai_service` 又会使用地理信息中的 IP 作为出口地址。

[ai.rs 第 1017 行](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/net-probe/src/ai.rs#L1017)

Gemini 和 Antigravity 当前直接使用默认出口及通用 Cloudflare Trace 信息。

[ai.rs 第 589 行](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/net-probe/src/ai.rs#L589)

这会产生一个非常现实的反例。

| 检测项目 | 实际情况 |
|---|---|
| 默认代理出口 | 日本 |
| Claude 专属出口 | 美国 |
| Claude Trace | 临时超时 |
| 通用出口检测 | 日本，正常 |
| 当前可能展示的 Claude 出口 | 日本 |

即使 Claude 的实际出口没有发生变化，界面也可能出现出口变化提醒。

相反，如果默认线路保持不变，而服务实际线路已经变化，用户也可能无法及时察觉。

**这是通过源码推导出的可达场景，尚未在真实公网环境复现。** 当前出口保护的内核拒绝规则并不直接依赖这个 IP，因此不能据此认定现有拦截功能失效。但它会影响检测结果的可信度，也需要检查评分和选路建议受到的影响。

### 建议引入证据等级

| 证据等级 | 含义 | 可用于严格放行 |
|---|---|---|
| 服务出口实测 | 指定服务主机返回的有效出口信息 | 在对应主机范围内可以 |
| 实际连接观测 | 内核确认连接使用指定出站链 | 可以证明路由路径 |
| 通用出口实测 | 普通出口查询服务返回结果 | 仅作参考 |
| 配置推演 | 根据分流规则推算 | 仅作参考 |
| 未确认 | 缺少必要证据 | 不可以 |

还应区分 `claude.ai` 与 `api.anthropic.com`、`chatgpt.com` 与 `api.openai.com`。同一个服务品牌下的不同主机，可能命中不同分流规则。

这部分建议排在所有新增出口锁定功能之前。

---

## 5. 主动故障演练与防泄露验证

**推荐指数：★★★★★　优先级：P1**

Claude-Cage 有一项值得借鉴的实现：主动在专用诊断通道模拟代理故障。

它会检查：

- 终端代理请求是否按预期失败。
- 浏览器代理请求是否按预期失败。
- DNS 请求是否按预期失败。
- 对应的拒绝计数是否真实增加。

只有请求结果和内部计数同时符合预期，才确认故障关闭检查通过。

[故障演练实现，第 1349 行](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/workbench/safety.go#L1349)

### NodalRoute 可以怎么做

NodalRoute 已经有相当好的基础：

- [DNS 与 STUN 泄露检测](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/net-probe/src/leaks.rs)
- [真实内核出口保护测试](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/tests/exit_protection.rs)
- TUN 规则版本探测
- 本地回环接收端集成测试

建议在现有「网络医生」中增加「验证出口保护」。

```text
出口保护验证

✓ 代理核心已就绪
✓ 当前保护规则已被内核加载
✓ 受保护域名无法命中直连路径
✓ 模拟代理故障后，测试连接被拒绝
✓ DNS 测试未发现意外回退
! IPv6 全局路径尚未验证
! 浏览器独立网络行为尚未验证

最近检查  14:32:08
```

技术上优先使用隔离的测试入口、临时内核和本地接收端，不停止用户正在使用的代理。

同时需要区分隔离演练与当前真实系统网络验证的覆盖范围。隔离测试成功只能证明相应测试配置有效。

---

## 6. 网络故障自动恢复状态机

**推荐指数：★★★★★　优先级：P1**

Claude-Cage 对不同失败类型有不同恢复策略，这一点非常值得借鉴。

| 故障类型 | 推荐处理 |
|---|---|
| 单个出口查询服务超时 | 换备用检测服务 |
| 全部检测服务暂时超时 | 在已有授权期内重试 |
| 出口 IP 明确违反固定策略 | 立即暂停受保护服务 |
| IP 地理信息服务不可用 | 保留未确认状态 |
| 代理认证失败 | 提示检查节点配置 |
| 物理网卡切换 | 使旧检测结果失效并重新验证 |
| 用户主动暂停 | 禁止自动恢复 |
| 控制服务失联 | 授权到期后关闭受保护路径 |

Cage 还使用了递增的重试间隔：

```text
15s → 30s → 60s → 120s → 240s → 300s
```

参考 [network_recovery.go](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/workbench/network_recovery.go) 和 [network_intent.go](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/workbench/network_intent.go)。

### 对 NodalRoute 的价值

目前 NodalRoute 已有路由代次、守护冷却、手动选择优先、代理恢复账本等机制。

建议进一步统一以下事件的处理流程：

- Wi-Fi 切换
- 睡眠唤醒
- TUN 重启
- 节点切换
- 分流模式切换
- 订阅刷新
- DNS 场景切换
- 规则集更新

所有事件都应明确回答两个问题。

一是旧的网络检测结果是否仍然有效。

二是软件是否仍然拥有自动恢复连接的授权。

尤其要避免用户主动暂停后，后台检测、订阅刷新或者网络变化又悄悄恢复访问。

---

## 7. DNS 分层与多端点容灾

**推荐指数：★★★★☆　优先级：P1**

Cage 将 DNS 分成不同用途。

| DNS 类型 | 用途 |
|---|---|
| Bootstrap DNS | 解析代理服务器和必要的引导地址 |
| 业务 DNS | 在受保护路径中解析业务域名 |
| 备用 DNS | 主解析器不可用时提供恢复能力 |

其业务 DoH 支持多个备用端点，最近成功的备用端点会暂时优先使用，并周期性尝试恢复主端点。

参考 [Cage DNS 与诊断设计](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/docs/guide/network.md#dns-与诊断)。

### NodalRoute 已有的能力

目前已经有：

- Bootstrap DNS
- 直连 DNS
- 远程 DNS
- 私域 DNS
- DNS 场景切换
- 加密 DNS 配置检查
- DNS 泄露诊断

[managed_dns.rs](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/singbox-compiler/src/managed_dns.rs)

因此不需要重新设计整个 DNS 系统。

建议重点增加：

1. 远程 DNS 多端点容灾。
2. 解析器健康状态与响应时间。
3. 主解析器恢复后的自动回切。
4. 明确展示 DNS 实际使用的代理路径。
5. 业务 DNS 不可用时禁止未经授权降级到系统 DNS。
6. 私域域名始终禁止回退公共解析器。

同时保留 NodalRoute 已有的公司内网、家庭网络和 Tailscale 兼容能力。

---

## 8. 订阅刷新和链式代理的事务性更新

**推荐指数：★★★★★　优先级：P0**

这一项还涉及当前 NodalRoute 一个具体的实现问题。

Claude-Cage 在应用代理配置时，会区分：

- 用户正在编辑的草稿。
- 已经通过内核验证的配置。
- 当前正在使用的配置。
- 已保存但尚未恢复联网的配置。

代理链依赖的关键节点被订阅移除时，后台更新会保留原配置。

参考 [代理应用流程](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/internal/workbench/proxy.go#L690)。

### NodalRoute 的现有优势

当前 `refresh.rs` 已经显式检查：

- TLS 安全配置是否降级。
- 证书指纹和验证目标是否改变。
- 是否新增直连路径。
- 路由和 DNS 是否改变。
- 现有代理链是否断裂。
- 已选节点是否消失。

这一部分值得保留。

### 当前发现的具体问题

「网络检测 → 链式住宅落地」存在一个默认开启的选项：

**自动切组并复测**

[NetworkProbePanel.tsx 第 1340 行](/Users/ziy/Code/ClayCosmos/NodalRoute/apps/desktop/src/components/NetworkProbePanel.tsx#L1340)

后端实现中，会遍历所有包含目标落地节点的 Selector，并分别尝试切换。

[lib.rs 第 2580 行](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/src/lib.rs#L2580)

当前代码路径有三个问题：

- 可能同时改变多个无关策略组。
- 单个策略组的切换错误被忽略。
- 该操作本身没有完成逐组回读及目标服务复测，就可能返回成功。

例如，用户希望给 Claude 配置美国落地，恰好默认代理、Netflix、Telegram 策略组也包含这个美国节点，这些组都有可能被一起切换。

另外，偏好设置允许选择策略组作为中转，而网络检测页面过滤掉了策略组，两处入口能力也不一致。

### 建议改进

将配置应用流程统一为：

```text
生成候选配置
    ↓
检查链路及影响范围
    ↓
内核预检
    ↓
保留当前可恢复配置
    ↓
应用指定策略组
    ↓
读取实际选中节点
    ↓
验证目标服务及出口
    ↓
确认完成 / 返回明确失败 / 安全回退
```

可以复用现有 [AI Guard 自动切换验证逻辑](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/orchestrator/src/ai_guard/execute.rs)，同时保留用户手动操作优先的并发保护。

---

## 9. 统一网络状态与故障原因展示

**推荐指数：★★★★☆　优先级：P1**

Cage 有一个值得学习的产品设计：代理核心运行与业务网络已获准访问是两个独立状态。

这一点非常适用于 NodalRoute。

目前用户可能看到：

- 内核运行正常。
- 系统代理已开启。
- AI 评分 85 分。
- 当前节点延迟 70 ms。

但上述信息仍然无法证明 Claude 正在通过预期的美国出口访问。

建议统一成四个独立层次。

| 层次 | 回答的问题 |
|---|---|
| 运行状态 | 内核是否正常运行 |
| 网络接管 | 系统代理或 TUN 是否生效 |
| 路由状态 | 目标服务实际命中了哪条路径 |
| 出口验证 | 当前出口是否符合保护要求 |

### 界面建议

保持现有 Apple 风格的信息层级，不需要增加新的一级导航。

在现有出口保护页面中呈现：

```text
出口保护                                  已启用

3 项服务符合出口要求
1 项服务正在等待验证

────────────────────────────────────

Claude                                    已验证
美国 · 固定出口
香港中转 → 美国落地
最近验证 18 秒前

ChatGPT / Codex                           已验证
美国 · 地区保护

Gemini                                    等待验证
未取得服务专属出口信息
                                  [重新检测]

────────────────────────────────────

检查记录                              查看全部 >
```

正常状态保持简洁，仅在异常时展开原因和处理入口。

菜单栏也可以复用当前图标状态，在确实存在需要用户处理的问题时显示提醒。

---

## 10. 面向 AI Agent 的命令行控制能力

**推荐指数：★★★★☆　优先级：P2**

Claude-Cage 的 `cage agent` 命令设计也很值得学习。

它提供：

- 能力发现。
- 结构化 JSON 输出。
- 版本化协议。
- 自动诊断。
- 操作结果校验。
- 针对 Agent 的使用说明。

参考 [AGENT-USE.md](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/AGENT-USE.md)。

NodalRoute 已经具备相当丰富的 CLI。

[crates/cli/src/main.rs](/Users/ziy/Code/ClayCosmos/NodalRoute/crates/cli/src/main.rs)

未来可以扩展为以下形式，命令名仅为设计建议。

```bash
nodalroute agent capabilities

nodalroute agent status

nodalroute agent diagnose --service claude

nodalroute agent verify-exit --service openai

nodalroute agent explain-route api.anthropic.com
```

这样用户就可以直接通过 Codex、Claude Code 等工具提出：

> 帮我检查为什么 Claude 无法连接，确认 DNS、分流规则、实际节点和出口地区是否正常。

Agent 能够获得结构化诊断结果，无需读取完整订阅、节点凭据和原始配置。

首版建议优先提供只读能力。修改系统代理、关闭保护、切换出口、恢复网络等操作仍需明确授权。

---

# 三、建议重新梳理 NodalRoute 的整体网络架构

结合两个项目，我建议未来架构朝以下方向演进。

```mermaid
flowchart TB
    UI[桌面界面 / 菜单栏 / CLI]

    UI --> O[Orchestrator 编排层]

    O --> P[策略管理]
    O --> M[网络监控]
    O --> R[故障恢复]

    P --> EP[服务出口策略]
    P --> CP[链式代理策略]
    P --> DP[DNS 策略]

    M --> E[网络证据管理]
    E --> E1[实际连接路径]
    E --> E2[出口 IP 和地区]
    E --> E3[DNS / UDP / IPv6]
    E --> E4[服务可用性]

    EP --> G[出口保护决策]
    CP --> G
    DP --> G
    E --> G

    G -->|允许| S[sing-box]
    G -->|拒绝| B[受保护服务拦截]

    R --> G

    S --> T[系统代理 / TUN]
    S --> N[中转及落地节点]
```

这是逻辑职责划分。实际强制拦截仍应尽量由内核规则或独立的流量控制组件完成。

### 建议在现有 Rust Workspace 中扩展

| 模块 | 新增职责 |
|---|---|
| `core-model` | 出口约束、验证状态、证据来源 |
| `net-probe` | 按路径采集证据、探测容灾 |
| `orchestrator` | 出口验证、授权管理、故障恢复 |
| `singbox-compiler` | 保护规则和受约束的链路编译 |
| `singbox-manager` | 内核状态回读、连接确认、策略验证 |
| `tun-provider` | 独立运行期间的保护策略生命周期 |
| `vault` | 可信出口基准和用户意图持久化 |
| `cli` | 结构化诊断与能力发现 |
| `desktop` | 统一服务状态和恢复操作 |

不需要为了这些功能引入第二套代理内核。

---

# 四、哪些功能不建议照搬

| Claude-Cage 功能 | 我的建议 | 原因 |
|---|---|---|
| Debian 虚拟机 | 暂缓 | 改变产品定位，显著增加资源和维护成本 |
| 内置 Chromium | 不引入 | 引入浏览器安全更新与用户数据管理负担 |
| 完整 IDE 和终端 | 不引入 | 与代理客户端核心任务关联较弱 |
| Claude 多账号管理 | 暂缓 | 增加凭据及账号数据安全责任 |
| 自动同步系统时区和语言 | 不引入 | 会影响宿主系统及其他应用 |
| 全局禁止 UDP | 不引入 | 影响会议、游戏、QUIC 和开发工具 |
| 全局禁止 IPv6 | 不默认启用 | 应根据实际网络及出口能力判断 |
| 写死特定国家或地区限制 | 不引入 | 由用户根据自己的使用需求配置 |
| 手机远程工作台 | 暂缓 | 过早扩大远程控制攻击面及维护成本 |
| MCP 插件市场 | 暂缓 | 先做好稳定的本地控制接口 |
| IP 信誉直接决定联网 | 不采用 | 第三方评分存在误差，不能预测账号状态 |

Claude-Cage 自身仍在其[安全说明](https://github.com/Lee-xeo/Claude-Cage/blob/4dcedab296423102b83c7cd9737497b8739bf45d/SECURITY.md)中标注 Alpha 阶段，其设计可以参考，可靠性仍需独立验证。

---

# 五、建议的开发路线图

以下版本号是建议规划，尚未写入项目。

## 第一阶段 · 1.1.0 出口可信性

**优先级最高。先解决已有能力的准确性和一致性。**

| 任务 | 预计复杂度 |
|---|---|
| 区分服务实测出口、通用出口和未知状态 | 中 |
| 修正服务出口变化误报 | 低 |
| 统一链式代理两个配置入口 | 低 |
| 修正自动切组操作影响范围 | 中 |
| 切组结果回读、复测及错误反馈 | 中 |
| 固定 IP 和国家地区约束 | 中 |
| 按服务、配置及节点保存出口基准 | 中 |
| 出口状态与检测证据展示 | 中 |

## 第二阶段 · 1.2.0 智能出口保护

| 任务 | 预计复杂度 |
|---|---|
| 受保护服务联网状态机 | 高 |
| 限时验证与失效机制 | 高 |
| 固定落地、自动优化中转 | 高 |
| 网络切换及唤醒后重新验证 | 中 |
| 自动恢复与退避重试 | 中 |
| DNS 多端点容灾 | 中 |
| 网络医生主动故障演练 | 高 |

## 第三阶段 · 1.3.0 应用级网络保护

| 任务 | 预计复杂度 |
|---|---|
| 按进程识别应用网络路径 | 高 |
| Claude Code、Codex、IDE 网络诊断 | 中 |
| 专用本地代理入口 | 中 |
| 独立于桌面界面的保护执行能力 | 高 |
| Agent CLI 结构化协议 | 中 |
| 网络诊断报告及脱敏导出增强 | 中 |

应用级保护建议先从专用代理入口和已有 TUN 能力展开，再评估是否值得引入更深层的系统网络扩展。

---

# 六、必须建立的安全不变量

如果采用这些设计，我建议把以下条件加入 NodalRoute 现有的 [INVARIANTS.md](/Users/ziy/Code/ClayCosmos/NodalRoute/docs/INVARIANTS.md) 验证体系。

| 编号 | 必须始终成立的条件 |
|---|---|
| E1 | 默认出口检测结果不能冒充服务专属出口证据 |
| E2 | 用户确认的固定出口不能被自动检测静默覆盖 |
| E3 | 旧配置、旧网络和旧内核的检查结果不能授权新会话 |
| E4 | 检测超时不能无限延长已有联网授权 |
| E5 | 固定落地模式下，自动选路不能改变最终落地 |
| E6 | 用户手动暂停后，后台恢复任务不能自行恢复访问 |
| E7 | 节点切换失败不能报告切换成功 |
| E8 | 代理故障不能使受保护路径自动降级为直连 |
| E9 | 私域 DNS 不得因备用解析器切换而发送给公共 DNS |
| E10 | 保护状态无法确认时，界面不得显示已验证 |
| E11 | 策略收紧时必须明确处理已有长连接 |
| E12 | 订阅更新不能静默改变已经确认的出口身份 |

尤其建议使用现有 Z3 模型、Rust 属性测试和真实 sing-box 回环测试覆盖这些条件。

### 真实环境验收还应覆盖

- Wi-Fi 与手机热点切换。
- 系统休眠后唤醒。
- 出口 IP 在节点名称不变时发生变化。
- 代理服务中断。
- 桌面进程异常退出。
- TUN 独立运行。
- DNS 主解析器故障。
- IPv4 与 IPv6 双栈。
- HTTP/2 长连接及 WebSocket。
- A → B → A 快速切换期间旧检测结果迟到。
- 用户手选节点与自动恢复任务同时发生。

性能方面，严格验证不宜直接高频运行现有完整 AI 评估。建议增加轻量级出口探测，复用近期有效样本，在网络变化时触发复检，并单独测量 CPU、内存、唤醒频率和额外网络请求。

---

# 七、最终产品方向建议

我认为 NodalRoute 可以形成一个非常清晰的产品定位：

**面向开发者与 AI 用户的智能网络管理和出口保护客户端。**

它可以在三个方面建立差异化优势。

| 产品能力 | 用户获得的价值 |
|---|---|
| 智能选路 | 自动找到适合目标服务的线路 |
| 出口稳定 | 保持用户指定的最终出口和地区 |
| 可验证的网络保护 | 告诉用户哪些路径已经确认，哪些仍存在风险 |

其中最值得立即推进的五项是：

1. **修正服务专属出口证据与默认出口混用的问题。**
2. **增加固定 IP、固定地区及节点级出口策略。**
3. **实现固定落地与智能中转的组合。**
4. **完善链式代理应用、验证和回退流程。**
5. **建立受保护服务的故障关闭与自动恢复机制。**

这五项可以充分复用 NodalRoute 现有代码，同时直接改善用户使用 Claude、ChatGPT、Codex 和其他开发工具时的网络稳定性与可预期性。

本次仅进行了源码、测试用例和架构文档的只读分析，未安装运行 Claude-Cage，未进行公网故障实测，也未修改 NodalRoute 代码。以上涉及实际运行效果、安全保证和性能成本的建议，仍需通过实现后的独立验收确认。