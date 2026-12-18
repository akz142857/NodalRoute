# 出口保护

从侧栏、菜单栏图标的右键菜单或命令搜索打开，也可按 `⌘9`。全局概览没有新增板块。

## 使用时会发生什么

| 模式 | 所选服务将直连或无法确定只走代理 | 如何处理 |
| --- | --- | --- |
| 提示（默认） | 根据代表域名推演提醒，维持原分流 | 检查分流、策略组与服务范围 |
| 确认 | 内核先拒绝匹配的新连接 | 修正路径，或仅对一项服务放行 5 分钟，再回原应用重试 |
| 拦截 | 内核拒绝匹配的新连接，不提供临时放行 | 改用只含代理节点的策略组，或主动更改保护策略 |

临时放行会影响所有通过该内核访问这项服务的应用，不限定单个进程或请求。放行不修改原分流规则，也不重发已拒绝的请求。重载内核会断开现有连接，应用会先征求确认。新策略和当前生效策略不一致时，页面提示重新应用。

网络评分、IP 信誉、访问挑战或延迟不能说明账号会被限制。当前会话内检测到出口 IP 变化时只提醒。此功能无法预测服务商风控，也不检测代理节点之后的实际转发行为。

## 服务健康

在保护摘要下展开「服务健康」。出口保护只查询大模型相关的公开状态源，按下表分开统计 5 项。每项最多展示 3 条未结束事件和 6 个受影响或维护中的组件。点击服务名会用系统浏览器打开官方页面。

| 服务 | 数据范围 |
| --- | --- |
| [OpenAI / ChatGPT](https://status.openai.com/) | OpenAI 官方整体状态、异常组件及事件 |
| [Anthropic / Claude](https://status.claude.com/) | Claude 官方整体状态、异常组件及事件 |
| [Gemini · Workspace](https://www.google.com/appsstatus/dashboard/products/npdyhgECDJ6tB66MxXyo/history) | Workspace 状态看板中标为 Gemini 的事件 |
| [Gemini API · Vertex AI](https://status.cloud.google.com/products/Z0FZJAMvEB4j3NbCJs6B/history) | Google Cloud 的 Gemini on Agent Platform，原名 Vertex Gemini API |
| [Antigravity · Enterprise](https://status.cloud.google.com/products/hZpxrZf6wIdajCN6y30V/history) | 仅覆盖 Google Antigravity 企业版。个人版可在网络检测中检查本机连通性 |

[Google AI Studio / Gemini Developer API](https://aistudio.google.com/status) 提供官方页面入口，需手动查看，不计入统计。Google 的自动监控按[云产品目录](https://status.cloud.google.com/products.json)和 [Workspace 产品目录](https://www.google.com/appsstatus/dashboard/products.json)中的产品 ID 匹配未结束事件。没有活动事件仅表示未见相关官方通报。网络检测的完整看板另外保留原有的开发和网络服务。

- 保护页默认收起。展开后按需查询，默认每 5 分钟更新，可改成每 15 分钟或仅手动。收起、离开或隐藏窗口后，该页暂停轮询。网络检测的 AI 评估页共用同一路由的状态结果和本次会话的刷新周期。切换线路后清空旧结果，仅手动模式下请点击「立即刷新」。耗时为状态页请求时间。
- 查询使用当前代理端口，实际出口取决于分流规则。没有代理端口时，策略允许才会直接请求。系统浏览器打开的页面走浏览器自己的网络设置。
- “正常”表示厂商报告整体正常或未通报进行中的中断，仍可能有持续观察中的事件。“未知”表示无法确认，如超时、请求被拦截或响应格式有误。若整次刷新失败，保留上次结果并标明失败。看板不会更改保护策略或节点选择。
- 例如 ChatGPT 无法打开时，先查看 OpenAI 是否通报相关组件异常，再到「网络检测」检查本机端点和出口。官方通报不能证明本机访问成功，单个状态页打不开也无法证明服务中断。

## 如何看出口检测结果

「预计路径」用代表域名推演配置。「出口实测」列出实际采样的主机、时间和地址族。例如 Claude 网页的 `claude.ai` 与 API 的 `api.anthropic.com` 可以走不同线路。网页出口只代表当次网页采样，API 请求仍需在「网络活动」中核对连接。

- Claude 和 ChatGPT 分别采样 `claude.ai` 和 `chatgpt.com`。请求超时、重定向或缺少有效公网 IP 时显示未确认。可从网络检测的服务详情重新检测。
- Gemini、Antigravity 当前没有独立出口样本。仍可查看各端点的可达性与延迟。通用出口、DNS 和 UDP 检查单独展示。历史列表中的 IP 来自通用检测。
- 变化提醒只比较同一运行实例、路由代次、服务、主机和地址族的有效代理样本。临时缺失不替换上次有效值，切换线路后重新建立比较基准。检测结果不会签发临时放行，也不会更改保护模式。

## 范围和边界

- 只覆盖经过当前内核且能匹配到服务域名的新连接。绕过代理、只看到 IP 的连接以及目录以外的主机无法按这份域名策略保护。Google 共用登录域名不参与拒绝。完整目录见页面的「为什么会被拦截？」。
- 内核依据实际路由条件判断。若选择器或自动测速组中存在直连、未知类型、空组或循环引用，即使当前成员是代理，也无法保证下次仍走代理。只认出站类型和组成员，不凭节点名称判断。
- 路由推演取每项服务的一个 HTTPS 主机。进程、端口、远程规则和子域名都可能改变实际结果。只有内核日志中的连接标识、受保护域名与本次注入的拒绝规则序号一致，才显示实际拦截。事件可能来自应用自身的探测。日志缺失、格式变化或关联超时会漏记提醒，不影响规则执行。
- 单项临时放行通过本次内核专用的模式名生效，切换前后要核对控制接口。到期、手动结束、手动切换节点、切换分流模式或收到网络变化事件时收回，并尝试关闭该服务的存量连接。控制接口失联时显示待核实并重试。重启不会复用此前的放行。
- TUN 守护进程可以独立于界面运行。TUN 下「确认」和「拦截」都会拒绝风险连接，不签发临时放行。支持在线更新的 TUN 会话可直接修改保护方式和服务范围。修改只影响新连接，已有连接继续使用原路径。需要立即结束旧连接时，请在网络活动中关闭它。
- 应用通过 [sing-box 本地规则集](https://sing-box.sagernet.org/en/docs/configuration/rule-set/) 更新受保护域名。更新前后，应用会向本地代理发送带版本标记的 `.invalid` 请求。两条检查规则都会拒绝请求，应用根据命中规则和连接 ID 确认版本。更新失败会尝试恢复旧规则。无法核实版本时，界面会提示检查 TUN。旧会话或禁用日志的配置可能只能查看当前策略。
- 设备策略单独保存在应用私有目录的 `ai-exit-policy.json`。会话提醒只在内存保留最近 20 项，实际拒绝事件按服务在 15 秒内合并。保护事件不包含原始网址、消息内容、凭据或出口 IP。内核原有日志由独立的日志策略管理。

## 验证

`cargo test --workspace --offline` 覆盖默认值、存储、过期写入、路由顺序、组成员和域名边界。具备本机内核时可执行以下测试。

```sh
NODAL_ROUTE_TEST_SING_BOX="$(command -v sing-box)" cargo test -p orchestrator --offline --test exit_protection -- --include-ignored
NODAL_ROUTE_TEST_SING_BOX="$(command -v sing-box)" cargo test -p orchestrator --offline real_tun_ -- --ignored --test-threads=1
```

测试使用临时目录、独立端口和回环接收端，按接收端是否真的收到连接判定结果。TUN 配置通过预检后，测试用回环入口代替虚拟网卡，验证新连接拦截、旧连接持续传输、保存失败回滚和规则文件不一致时的提示。桌面交互测试在 `scripts/desktop-smoke.py` 中使用模拟 IPC。

## 设计参考

[LuLu](https://objective-see.org/products/lulu.html) 的限时授权和明确提醒适合降低误操作。实际执行使用 [sing-box 的路由动作](https://github.com/SagerNet/sing-box/blob/testing/docs/configuration/route/rule_action.md)，并根据 [模式管理器](https://github.com/SagerNet/sing-box/blob/testing/experimental/clashmode/manager.go) 的模式注册与缓存行为，在应用切换后读回校验。
