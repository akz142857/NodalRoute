# 跨订阅服务出口显式授权评审记录

2026-12-22 · [修订后的设计](SERVICE-ROUTING-AUTHORIZATION.md) · [既有验收边界](SERVICE-ROUTING-VALIDATION.md)

**决定　暂缓产品开发，保留技术研究。** 用户需要单独撤销 B1 且 A1 保持受保护。现有技术能表达两条出口和不同的域名规则，但没有证据证明只有获批服务能使用 B1，也没有实现跨故障的独立撤销。旧保护不变，不开放新增端点。

## 1. 评审依据

Agy 以只读方式独立评审了完整初稿及保护编排、服务证明、TUN 启动、PF 助手和服务规则编译的源码节选。Codex 逐项核对本地仓库、上游版本源码和安装的二进制，决定采纳范围。Agy 未直接操作系统保护。基线为 `fc295b9`，初稿为当时未提交的工作区文件，SHA-256 为 `04f2e4b7554d76c067355110a9c941bc39bbd17ebbed8305c2eb851a750276e0`。

文中的「阻断」表示不能按提案开放新增权限。以下反例针对拟议组合，不能据此认定已发布版本发生了泄漏。

## 2. 发现、证据和处理

### R1 · 阻断 · 现成拨号接口不能证明 B1 的独立主体

原方案将独立系统用户、签名助手、固定目标转发组件和会话租约同时列入开发。每个组件都带来权限、撤销、更新和卸载成本，最关键的首跳接口却没有成立。

- [Trojan 出站](https://github.com/SagerNet/sing-box/blob/v1.14.9/protocol/trojan/outbound.go#L47-L83)通过 [DialerOptions](https://github.com/SagerNet/sing-box/blob/v1.14.9/option/outbound.go#L80-L112) 创建拨号器。[detour](https://github.com/SagerNet/sing-box/blob/v1.14.9/common/dialer/dialer.go#L46-L64)将拨号交给另一个出站。选择另一个出站或网络接口，不能证明外连套接字由独立 UID 创建。
- [protect_path 的调用位置](https://github.com/SagerNet/sing-box/blob/v1.14.9/common/dialer/default.go#L158-L161)及[本机依赖版本实现](https://github.com/SagerNet/sing/blob/46da6330808e/common/control/protect_unix.go)显示，内核传出已有套接字的描述符并等待回应。没有从助手接收新套接字替换原连接的步骤。macOS 本机 `pf.conf(5)` 的 `user` 条目说明身份与套接字创建有关。转交描述符不能据此获得新的 PF 所有者。
- [当前 PF 规则](../crates/tun-provider/src/kill_switch.rs)允许符合端点条件的 root 套接字。其他未改写系统的特权程序与恶意管理员是两个不同反例。排除管理员主动破坏系统，仍不能忽略其他进程使用新权限。

**处理**　移除「先建系统账号和常驻代理」的开发承诺。保持对新增权限的隔离要求。未找到满足要求的通道时停止，不把增加普通 root 放行项包装成服务专属授权。

### R2 · 阻断 · 主体一致不能证明调用意图

[Clash API 服务](https://github.com/SagerNet/sing-box/blob/v1.14.9/experimental/clashapi/server.go#L112-L129)共用认证入口。[按出站测速](https://github.com/SagerNet/sing-box/blob/v1.14.9/experimental/clashapi/proxies.go#L215-L248)能直接使用指定出站。这与受管内核的正常服务请求具有相同进程身份。单看签名、PID、UID 或「未加入全局组」都不能证明请求来自服务规则。只放行 HTTP GET 同样不够。

完全关闭外部控制器又会失去 [verify_tun_live](../crates/orchestrator/src/service_routing.rs)、[ServiceProof](../crates/orchestrator/src/protection_service.rs) 和 [protection_status](../crates/orchestrator/src/protection.rs) 需要的实时证据。配置文件摘要不能替代运行模式、实际选择和出站状态。

**处理**　校验服务流量与控制接口两条路径。实验先确认能否在保留必要运行证据的同时隔离控制接口。若需中介，只输出类型化状态，禁止转发任意 HTTP、标签或 URL。原始接口仍可被普通本地进程调用时不通过。不能删掉核验换取通过。

### R3 · 阻断 · 域名匹配与实际目标可能分离

[域名正则实现](https://github.com/SagerNet/sing-box/blob/v1.14.9/route/rule/rule_item_domain_regex.go)优先使用元数据中的域名，否则才使用目的域名。[路由流程](https://github.com/SagerNet/sing-box/blob/v1.14.9/route/route.go#L573-L602)还可能引入反向映射。[本地编译器](../crates/singbox-compiler/src/lib.rs)的嗅探设置不能作为真实目的已核实的证据。授权域名提示与原始目标、最终代理请求不一致是必须覆盖的反例。是否能在具体配置下形成错误转发尚未实测。

**处理**　先证明受管 DNS 或明确域名请求、匹配依据和上游实际目标的一致性。单独的 SNI、Host、反查缓存或共享 IP 不能授权。冲突时拒绝。客户端、账号和服务提供商身份不在保证范围。若内核不能保留或约束目标来源，停止服务级强隔离方案。

### R4 · 高 · 外层 TCP 不能证明内层只承载 TCP

[build_per_service_rules](../crates/singbox-compiler/src/service_routing.rs)主要按域名和模式选路，原规则没有本提案要求的逐服务 TCP 限制。[Trojan 的报文处理](https://github.com/SagerNet/sing-box/blob/v1.14.9/protocol/trojan/outbound.go#L171-L202)说明仅检查节点物理 TCP 端口不足以推断内部业务协议。不能据此断言每个 UDP 请求都会被转发。

**处理**　授权规则只接受 TCP，同时限制出站网络类型。对已识别目标先拒绝 UDP，再放行合格 TCP，其余命中目标的流量终止拒绝。保持 DNS 接管、显式阻断和防直连优先级。需通过真实 UDP、QUIC 与撤销后回归。

### R5 · 阻断 · 冷启动和恢复没有共享的可信提交点

[现有 TUN 启动器](../crates/tun-provider/src/lib.rs)通过系统授权执行脚本。受检启动拒绝已有 PF 标记。[PF 助手](../crates/tun-provider/src/pf-session.sh)启用时检查正在运行的 TUN，失败清理路径包含 release。原提案要求先建立整机阻断，再启动 TUN。两者不能靠串联旧命令直接实现。另有端口冲突、网络依赖和启动超时导致用户离线的风险。

**处理**　区分首次可能改变系统过滤的写操作前后，写入结果不明也按已触及保护处理。先验证离线恢复与授权收缩能力，再允许研究冷启动。现有脚本没有证明调用者和计划绑定。签名特权助手是候选基础设施，独立评审成本与退出机制。不能先做产品入口再要求用户承担断网风险。

### R6 · 阻断 · 收缩规则不等于撤销完成

[PF 会话脚本](../crates/tun-provider/src/pf-session.sh)的所有权检查要求状态表为空，规则替换后还要更新记录。第三方状态、读回失败、守护任务重用旧规则、已有长连接和已入队数据均影响判断。不能从 `no state` 或一次写入成功推出端到端立即断流。

**处理**　先拒绝新请求并使旧授权永久失效，再关闭存量连接、收缩锚点、核对实际状态和恢复来源。区分本机最后发送时间与远端最后接收时间。Agy 提出的 200 ms 缺少基线，不能当安全宽限期。撤销确认后仍有新发包或旧授权复活均不通过。无法确认时显示未核实。

### R7 · 阻断 · 旧版能误认或直接解除新会话

[旧版兼容判断](../crates/orchestrator/src/protection.rs)在解析不到策略时，可能通过 `live` 中的单节点摘要识别旧会话。撤销 B1 后恰好可能恢复相同规则。[旧策略结构](../crates/tun-provider/src/protection.rs)对附加字段不保证拒绝。另一个更危险的路径是 [panic_reset](../crates/orchestrator/src/lib.rs) 及旧助手的 `release`，并不依赖上述策略已被识别。仅改变版本号或另设目录不足以隔离旧写入者。

**处理**　识别、启动、规则替换、解除、卸载和紧急恢复分别验证。需有跨版本互斥和实际写入隔离，同时保留用户明确执行的离线紧急恢复。用支持范围内的真实旧版本交叉测试。在无法阻止旧程序无意覆盖或遇到故障无法恢复时禁止发布。

## 3. 本轮可复核的离线检查

在本机 macOS arm64 使用安装包内 `sing-box version`、`go version -m` 和 `sing-box check --disable-color -c stdin`。版本 1.14.9，二进制 SHA-256 为 `01a402ebcd41af1ded057c27ac55c35f561d8a9ba98522b9c98b07bb0b2314cc`。Go 模块信息中 sing 依赖修订为 `46da6330808e`。上游同版本源码用于解释观察，未证明本机二进制逐字对应上游构建。

| 输入 | 实际结果 | 能说明什么 |
|---|---|---|
| 固定测试 IPv4 的 Trojan，TCP、TLS、无实际凭据 | 通过 | 配置对照 |
| 分别加入 `uid`、`user_id`、`dialer_uid` | 3 项均报未知字段 | 不能通过这三个出站字段指定 UID |
| 加入 `routing_mark` | 初始化失败，提示仅支持 Linux | 不适用于这台 Mac |
| 分别加入 `protect_path`、`bind_interface`、指向本地测试出站的 `detour` | 3 项均通过 | 仅确认接受参数 |
| A1、B1 两个 TCP Trojan，目标域名先拒绝 UDP、再匹配 TCP、最后拒绝，默认 A1 | 不配置 Clash API、仅指定默认全局模式均通过 | 规则语法可表示，未验证网络行为 |
| 上一组加入 `experimental.clash_api.read_only` | 报未知字段 | 不能用此字段取得只读控制器 |

共 11 组，6 组被接受，5 组按表中原因被拒绝。输入只使用文档保留地址和虚构域名，无真实订阅或凭据。没有执行内核转发、管理员授权、真实 PF 变更或故障注入。

## 4. 对 Agy 建议的取舍

- **采纳**　暂缓立项，撤下按功能同时交付多个特权组件的计划，先验证控制器、目标归属、业务协议、撤销和旧版本。原有三种保护模式保持不变。
- **部分采纳**　独立评估最小可信的授权和撤销执行者。系统服务注册、签名或 IPC 技术选型均不能单独证明调用者或流量意图。先写必要条件，再决定是否值得独立建设。
- **不采纳**　直接增加 root 端点放行、用磁盘摘要替换实时证明、主路径验证失败后自动解除已写入的整机阻断、用固定毫秒阈值证明无泄漏。这些会降低初稿的安全要求或缺少实测依据。
- **排期判断**　Agy 粗估的 5–7 人日只能参考小规模探索，未包含获得隔离设备、签名基础设施、版本兼容和故障恢复的成本。先做最便宜、能否定路径的检查。没有技术依据时不承诺交付日期。
