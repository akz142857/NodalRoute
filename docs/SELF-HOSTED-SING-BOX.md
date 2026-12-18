# 自建 sing-box 加固清单

适用于自己管理的 sing-box 服务。先确认服务端版本、入站协议、暴露端口和证书更新方式。下文按项目内置的 1.14.9 说明。NodalRoute 的出口保护只约束客户端流量，无法替远端修改防火墙或撤销凭据。

## 先收紧服务器入口

1. 在服务器本机核对监听地址和云防火墙规则，同时检查 IPv4、IPv6。仅对外开放实际使用的业务端口。先验证独立的管理通道和回滚方式，再收紧远程管理来源，避免把自己锁在服务器外。
2. 无需 [Clash API](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/experimental/clash-api.md) 时关闭它。有需要时把 `external_controller` 绑定到环回地址，设置独立的随机 `secret`，通过受控管理通道访问。不要把控制接口、令牌或完整订阅放进公开健康页。
3. [AnyTLS](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/inbound/anytls.md) 和 [Hysteria2](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/inbound/hysteria2.md) 支持用户列表。每台设备独立分配随机凭据。先验证新凭据可以建立连接，再删除旧凭据并验证旧凭据无法建立新连接。

## 在客户端核实节点身份

默认使用受信任证书，核对 `tls.server_name` 与证书名称，保持证书验证开启。不要为消除报错而启用 `insecure`。若需要额外固定证书身份，通过可信管理通道从服务器的公开证书文件获取指纹。无需复制私钥。

| 配置位置 | 所需值 | 轮换注意事项 |
| --- | --- | --- |
| NodalRoute 导入的 AnyTLS / Hysteria2 链接中的 `pinSHA256` | 叶证书 DER 的 SHA-256 十六进制指纹 | 重新签发证书后通常需要同步更新指纹。带指纹的节点会在启用时直连预检，详见[验证与隔离](ANYTLS-HYSTERIA2-VALIDATION.md)。 |
| 原生 sing-box 出站的 [`tls.certificate_public_key_sha256`](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/shared/tls.md#certificate_public_key_sha256) | 证书公钥 SPKI 的 SHA-256，Base64 编码 | 换密钥前可先下发新旧两枚公钥哈希，切换并验证后撤掉旧值。 |

两种值不能互换。可在服务器本机用以下命令分别计算，文件应为待部署的叶证书。

```sh
openssl x509 -in certificate.pem -noout -fingerprint -sha256
openssl x509 -in certificate.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64
```

## 验证和监控

变更前备份配置，用对应版本的 `sing-box check -c config.json` 校验。用测试设备验证新连接、错误凭据拒绝、目标站可达性和实际出口，再逐台迁移。保留旧配置和可用管理通道直到验证完成。

服务器侧分别监控进程可用性、证书到期时间和认证失败次数。客户端通过「网络检测」检查端到端访问，通过「出口保护 → 服务健康」查看上游厂商事件。厂商状态、节点可用性和本机出口是三种不同信号。

## 客户端内置自建节点体检与加固（P0）

在「代理节点」页面右键任意独立代理节点，可手动标记为自建节点并绑定 SSH（`user` / `host` / `port`）。

- **本地持久化与隔离边界**：绑定记录按「本地 `profile_id` + 真实端点（协议、服务器、端口）」保存在本机私有数据目录 `self-hosted-nodes.json`，不随 WebDAV 备份同步，订阅导入或刷新不会触发任何 SSH。所有自建节点 IPC 仅允许主窗口调用，后端对主机、用户名、端口与备份标识做严格校验。
- **系统 OpenSSH 复用与安全参数**：直接调用系统 OpenSSH（`-F none`、`BatchMode=yes`、`StrictHostKeyChecking=yes`、`ForwardAgent=no`、`ForwardX11=no`、`ClearAllForwardings=yes`、`PermitLocalCommand=no`、`ProxyCommand=none`、`ProxyJump=none`、`ControlMaster=no`、`Tunnel=no`），复用本机已有密钥或 `ssh-agent`，NodalRoute 不读取用户私钥，且对超时、输出长度和报错内容做脱敏限制。
- **默认只读安全体检**：面向 Debian systemd 部署，支持单文件 `-c /etc/sing-box/config.json` 及仅含唯一 `config.json`（其余仅证书子目录等非 JSON 文件）的 `-D /var/lib/sing-box -C /etc/sing-box` 部署，支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP + Salamander 自签叶证书）。远端脚本在服务器侧提取白名单摘要（版本、进程隔离、既有 drop-in 内容白名单核验、文件权限、只读防火墙、监听与同机多入站摘要、TLS 摘要、认证摘要），不传输任何密码或私钥。
- **Hysteria2 可信叶证书指纹绑定（Fail-Closed）**：经已验证 SSH 读取受信任目录下的服务端叶证书 SHA-256，并与当前选中节点执行真实 QUIC/Salamander TLS 1.3 握手核验；两者一致且经用户显式确认后才写入本地可信指纹，复用现有 `pinning` 与异常节点隔离逻辑。编译期遇 detour、TLS 不兼容、无效指纹或订阅指纹冲突一律拒绝编译（绝不跳过或静默降级），订阅刷新时保护不会消失；指纹漂移时不自动替换，支持随时撤销；Shadowsocks 节点不套用 TLS。
- **最小范围增量可逆一键加固**：强绑定 5 分钟内新鲜体检与远端 `state_digest`，仅管理 `90-nodalroute-hardening.conf`（仅补充缺失的纯收紧指令，绝不扩大 `CapabilityBoundingSet`、`AmbientCapabilities` 或写权限、不覆盖既有纯加固 drop-in 如 `20-*.conf`、不修改 `config.json` 权限）。既有 `[Service]` drop-in 白名单兼容 `CapabilityBoundingSet=`（空赋值或 `CAP_NET_BIND_SERVICE`）与真正空值的 `AmbientCapabilities=`（含周围空白）；任何非空 `AmbientCapabilities`、`~` 或未知/危险指令在体检与升级评估中一律阻断。预检与执行使用实际 `-D`/`-C`/`-c` 参数，全程通过 `/run/nodalroute-sing-box.lock` 互斥加锁并逐条检查返回码；确认 `systemd-run --on-active` 独立定时器就绪后才写入并重启（预览会明确提示重启将短暂影响同机全部入站节点）。SSH 与选定节点实际转发均复测通过且未超时才解除定时器；失败、超时或断联时不中断正在执行的回滚服务，由立即回滚或服务端定时器恢复，亦支持校验最新备份后手动恢复。绝不修改防火墙、SSH、凭据、其他服务或执行自动升级，遇多实例、额外 JSON 或非白名单 drop-in 内容一律拒绝执行。

## 服务器监控与大模型联合诊断（P1）

在「代理节点」页面右键已绑定 SSH 的自建节点，或打开「自建节点安全管理」面板，可切换至「服务器监控」与「大模型联合诊断」（支持 Shadowsocks 2022 TCP 与 Hysteria2 UDP）。两项功能严格复用 P0 的主窗口限制、真实端点与本地配置绑定及系统 OpenSSH 加固通道，**纯只读**、不安装远端 agent、不写服务器文件、不读取密码或私钥，也不扩大 P0 的任何修改权限。

- **服务器实时监控（只读）**：进入页面或后台绝不自动触发 SSH，仅在用户显式点击「启动监控」或「手动刷新」后按固定只读命令采样；收起面板、切换页签、隐藏窗口、离开节点页或解绑时自动停止采集，并防止请求重叠或迟到/切换后的旧结果覆盖。界面明确区分指标口径与协议族：主机 CPU / 负载与 `sing-box` 进程 CPU、主机内存与进程 RSS / cgroup `MemoryCurrent`、主机主网卡总收发速率（非单入口流量，首次采样及计数器回绕/重启/换 PID/换网卡时显示未知）、`sing-box.service` 状态与进程/主机运行时间，以及入口（SS2022 TCP 已建立连接 vs Hysteria2 UDP 绑定套接字，注明 QUIC 多路复用口径）、`sing-box` 进程与主机全局 TCP/UDP 连接数。
- **大模型联合诊断（只读）**：手动触发，针对 OpenAI/ChatGPT、Claude、Gemini、Antigravity 逐服务交叉比对三层证据：
  1. **官方状态源**：复用内置状态源（OpenAI / Claude Statuspage、Google Workspace & Cloud feeds），明确标注 Google 状态源覆盖边界（Gemini 源仅含 Workspace 与 Vertex AI，不含 AI Studio；Antigravity 源仅含企业版）。
  2. **服务器侧探测**：经只读 SSH 采集 `sing-box.service` 可用性与资源摘要，并仅探测 8 个固定官方 HTTPS 端点（不接受任意 URL、不传凭据、不回显响应体或服务器地址）。
  3. **本机经此自建节点实测与路由证据**：绝不自动切换节点、绝不绕过 AI 出口保护、不凭延迟推断出口；通过 `sing-box` 实时 `/connections` 核实请求确实经过当前选中的自建节点，未核实或经由其他出站的样本绝不归因给本节点。
  诊断结果准确区分「正常可达」「官方事件」「服务器出口」「节点链路」「本地代理/路由」与「不确定」，网页与 API 端点统一区分未经授权 `401`、普通 `403`（禁止访问，无 WAF/地区证据时凭据/权限或策略原因不确定）、`400` 请求错误、`404` 路径不存在、`405` 方法不允许、明确 WAF 挑战（`cf-mitigated`）、明确地区限制及 `429` 限流；`400/404/405` 不判为 `AuthRequired`、宕机或已证实可实际使用，单端点受限不等于全部服务掉线，无本机内核/未经实测时不将本地未测试误判为高置信度本地故障。

## 多服务器集中管理、定期只读安全巡检与升级评估（P2）

在「代理节点」页面顶部工具栏点击「自建服务器」，可打开多服务器集中管理面板，并可在既有单节点管理面板中切换至「升级评估」页签。所有 P2 能力延续主窗口限制、系统 OpenSSH 加固通道与本机隔离持久化边界。

- **多服务器集中管理**：汇总本机所有订阅配置下的已绑定自建节点，严格按 SSH 端点（`user@host:port`，未绑定 SSH 单独分组）聚合，清晰区分 SSH 端点、所属配置、代理节点及真实端点（`protocol://server:port`），展示健康状态、上次/下次巡检时间、活跃异常与远端 `sing-box` 版本。支持一键定位当前配置节点、打开已有单节点管理/升级评估，以及单节点手动只读巡检与「巡检全部」（跨不同服务器受控并发、同服务器串行，保留进行中状态与部分失败汇总）。
- **定期只读安全巡检（逐节点显式启用，默认关闭）**：
  - 仅在用户为单个已绑定节点显式开启并选择周期（15 分钟至 24 小时）后生效，在应用运行期间跨主窗口各页面持续工作。
  - 仅复用后端 P0 只读安全体检与 P1 必要状态监控，**严禁**自动写入服务器、执行加固、切换代理节点或触发大模型联合诊断。
  - **边界保护与防竞态**：退订/更换订阅来源、删除配置、解绑节点、订阅变动导致目标端点或标识变化、以及 SSH 改绑时自动安全停用定期巡检；单节点互斥防并发重叠，SSH 执行前后双重校验绑定/端点/代数并丢弃过期结果；系统休眠或重启后跳过错过的周期，不产生补跑风暴。
  - **本机持久化与去重通知**：巡检策略、脱敏摘要与有限历史（每节点最多 12 条）仅保存在本机私有数据目录 `self-hosted-patrol.json`，不纳入 WebDAV 同步；针对 SSH 离线、服务异常、入站未监听、高危安全风险、安全体检警告（如 `isolation_partial` 及其他 `Warn` 项，独立于远端版本号与项目基线的对比）、证书过期/临期/指纹漂移及资源高负载等有效异常，以稳定去重键展示在集中管理面板，并通过主窗口跨页提示与通知历史（及已授权且窗口隐藏时的浏览器通知，脱敏不泄漏地址或路径）去重推送，并在恢复正常时发送恢复通知。
- **远端内核升级与回滚评估（仅只读计划）**：按前期约定，远程内核升级与回滚的自动执行须在真机验收后实施；当前版本仅提供只读评估与人工计划（对比远端已装版本与项目文档锁定基线 `1.14.9`——明确标注为项目基线而非上游最新版本、输出阻断条件与风险提示、同机多入站/多绑定影响范围、升级前备份与回滚准备、验证步骤及明确未验证项），绝不执行远程二进制下载、写入或重启。
