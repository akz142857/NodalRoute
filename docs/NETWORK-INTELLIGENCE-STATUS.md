# NodalRoute 智能网络首版实施与验收

2026-12-16 · macOS Apple Silicon · 真实内核 sing-box 1.14.9

[开发方案](NETWORK-INTELLIGENCE-PLAN.md)中的 A 至 E 已有可运行的首版，F 到离线兼容性检查。**本版可进入受控试用。** 生产无损热更新、跨网组网、完整自动修复和内嵌客户端还没有通过发布验收。现有概览顶部布局保持原状。

[新增功能复查记录](NETWORK-INTELLIGENCE-REVIEW.md)包含后续修复、性能分项对照和验证边界。

## 本轮集成结果

| 证据 | 结果 |
| --- | --- |
| Rust 工作区，含默认忽略的集成测试，单线程 | **123 通过，0 失败，0 跳过**。其中包含模拟数据、真实内核回环和只读 macOS 检查。 |
| Clippy 全目标，警告视为错误 | 通过 |
| TypeScript、Vite 生产资源与 Tauri 调试构建 | 通过 |
| Chromium 与 WebKit 浏览器界面回归 | 通过。覆盖中英文、明暗外观、窄宽窗口、确认和取消、过期请求、私域场景、托管样例与离线检查。IPC 使用模拟数据。 |
| Z3 | 17 个预期结果一致，其中 9 个模型找不到违规状态，8 个较弱假设或竞态模型有反例。 |

## 从哪里体验

| 入口 | 已实现的操作与边界 |
| --- | --- |
| 网络活动 → 分流推演 | 选择配置，输入目标、协议与端口，查看推演结果、实际连接、采样时间及路由和 DNS 文件摘要。推演读取本机内核，不访问目标。只有确认实测才单独发送 HTTP(S) HEAD，不跟随跳转，不附带出口查询。直连仍可能经过 TUN。 |
| 分流覆写 → 规则集 | 选取当前配置中的单个 HTTPS 二进制规则源，填写正反样例并确认信任。检查通过后可决定应用或回退。若正在运行，需要确认重载，既有连接可能中断。可选每天检查并暂存新版。 |
| 分流覆写 → 开发依赖 | 一键填入可编辑的 GitHub、软件包仓库等域名，默认仅针对当前订阅。缺少对应策略组时禁止保存。既有用户规则不自动迁移。 |
| 网络检测 → AI 评估与智能守护 | 查看各服务近期情况、是否已确认路径、候选与建议原因。自动切换按组单独授权。旧自动开关本身不能开启新行为。 |
| 偏好设置 → DNS 设置 | 在不同命名场景间切换，支持多组后缀和解析器。先保存，再重载内核或重启 TUN。网络变化可提醒检查场景，不按 SSID 自动选择 DNS。 |
| 本地网络 → Tailscale 组网 | 检查外部客户端、路由前缀、代理绕过和 MagicDNS，查看多次连接路径。可手动检查内嵌配置兼容性，不会创建网卡或登录账号。 |
| 网络活动 → 网络医生 | 检查接口、本机监听、代理归属、DNS 配置和指定虚拟网卡。补充可得的私网、规则异常和近期服务受限证据。只有存在本进程可确认的残留设置时才提供恢复计划。 |

## 实测结果与缺口

### A · 分流与更新

- [分流推演与观测](../crates/orchestrator/src/diagnostics.rs)按会话、网络代次、主机、端口、协议、可选进程和最近五分钟匹配。缺少证据、目标并发、过期、不同配置或 TUN 连接不可读时保留不确定状态。连接链不能证明 DNS 查询的实际去向。二进制规则内容不靠顶级域名猜测。
- [真实内核路由回归](../crates/orchestrator/tests/integration_e2e.rs)用三个本机 HTTP 接收端分别承接 AI、直连、全局代理。四次切换按 AI → 直连 → 全局代理 → AI 命中，内核活动连接链首项和推演一致。测试接收端未转发 CONNECT。
- [规则托管](../crates/orchestrator/src/managed_rules.rs)采用按配置隔离、内容寻址的文件和版本记录。限制为 16 MiB，拒绝重定向。需指定代理的来源预检运行配置、目标与策略组，混合端口本身不算出口证据。无法判断时保留内核管理。自动更新只暂存候选，应用前再次核对样例、版本、内核和代次。SHA-256 用于内容核对，不提供发布者身份保证。
- [本机 HTTPS 测试](../crates/orchestrator/src/managed_rules/tests.rs)验证条件请求、超时、重定向、下载上限、写入失败与操作作废。[真实内核测试](../crates/orchestrator/tests/managed_rules.rs)在同一 PID 下替换单文件，旧样例、新样例、对照三条新连接的实际出口从 BAA 变为 ABA，恢复后回到 BAA，已建立连接仍可传输。受控重载另测坏文件、错误样例和回退。
- **发布限制**　真实用户配置没有安全、通用的逐次命中证明。产品中保留确认重载，不启用同 PID 静默替换。隔离样例通过只证明候选可用。需继续验证规则文件替换中断、系统断电、恢复失败、不同内核版本、第三方规则许可与实际下载路径。

### B · AI 质量与选路

- [守护决策](../crates/orchestrator/src/ai_guard.rs)隔离策略、配置、网络、节点和服务。只有实际观测的专属、扁平且不中断已有连接的选择组参与。成员在最近 30 分钟需有至少三个有效样本，最近十分钟有新样本，均分至少领先十分并达标。冷却 180 秒，每小时至多两次尝试。多义归因、未知自定义目标、共享组或仅授权/限流问题不自动切换。
- [回放与实测](../crates/orchestrator/src/ai_guard/tests.rs)用合成历史验证选择条件，真实内核与两个回环代理验证切换、回读、独立对照、长连接、503 后回退和手选优先。人工选择与自动执行并发时，过时结果不得再覆盖用户选择。
- **发布限制**　未用真实 AI 账号或公网服务做对照，也没有实测长期误切率。桌面测试中的分数和候选数据为模拟样本。

### C、D · 私域 DNS 与外部 Tailscale

- [DNS 场景](../crates/singbox-compiler/src/internal_dns.rs)按域名标签和最长后缀匹配，未激活场景独有域名拒绝解析与连接。覆盖引导依赖、重复后缀、国际化域名和场景缓存隔离。系统预设不再隐式刷新全机 DNS 缓存。
- [三台回环解析器](../crates/singbox-compiler/tests/private_dns.rs)覆盖两个场景、UDP/TCP、A/AAAA、NXDOMAIN、超时、FakeIP 与私域业务连接。测试中公共对照解析器收到的私域查询为零，默认代理陷阱收到的私域连接为零。只覆盖实际进入内核的流量。
- [外部客户端检查](../crates/local-net/src/tailscale.rs)识别直连、Peer Relay、DERP、未知或失败，检测前缀重叠与出口节点。切换网络后不接收先前代次的缓存结果。实机只读检查确认外部客户端在线，当时未启用出口节点，检查前后 macOS 代理服务列表一致。测试使用临时空配置，提示的兼容性警告不能代表用户正在运行的配置。
- **发布限制**　需在两台授权设备上验证 TUN 提权、CFNetwork 实际绕过与 PAC、双栈、MagicDNS、子网服务、跨 Wi-Fi、睡眠唤醒和退出恢复。首版没有全机无冲突保证。

### E · 诊断与恢复

- [网络医生](../crates/macos-net/src/doctor.rs)在读取失败时显示未知。仅检测有 DNS 服务器不代表能解析。监听端口接受 TCP 也不能证明目标服务正常。其他 VPN 的同前缀网卡不计为本应用的接口。
- 继续使用已有内核退出监护和恢复账本。手动恢复仅在内核已停、无 TUN、账本属于本进程、写入值仍一致且原端口无监听时提供。60 秒一次性计划使用单调时间和墙钟双重过期检查。确认时重新读服务与账本，并使用原恢复器逐项回读。失败保留恢复材料。单个服务的 403/429 或验证挑战不触发全机重置。
- [模拟系统测试](../crates/macos-net/src/lib.rs)验证第二项服务被外部改写、PAC/HTTPS/绕过变化、服务 ID 更换、读取失败、回读不一致、重复恢复。真实系统仅做只读观察。仍需真机覆盖管理员取消、重启、权限撤销及外部应用在最后一次读取与系统写入间抢写。
- [Z3 模型](../scripts/check-invariants.py)增加 I10、I11。只比较端点时，A → B → A 可误接收旧响应。假定代次单调且不回绕，检查代次可排除此反例。墙钟回拨会误延长计划有效期，单调期限可阻止。模型覆盖单步状态转换，不证明操作系统写入原子性。

### F · 内嵌 Tailscale

离线检查使用注册内核的私有临时副本，核对 SHA-256，先验证空配置通过与故意无效配置被拒，再检查无系统接口的 Tailscale endpoint。1.14.9 实测通过，登记摘要被篡改时拒绝。没有启动内嵌网络进程、接收凭据或连接控制服务。

按方案，外部客户端仍为默认。完整试点还需要真实用户需求或明确私有部署目标、专用账号和两台设备。官方控制服务和 Headscale 都尚未通过登录、重连、撤销和双设备访问验收。

## 复验入口

在仓库根目录使用本地可信的含 Tailscale 支持的 sing-box。以下测试以临时目录和回环服务为主，单独列出 macOS 真实状态只读检查。需要已有的 Rust 和前端依赖、Python Playwright 浏览器、OpenSSL 与 Z3。

```sh
export NODAL_ROUTE_TEST_SING_BOX="$HOME/Library/Application Support/NodalRoute/cores/sing-box-1.14.9"
cargo test --offline --workspace -- --include-ignored --test-threads=1 --skip macos_coexistence_read_only
cargo test --offline -p orchestrator --test integration_e2e macos_coexistence_read_only -- --ignored
cargo clippy --offline --workspace --all-targets -- -D warnings
pnpm --dir apps/desktop build
cargo build --offline -p nodalroute-desktop
python3 scripts/check-invariants.py
python3 scripts/desktop-smoke.py /tmp/nr-chromium
BROWSER=webkit python3 scripts/desktop-smoke.py /tmp/nr-webkit
```

浏览器回归使用模拟 IPC。尚未做原生窗口逐项操作、发布签名、两周外部试用、八小时稳定性或发布构建的资源基线对照。
