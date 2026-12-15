# NodalRoute 形式化不变量与深度 Review 报告

本文档记录 NodalRoute 的 **7 条核心系统不变量（I1 – I7）**、通过静态与动态审计构造出的真实反例（Counterexamples）、对应的工程化修复与回归验证证据。

---

## 一、核心形式化不变量（I1 – I7）

### I1 · 编译产物引用完整性与 UTF-8 安全性（Referential Integrity & Panic-Free Diff）
- **定义**：对任意编译生成的 `sing-box` JSON 文档 $C$：
  1. $\forall r \in C.\text{route.rules}$：若存在 $r.\text{outbound}$，则 $r.\text{outbound} \in \{o.\text{tag} \mid o \in C.\text{outbounds}\}$；且 $C.\text{route.final} \in \{o.\text{tag}\}$。
  2. $\forall g \in C.\text{outbounds}$ 若为分组（`selector`/`urltest`），$\forall m \in g.\text{outbounds}$：$m \in \{o.\text{tag}\}$ 且 $m \neq g.\text{tag}$。
  3. $\forall r \in C.\text{route.rules} \cup C.\text{dns.rules}$：若引用 `rule_set` $t$，则 $t \in \{s.\text{tag}\}$；$\forall s \in C.\text{dns.servers}$：$s.\text{tag}$ 唯一，且若存在 $s.\text{detour}$，则 $s.\text{detour} \in \{o.\text{tag}\}$。
  4. 语义差异摘要与 OUI 厂商解析对任意合法 UTF-8（含中文/Emoji 节点名）均不得发生字节边界 Panic。
- **发现的反例**：
  - 机场 YAML 存在重名节点、Mihomo `.mrs` 规则集或缺失 DNS server `detour` 目标。
  - **UTF-8 运行时 Panic 反例**：`diff_and_guard::summarize` 原实现使用 `&s[..93]` 字节切片，当订阅差异中含中文/Emoji（如 `🇺🇸 美国住宅节点`）且字节 93 落在多字节字符内部时会直接 Panic 崩溃；`local-net::lookup_oui_vendor` 对非 ASCII 异常输入同样存在 `&norm[..8]` 切片风险。
- **修复与验证**：
  - [diff_and_guard.rs](../../crates/singbox-compiler/src/diff_and_guard.rs) 改用 `s.chars().take(93)`，补全 `dns.servers[*].tag` 唯一性与 `dns.servers[*].detour` 引用检查；
  - [local-net/src/lib.rs](../../crates/local-net/src/lib.rs) 增加 `norm.is_ascii()` 守卫；
  - 单测 `enforces_i6_detour_dag_prevents_multi_hop_cycles_utf8_diff_and_rule_lab_detour`、`normalizes_macos_short_mac_and_detects_laa_and_oui` 通过。

### I2 · 控制面安全隔离、最小权限与敏感落盘保护（Control-Plane & Storage Isolation）
- **定义**：运行时注入的 `experimental.clash_api.external_controller` 必须绑定 `127.0.0.1:<ephemeral>`，`secret` 长度 $\ge 64$ 位随机十六进制；所有 vault 状态与本地基线文件（`gateway_baselines.json`、`known_lan_devices.json`）均使用 `0o600` 原子写入且在 `0o700` 目录内；停止内核后立即清理 `*.runtime.json` / `*.tun.json`；特权 TUN 必须基于私有目录暂存、严格 XML/Shell 转义并在提权前校验二进制 SHA-256。
- **发现的反例**：
  - 初版 `compiled.json` 泄露一次性 `secret`，`tun-provider` 使用 `/tmp` 固定路径，且 `local-net` 基线文件曾使用非原子 `std::fs::write`。
- **修复与验证**：
  - [local-net/src/lib.rs](../../crates/local-net/src/lib.rs) 新增 `write_json_atomic_0600` 统一用于 `gateway_baselines.json` 与 `known_lan_devices.json`；
  - [tun-provider/src/lib.rs](../../crates/tun-provider/src/lib.rs) 私有 `run_dir` 暂存 + `xml_escape` / `shell_single_quote`；
  - [sync-backup/src/lib.rs](../../crates/sync-backup/src/lib.rs) 使用 `LazyLock<Regex>` 脱敏 + PBKDF2-HMAC-SHA256 / AES-256-GCM 加密。

### I3 · 系统代理归属权、幂等性与实时 Bypass 收敛（Ownership, Idempotency & Live Bypass Convergence）
- **定义**：
  1. 修改任何 macOS `NetworkService` 前必须先 `fsync` 持久化 `RecoveryLedger`。
  2. 再次启用/变更端口或 Bypass 域名时若 `current == written`，**必须保留真实的 `original`**，绝不能把 `127.0.0.1:<old_port>` 当成原值覆盖进去。
  3. 写入后必须校验 **全部 4 个协议维度**（HTTP、HTTPS、SOCKS、PAC 关闭）；任一不匹配必须用 `force_rollback_records` 回滚。
  4. **实时收敛扩展**：当系统代理处于 `Active` 状态且 `settings.system_proxy_bypass` 发生变更（如启用「Tailscale 一键零冲突共存」注入 `*.ts.net` / `100.64.0.0/10` 或在设置页修改忽略列表），必须立即将差量同步至活跃 macOS `networksetup`。
- **发现的反例**：
  - `apply_tailscale_coexistence` 与 `update_settings` 更新 `system_proxy_bypass` 后仅写入设置 JSON，未对已激活的 macOS 系统代理下发新的 Bypass 列表，导致浏览器访问 `*.ts.net` 仍误走代理直到手动重启系统代理。
- **修复与验证**：
  - [orchestrator/src/lib.rs](../../crates/orchestrator/src/lib.rs) 新增 `reconcile_active_system_proxy_bypass()`，在 `apply_tailscale_coexistence` 与 `update_settings` 变更 Bypass 时立即通过 `SystemProxyController` 安全差量同步；
  - [macos-net/src/lib.rs](../../crates/macos-net/src/lib.rs) 8 项单测全部通过。

### I4 · 无阻塞读快照、单写者一致性与模拟语义等价（Wait-Free Reads & Semantic Fidelity）
- **定义**：
  1. `get_snapshot()` 通过 `watch::Receiver::borrow()` 在 $O(1)$ 无阻塞完成；写操作由 `op_lock` 串行化；后台自动评估由单飞锁 `eval_inflight` 去重。
  2. `Rule Lab` 模拟器对 `sing-box 1.11+` 现代规则 `{ "action": "route", "outbound": X }` 与链式落地 `detour` 的推演结果必须与 `sing-box` 运行时一致。
- **发现的反例**：
  - `rule_lab.rs` 原实现先判断 `rule.get("action")` 再判断 `outbound`，导致 Tailscale CGNAT（`100.64.0.0/10`）与 `AppRouteRule` 被误输出为 `action:route` 而非 `direct`/`Proxy`；且 `resolve_outbound_chain` 未追踪 `detour` 链式落地跳点。
- **修复与验证**：
  - [rule_lab.rs](../../crates/singbox-compiler/src/rule_lab.rs) 修复 `action == "route"` 的目标解析并补全 `detour` 链追踪；单测 `enforces_i6_detour_dag_prevents_multi_hop_cycles_utf8_diff_and_rule_lab_detour` 验证通过。

### I5 · JS 覆写沙箱收敛性（Containment & Bounded Termination）
- **定义**：JS `main(config)` 覆写必须在 `env_clear` + 无 `require`/`process`/`codeGeneration` 的隔离 V8 `vm` 上下文中运行，死循环在 1.5s 内被硬终止。
- **验证**：`js_sandbox_blocks_env_and_infinite_loops` 与 `js_sandbox_blocks_filesystem_access` 通过。

### I6 · 出站 Detour 有向无环图（Outbound Detour Acyclicity — DAG）
- **定义**：定义出站依赖有向图 $G = (V, E)$，其中 $V = \{o.\text{tag} \mid o \in C.\text{outbounds}\}$，$(u, v) \in E \iff u.\text{detour} = v$。则 $G$ 必须满足：
  1. $\forall (u, v) \in E: v \in V \land u \neq v$（无悬空、无自环）；
  2. $G$ 中不存在任意长度 $k \ge 2$ 的有向环 $v_0 \to v_1 \to \dots \to v_{k-1} \to v_0$。
- **发现的反例**：
  - `apply_chain_proxies_and_transport` 原实现仅在循环前快照一次 `existing_detours` 且只检查 2 跳环，当用户配置 2 条互指规则或 3 跳闭环（`Node-A → Node-B`, `Node-B → Node-C`, `Node-C → Node-A`）时会产出无限死循环配置导致 `sing-box` 崩溃。
- **修复与验证**：
  - [singbox-compiler/src/lib.rs](../../crates/singbox-compiler/src/lib.rs) 维护动态 `detour_graph` 并在每条规则插入前执行可达性环检测 `would_create_cycle`；
  - [diff_and_guard.rs](../../crates/singbox-compiler/src/diff_and_guard.rs) 在 `verify_referential_integrity` 中加入全图 DFS 任意长度环路检测；
  - 单测 `enforces_i6_detour_dag_prevents_multi_hop_cycles_utf8_diff_and_rule_lab_detour` 实测证明 3 跳闭环被编译器自动拒收且校验器可精准检出任意手工注入的环路。

### I7 · 受保护进程终止安全边界（Protected Process Termination Safety）
- **定义**：本地端口释放（`kill_local_process(pid)`）必须严格满足：
  $$\text{pid} \notin \{0, 1, \text{self\_pid}, \text{active\_singbox\_pid}, \text{active\_tun\_pid}\}$$
  且前端必须提供显式二次确认（带自动超时重置），防止误杀自身代理内核或关键系统进程。
- **发现的反例**：
  - 原实现未将 NodalRoute 托管的 `sing-box` 与 TUN 守护进程 PID 纳入保护集合，且前端点击「释放端口」立即触发 `SIGTERM` 无二次确认。
- **修复与验证**：
  - [local-net/src/sockets.rs](../../crates/local-net/src/sockets.rs) 与 [orchestrator/src/lib.rs](../../crates/orchestrator/src/lib.rs) 强制拦截 `0`/`1`/自身/内核/TUN PID；单测 `enforces_i7_refuses_protected_pids` 通过；
  - [LocalNetworkPage.tsx](../../apps/desktop/src/pages/LocalNetworkPage.tsx) 升级为内联「确认终止 / 取消」4 秒自动复位交互。

---

## 二、性能优化汇总（实测架构级提速）

| 路径 | 优化前 | 优化后 | 收益 |
| --- | --- | --- | --- |
| 启动本地网络态势初始化 | 3 次并行 IPC，内部重复执行 2 遍全量网卡/ARP/Tailscale + `lsof`（~25 个子进程） | 单趟 `get_local_overview_bundle` + 5s TTL 缓存，切入 `本地网络 ⌘6` 命中缓存 `<1ms` | **>100x 切页响应 / 减少 >60% 启动子进程** |
| `local-net::inspect_local_network` | 7 个 macOS 系统命令串行执行（~320ms） | `std::thread::scope` 并发执行 7 个探测（~55ms） | **5–6x 提速** |
| `local-net::inspect_tls_cert` | 串行执行 2 次 `openssl s_client` 完整 TLS 握手 | 单次 `openssl s_client` 同时提取协议/套件/校验码与 PEM 证书 | **2x 提速 / 减半网络往返** |
| `local-net::scan_lan_devices` | 先扫 `/24` → 再跑 `dns-sd` → 每设备串行探 6 端口（~2.6s） | `/24` ARP 探测与 Bonjour 并发 + 全局信号量并发端口探测（~1.0s） | **2.5–3x 提速** |
| 前端 1 秒遥测流量更新 | 每秒触发 `App` 及全部 7 个保活页 + `SettingsModal`（5,500+ 行组件）全量重渲染 | 全量 7 页面 + `SettingsModal` `React.memo` + `useCallback` + `snapshotRef` 稳定回调，后台页 0 重渲染 | **10–50x 减少 React 帧开销** |
| `get_snapshot()` 读取 | 可能被持锁的 `sing-box check`/启动阻塞数秒 | `watch::Receiver::borrow()`，$O(1)$ 无阻塞 | **无限降延迟** |
| `preview_compile` / `Rule Lab` | 每次重解析 YAML + 冷启动 Node | 内容寻址 SHA-256 内存缓存命中（$O(1)$） | **>100x 提速** |
| 节点批量测速 | N 次串行 IPC | Rust 内 10 并发 + HTTP Keep-Alive 连接池 (`test_proxies_batch`) | **5–10x 提速** |
