# 0Route 形式化不变量与深度 Review 报告

本文档记录 0Route 的 5 条核心系统不变量、构造出的反例（Bug），以及对应的工程化修复与验证证据。

---

## 一、核心形式化不变量（I1 – I5）

### I1 · 编译产物引用完整性（Referential Integrity）
- **定义**：对任意编译生成的 `sing-box` JSON 文档 $C$：
  1. $\forall r \in C.\text{route.rules}$：若存在 $r.\text{outbound}$，则 $r.\text{outbound} \in \{o.\text{tag} \mid o \in C.\text{outbounds}\}$；且 $C.\text{route.final} \in \{o.\text{tag}\}$。
  2. $\forall g \in C.\text{outbounds}$ 若为分组（`selector`/`urltest`），$\forall m \in g.\text{outbounds}$：$m \in \{o.\text{tag}\}$ 且 $m \neq g.\text{tag}$。
  3. $\forall r \in C.\text{route.rules}$ 或 $C.\text{dns.rules}$：若引用 `rule_set` $t$，则 $t \in \{s.\text{tag} \mid s \in C.\text{route.rule\_set}\}$。
- **发现的反例**：
  - 机场 YAML 存在重名节点或文本格式 `rule-providers` 时，原转译器会生成重复 tag 或悬空 `RULE-SET` 引用，导致 `sing-box check` 报错。
- **修复与验证**：
  - [clash_translator.rs](file:///Users/ziy/Code/ClayCosmos/0Route/crates/singbox-compiler/src/clash_translator.rs) 对重名出站自动去重、双阶段校验组内引用、过滤悬空 `RULE-SET` 并补充 `nameserver-policy` 映射。
  - [diff_and_guard.rs](file:///Users/ziy/Code/ClayCosmos/0Route/crates/singbox-compiler/src/diff_and_guard.rs) 提供形式化验证器 `verify_referential_integrity`，单测 `clash_translator_enforces_referential_integrity_on_messy_inputs` 通过。

### I2 · 控制面安全隔离（Control-Plane Isolation）
- **定义**：运行时注入的 `experimental.clash_api.external_controller` 必须绑定 `127.0.0.1:<ephemeral>`，`secret` 长度 $\ge 64$ 位随机十六进制；`last_known_good.json` 与导出的诊断包不得包含 `secret` 或原始节点 `uuid`/`password`。
- **修复与验证**：
  - `singbox-manager` 每次启动动态绑定空闲端口与 256-bit 随机 `secret`；`sync-backup` 使用预编译 `LazyLock<Regex>` 对日志和配置执行字段+正则脱敏。

### I3 · 系统代理归属权与幂等性（Ownership & Idempotency）
- **定义**：
  1. 修改任何 macOS `NetworkService` 前必须先 `fsync` 持久化 `RecoveryLedger`。
  2. 若已有未关闭账本记录且 `current == written`，再次启用/变更端口时**必须保留真实的 `original`**，绝不能把 `127.0.0.1:<old_port>` 当成原值覆盖进去。
  3. 写入后必须校验 **全部 4 个协议维度**（HTTP、HTTPS、SOCKS、PAC 关闭）；任一不匹配必须用 `force_rollback_records` 还原回真正的 `original`。
  4. 正常退出/恢复阶段，若 `current != written`，绝不覆盖外部工具（如公司 VPN）的值，必须上报 `ProxyConflict`。
- **发现的 2 个真实反例**：
  1. 连续两次调用 `enable_system_proxy`（例如切换 `mixed_port`）原实现会用 `127.0.0.1:7890` 覆盖 `original`，导致关闭代理后无法回到原本的 PAC/直连状态。
  2. 写入后只校验了 HTTP 端口；当 SOCKS 写入失败触发回滚时，`restore_from_ledger` 因 `current.socks != written.socks` 误判为外部冲突而拒绝回滚 HTTP 代理，留下半截死代理！
- **修复与验证**：
  - [macos-net/src/lib.rs](file:///Users/ziy/Code/ClayCosmos/0Route/crates/macos-net/src/lib.rs) 修复了 `true_original` 保留与事务级 `force_rollback_records`，并通过 `re_enabling_on_new_port_preserves_true_pre_0route_original` 与 `partial_write_failure_triggers_4_protocol_verification_rollback` 证明。

### I4 · 无阻塞读快照与单写者一致性（Wait-Free Reads & Port Consistency）
- **定义**：
  1. `get_snapshot()` 必须通过 `watch::Receiver::borrow()` 在 $O(1)$ 无阻塞完成，绝不被 `sing-box check`（最长 10s）、子进程启动或 HTTP 拉取阻塞。
  2. 所有写操作由 `op_lock` 串行化；阻塞型系统调用通过 `tokio::task::spawn_blocking` 隔离；若内核重载时 `mixed_port` 变化且系统代理处于 `Active`，自动同步系统代理到新端口。
- **发现的真实反例**：
  - 初版实现将整颗状态锁横跨异步 `preflight_check_config` 与 `spawn_and_probe`，导致前端查询最长阻塞 20+ 秒；重构初期 `watch::channel` 丢弃初始 receiver 导致 channel 关闭、状态无法广播——均已通过单测捕获并修复。

### I5 · JS 覆写沙箱收敛性（Containment & Bounded Termination）
- **定义**：JS `main(config)` 覆写必须在清空环境变量（`env_clear`）、关闭 `require`/`process`/`codeGeneration` 的隔离 V8 `vm` 上下文中运行，且恶意死循环必须在 1.5s 内被硬终止。
- **修复与验证**：
  - [js_sandbox.rs](file:///Users/ziy/Code/ClayCosmos/0Route/crates/singbox-compiler/src/js_sandbox.rs) 预解析 `node` 绝对路径并执行 `.env_clear()` + `vm.runInContext(..., { timeout: 500 })`，单测 `js_sandbox_blocks_env_and_infinite_loops` 与 `js_sandbox_blocks_filesystem_access` 通过。

---

## 二、性能优化汇总

| 路径 | 优化前 | 优化后 |
| --- | --- | --- |
| `get_snapshot()` 读取 | 可能被持锁的 `sing-box check`/启动阻塞数秒 | `watch::Receiver::borrow()`，$O(1)$ 无阻塞 |
| `preview_compile` / `Rule Lab` / `RuleSet` 连续查询 | 每次重解析 YAML + 重跑冷启动 Node | 内容寻址 SHA-256 内存缓存命中（$O(1)$） |
| `macos-net::list_services()` | 每次调用 `networksetup -listnetworkserviceorder` 子进程 | 原生 `SCNetworkServiceGetName` / `GetEnabled` FFI，零子进程 |
| `apply_service_proxy` 系统代理写入 | 每次全量调用 HTTP/HTTPS/SOCKS/PAC/Bypass 命令 | Diff 过滤仅修改变化字段，减少 50–80% 子进程开销 |
| `build_rule_provenance` | $O(N \cdot M)$ 线性扫描 | `HashMap` 索引，$O(N)$ |
| `redact_diagnostic_text` | 每行编译 2 次 `Regex::new` | `LazyLock<Regex>` 进程级编译一次 |
| 前端遥测轮询 | 多个页面重复独立轮询 `getConnections` | 单一中央轮询 + 实时计算 `↑/↓ B/s` 速率 |
