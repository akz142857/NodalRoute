# 链式代理 A4–A6 验收记录

后续修复和最新回归结果见 [A1–A6 代码审查与修复记录](A1-A6-REVIEW.md)。下文保留首次验收结果。

2026-12-17 · macOS Apple Silicon · sing-box 1.14.9 · 基线 `7ab994f` · 分支 `codex/service-exit-evidence`

本轮接续[服务出口证据 A1–A3](SERVICE-EXIT-VALIDATION.md)，对应[开发方案](CLAUDE-CAGE-DEVELOPMENT-PLAN.md)的第二个工作包。原始分析和方案保留原文。

## 结果与证据

| 用例 | 观测结果 | 证据 |
| --- | --- | --- |
| A4 共享落地 | 用旧入口的成员匹配条件重建三组夹具，AI、Default、Video 全部命中。候选版拒绝变更共享 detour，返回受影响组。实际内核修订号不变，三条测试连接仍到达原接收端。原生 detour 已相同时可只切 AI。 | [真实内核测试](../crates/orchestrator/src/chain/tests.rs) |
| A4 独立落地 | 使用本机 HTTP CONNECT 中转、落地及独立的默认和视频接收端。确认转发顺序和响应标记。对同名订阅分别编译，只有明确选择的订阅改变。草稿经过重新打开 vault 仍未进入生效规则。 | [订阅覆盖与编译](../crates/singbox-compiler/src/lib.rs) |
| A5 写入异常 | 本地控制接口返回拒绝、丢弃写入响应、超时未生效、回读第三个节点、拒绝回读和拒绝回滚。使用真实客户端的 5 秒超时。前五种只发一次 PUT，最后一种另有一次补偿 PUT。回读不明时保留恢复记录，重新打开 vault 不重放。 | [控制接口故障注入](../crates/orchestrator/src/chain/tests.rs) |
| A5 复测与补偿 | 本机可信测试证书和独立目标、对照域名。通过 mixed 端口新建 HTTPS 连接，按源地址、端口、主机和链路匹配。目标 503 且对照 200 时复原规则和选择，目标 200 时保留。复测阶段另行模拟手选与网络代次变化，旧任务均停止回退。 | [实际连接匹配](../crates/orchestrator/src/link_monitor.rs)和[事务处理](../crates/orchestrator/src/chain.rs) |
| A6 两处入口 | 设置页和检测页使用同一编辑器。selector 和 urltest 可作中转，混合环从两个方向均不可选。后端独立检查引用、类型、成员、最终 detour 与共享范围。测试覆盖无目标、取消、刷新、共享提示和未验证反馈。 | [组件](../apps/desktop/src/components/ChainEditor.tsx)、[拓扑测试](../apps/desktop/tests/chain.test.mjs)和[桌面冒烟](../scripts/desktop-smoke.py) |

真实内核联合场景 `real_chain_paths_rollback_and_manual_override` 额外独立重复 **30 次，30 次通过**。其中目标和对照用受控域名及临时测试证书替代公网服务，手选使用编排层真实接口，网络变化由注入代次变化模拟。该次数只覆盖联合场景。控制接口故障集另行执行，没有逐项重复 30 次。未做两版性能对照或统计推断。

## 回归范围

- 工作区 Rust 测试共 **261 项通过，0 失败，0 忽略**。包含原有出口保护、订阅、TUN 会话夹具、私有 DNS、托管规则、回退与 macOS Tailscale 只读共存检查。首轮缺少更新包目录导致两项签名测试失败，指定本地 1.0.9 的 macOS 和 Windows 已签名产物后，全量重跑通过。测试验证旧产物与当前验签代码的兼容性。
- 工作区全目标 Clippy 按警告即错误检查通过。TypeScript 和 Vite 构建通过。Node 15 项与清理脚本 4 项测试通过。Chromium、WebKit 使用本地构建和模拟 IPC，覆盖中英文、深浅色、窄窗口及键盘确认和取消。
- Z3 共 136 个单步检查符合预期，含 69 个可满足见证和 67 个不可满足条件。新增 I61–I63 见[不变量](INVARIANTS.md)。模型只检查所列假设。
- 重新构建 CLI 后运行协议回环。VLESS、Trojan、Hysteria2、AnyTLS 共 4 个预期请求到达受控端点，错误密钥、证书、凭据及不可达 UDP 对照按预期失败。

## 复跑

先设置 `NODAL_ROUTE_TEST_SING_BOX` 为可信本机二进制的绝对路径。全部忽略项包含两个更新验签测试，`NODALROUTE_UPDATE_DIR` 须指向同时含两端 1.0.9 清单、包与签名的本地目录。浏览器需要 Playwright 和对应运行时。

```sh
cargo test --offline --workspace --no-fail-fast -- --include-ignored --test-threads=1
cargo clippy --workspace --offline --all-targets -- -D warnings
cargo build --locked --offline -p cli
python3 -B scripts/protocol-loopback.py
python3 -B scripts/check-invariants.py
python3 -B scripts/test_clean_build.py
node --test apps/desktop/tests/*.test.mjs
pnpm --dir apps/desktop build
python3 -B scripts/desktop-smoke.py
BROWSER=webkit python3 -B scripts/desktop-smoke.py
```

## 运行边界与回退

- 新规则按订阅 ID 覆盖旧全局规则。备份恢复时重映射订阅 ID。草稿和未完成操作分别保存在私有目录，不写入系统代理账本。降级前应核对旧全局规则，旧版本无法理解订阅覆盖。
- 有未完成记录时暂停自动启动和守护切换。在「偏好设置 → 链式代理」核对原选择、预期和当前值。确认保留后清除记录。如需恢复原路径，应重新确认所需规则及节点。无法归因的变更禁止自动覆盖。
- 控制接口没有跨进程的原子比较交换。无法排除外部客户端在两次回读之间切出再切回。控制请求超时、找不到唯一请求、对照不独立或缺少合适探测主机都不足以证明验证通过。
- 本轮未接管真实系统代理或全机 TUN，未操作实体 Wi-Fi 或睡眠唤醒，未验证公网账号、真实 Windows 运行、原生 Tauri 窗口交互、长连接跨链路重载存活或降级安装。重载可能中断已有连接。
