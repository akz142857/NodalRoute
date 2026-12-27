# AI 端点与出口对照

## 本地回归

在仓库根目录运行。桌面冒烟使用构建产物、模拟 IPC 和隔离的 Chromium，依赖见[验证矩阵](VALIDATION.md)。

```sh
cargo test --locked -p core-model -p net-probe -p orchestrator -p local-net -p singbox-compiler --lib
python3 -B -m unittest discover -s scripts -p 'test_benchmark*.py'
pnpm --dir apps/desktop build
pnpm --dir apps/desktop test
NODALROUTE_SMOKE=critical python3 -B scripts/desktop-smoke.py
```

- 挑战和拒绝保留 HTTP 结果。挑战率分母为收到响应的次数，超时不算成功。重定向失败不能重放已响应的首页。持续挑战时，5 分钟周期在一小时内仍触发 12 轮。
- 内置 Console 直接探测最终域名。3 秒预算只覆盖首次代理建连，正常响应等待和重试沿用原有超时。显式自定义目标保持原样。
- 端点趋势只用于显示。匿名挑战不能单独触发修复或充当健康对照。启用 AI 稳定性保护时，健康节点上的活跃 Claude 连接会推迟仅因测速更快而发起的全局自动切换。
- 验证 TCP Fast Open 的协议限制和已有接口策略。路由追踪超时保留已读跳点，只有收到有效目标应答且进程成功退出才标记完成。

## 历史实测范围

在 macOS arm64 上以 1.2.19 为起点分阶段对照。各阶段的基线不同，收益不能相加。下表只涉及匿名 HTTP 请求，未测登录、页面渲染或模型推理。

| 变更 | 对照方法 | 旧版 P50 | 新版 P50 |
| --- | --- | ---: | ---: |
| 内置 Console 改用最终域名，省去一次 301 | 6 对冷连接，交替顺序，代表主机出口一致 | 1582.5 ms | 795 ms |
| 首次代理隧道无响应时提前释放并重试 | 3 对回环故障注入，计入失败与退避，最终同出口 200 | 8961 ms | 3835 ms |

第二项在正常建连对照中仅 3/6 对更快。没有证据表明匿名单次挑战率下降。备用中继在 20 对同出口正常连接中仅胜出 8 对，P95 从 1192 ms 升至 1350 ms，另有一次候选重试。没有启用该策略。

## 可选公网检查

普通回归不会运行以下检查。只在有权使用的隔离测试环境中逐项运行，避免批量执行被忽略的测试。不要记录原始地址、配置、响应正文或凭据。

- `ai::endpoint_tests::compare_console_tunnels` 使用环境变量 `NR_CONSOLE_PROXY_PORTS` 指定两至三个已运行的回环代理端口，以逗号分隔。用 `NR_CONSOLE_ROUNDS` 指定平衡轮数。先核对公网出口与边缘机房，再匿名 HEAD 首页。计时后复用连接核对出口。重试、挑战、跳转、无法复用或出口变化均会中止对照。将中止次数单列，避免把剩余样本当作成功率。
- `scripts/compare-claude-browser.py` 使用 `NR_BENCH_PROXY_PORT` 和独立 Chrome 上下文对照匿名网页响应，不加载日常浏览器资料。它需要 Python Playwright 和本机 Chrome，未接入 CI。
- `scripts/benchmark_exit.py` 可在受控 Linux 出口上只读采样。通过已认证的 SSH 管道运行 `--timing-echo` 时，调用端用 `measure_path` 核对前后路由与返回顺序。各方向分别扣除窗口内的最小时间差，只报告额外等待，无法测出绝对单向延迟。
- `scripts/benchmark_relay.py` 的 `sample_group` 使用调用方核实的同一组公开测速目标和顺序。macOS 端指定物理网卡，Linux 端独立测量。按目标调用 `screen`。缺失回复按未知值计入 P95 上界，缺失超过 5% 时不报上界。两段中位数之和仅用于初筛，不能推算业务 P95。
