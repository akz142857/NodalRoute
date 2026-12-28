# 开发验证矩阵

从仓库根目录执行。按变更影响选择验证层，记录提交、未提交差异、平台、工具版本、用例数及跳过原因。测试依赖安装会访问网络，桌面模拟验收从本地构建读取资源。

## Codex 与 Claude Code

[AGENTS.md](../AGENTS.md) 是共享规则，[CLAUDE.md](../CLAUDE.md) 导入它。专项流程只维护在 [.agents/skills](../.agents/skills/)，[Claude 入口](../.claude/skills/) 是普通文件，Windows 无需符号链接。新会话中用下列名称或直接描述任务。若客户端策略禁用了项目技能，可直接读取对应 SKILL.md。

| 目的 | Codex | Claude Code |
| --- | --- | --- |
| 分支审查 | `$review-nodalroute` | `/review-nodalroute` |
| 网络恢复与保护 | `$verify-network-safety` | `/verify-network-safety` |
| 桌面交互 | `$verify-desktop-ui` | `/verify-desktop-ui` |
| 性能对照 | `$benchmark-nodalroute` | `/benchmark-nodalroute` |
| 按授权范围准备或执行发布 | `$release-nodalroute` | `/release-nodalroute` |

修改技能名称或描述后执行 `python scripts/check-workflow.py --write` 并检查差异。默认命令只读。项目指令与技能不授予系统权限。不要把凭据、用户配置或机器级授权写入仓库。

## 准备

Rust、Node 和 pnpm 对齐 [CI](../.github/workflows/ci.yml)。使用 Python 3.12。Windows PowerShell 以 `py -3.12` 建环境并用 `target/workflow-env/Scripts/Activate.ps1` 激活。

```sh
python3 -m venv target/workflow-env
source target/workflow-env/bin/activate
python -m pip install --only-binary=:all: -r scripts/requirements-workflow.txt
python -m playwright install chromium --only-shell
pnpm --dir apps/desktop install --frozen-lockfile
```

## 按变更选检查

| 变更 | 推荐命令 | 证明范围 |
| --- | --- | --- |
| 项目规则和 Skills | `python -B scripts/check-workflow.py`、`python -B scripts/test_workflow.py` | 入口、元数据、引用和失配拒绝。客户端实际发现受本地版本、信任设置影响。 |
| 不变量与状态迁移 | `python -B scripts/check-invariants.py --summary` | 每个查询按预设匹配 SAT 反例或 UNSAT 性质，去掉参数可看模型。需另跑对应实现测试。 |
| 代理恢复与编译 | `cargo test --locked -p macos-net --lib`、`cargo test --locked -p singbox-compiler --lib` | 模拟代理归属、配置与规则。 |
| 离线规则集 | `cargo test --locked -p orchestrator --lib rule_seeds`，设置 `NODAL_ROUTE_TEST_SING_BOX` 指向 1.14+ 内核后追加 `-- --ignored` | 合成 Clash 和原生 JSON 配置。真实内核测试需要 Python 3、OpenSSL 和回环端口，验证 503、证书拒绝、损坏更新、缓存重启、DNS 广告规则启动与实际分流。使用本项目构建的内核时再设 `NR_TEST_BUNDLED_RULES=1` 校验控制器。 |
| 服务路由 | `cargo test --locked -p orchestrator --lib service_routing` | 默认构建的预览失效、冲突与拒绝路径。 |
| macOS 预览 | `cargo check --locked -p nodalroute-desktop --features service-tun-preview`、`cargo test --locked -p orchestrator --lib --features service-tun-preview` | 显式特性构建与隔离夹具。真实 PF、授权及路由另验。 |
| 流量与 IPC | `cargo test --locked -p orchestrator --lib traffic_stats`、`cargo test --locked -p nodalroute-desktop offline_ipc` | 计数、落盘、窗口授权及接口形状。注意过滤后实际执行数。 |
| 桌面前端 | `pnpm --dir apps/desktop build`、`pnpm --dir apps/desktop test` | 类型、生产构建与逻辑测试，界面交互见下。 |
| 跨模块 | `cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo test --locked --workspace` | 当前主机默认特性。隔离回环及子进程身份检查需要操作系统支持。 |
| [AI 端点与出口对照](AI-ENDPOINT-VALIDATION.md) | `python3 -B -m unittest discover -s scripts -p 'test_benchmark*.py'` | 合成时序、路由身份、丢包统计和 Linux 回环。公网测量需单独运行。 |
| 发布工具 | `python -B scripts/github-release.py check`、`python -B scripts/test_github_release.py`、`python -B scripts/test_clean_build.py` | 版本、元数据与工具回归。签名与分发另见[发布流程](RELEASING.md)。 |

[Windows 工作流](../.github/workflows/windows.yml)在 main 和指定 Windows 分支推送或手动触发。macOS PR 检查不涵盖 Windows 安装与 WebView2。真实系统操作先在已授权的隔离环境记录基线并准备恢复方案，按单个用例核对 ignored 前置条件。

## 桌面交互

先构建最新前端，清除 B5_DESKTOP_VARIANT。macOS 上按需选择一条命令。完整套件包含英文、暗色、键盘、托盘和多视口。截图只使用合成数据。可另装 Playwright WebKit 并设 `BROWSER=webkit` 复测。

```sh
NODALROUTE_SMOKE=critical python -B scripts/desktop-smoke.py
python -B scripts/desktop-smoke.py target/desktop-review
```

关键集覆盖服务保护、服务出口、流量排行和详情、Tailscale、TUN 控件与速率连续性。检查真实的 WebView2、系统弹窗或网络行为需要独立平台证据。

## 性能对照

使用同一台空闲机器、相同工具链和夹具。基线和候选都需要包含该基准代码，先保留基线 JSON，切换代码后再执行第二条。输出写入不同文件。

```sh
python3 -B scripts/benchmark-traffic.py > target/before.json
python3 -B scripts/benchmark-traffic.py --baseline target/before.json > target/after.json
```

Rust test 配置用 20,000 条合成连接填充 30 天账本。预热后测 20 次增量计数、未缓存的 30 天详情聚合与 JSON 序列化。记录原始微秒、p50、p95 和最后一次响应字节，正变化表示耗时或体积上升。CI 检查字节守恒、连接数和采样完整性，时间只报告。比较时复核机器与负载，脚本只校验系统、架构、编译器、配置名及夹具版本。该实验不包含进程扫描、实际 IPC、原生 CPU、内存和渲染，相关优化单独采样。

## 离线数据候选验收

[月度任务](../.github/workflows/offline-candidate.yml) 在每月 6 日 UTC 04:23 或手动触发时生成候选。任务只有仓库读取权限。下载失败、数据异常或规则无法通过内核检查时不上传新候选。保留上次随应用发布的快照。

1. 核对候选中的 GeoSite 提交、DB-IP Country 和 ASN 月份、来源摘要与 [许可说明](../licenses/RuleSets.txt)。比较前后条目数和重点规则，确认 GeoIP、GeoSite 和广告过滤未缺失。
2. 使用 `python3 -B scripts/offline_candidate.py /path/to/sing-box --output target/review-data` 重建当月候选。复现仓库中已固定版本时另加 `--inputs /path/to/inputs`，其中放置 `geosite.tar.gz`、`country.csv.gz`、`asn.csv.gz`。输出目录必须尚不存在。核对两个 ZIP 的 SHA-256 和清单。
3. 确认后一起更新 `crates/orchestrator/assets/` 下的两个 ZIP、`offline-sources.json` 和 `licenses/RuleSets.txt`，运行 `cargo test --locked -p orchestrator --lib offline_ip`、上表的离线规则测试和桌面模拟验收。通过项目评审和发布流程分发。候选任务不会直接写入用户设备。
