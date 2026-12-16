# 订阅迁移与主流协议兼容性验收

2026-12-17 · macOS arm64 · sing-box 1.14.9 · 工作分支 `codex/protocol-compatibility`

**结论**　[修订方案](SHADOWROCKET-IMPORT-PLAN.md)首版功能已在独立工作树实现。三类目标协议均通过受控网络收发，刷新失败可恢复到旧版本。建议进入跨平台验收，暂缓合并与发布。本地验证未覆盖 Windows 真机、真机 TUN 和外部服务商。远端 CI 结果以对应提交的 GitHub Actions 记录为准。

以 `origin/main` 的 `9bf2942` 为开发基线。[#8](https://github.com/akz142857/NodalRoute/pull/8) 的对照版本为 `26f9567`。保留 Old Ma 的包装解码、灵活 Base64、查询参数解码及元数据处理思路，源文件标注贡献。没有合并原分支，原 PR 状态未变。未引入远程规则同步、共享缓存、新内核或新系统权限。

## 审查结论与代码归属

| 优先级 | 风险 | 修复及验证 |
| --- | --- | --- |
| P0 | Reality 丢失、错误证书固定变成关闭校验、TLS SOCKS 和未知传输退化 | [URI](../crates/singbox-compiler/src/uri_parser.rs) 和 [Clash](../crates/singbox-compiler/src/clash_translator.rs) 共用[节点校验](../crates/singbox-compiler/src/source.rs)。缺公钥、别名冲突、不支持的指纹、插件和传输阻断。省略 Reality 指纹时补 chrome 并提示。整证指纹不转换为 SPKI 或 insecure。旧配置保留原文并显示迁移提示。 |
| P0 | 空组、丢失上游、循环引用或刷新后改为直连 | 迭代检查组成员与 detour 组成的图，并校验规则引用。[刷新](../crates/orchestrator/src/refresh.rs)检查 DNS、路由、链路、TLS 及嵌套选择器的直连可达性和默认出口。补测直连改名、隐式首项、策略组换默认值、证书固定和已启用链路丢失。 |
| P0 | 未确认外连、订阅凭据泄露、代理停止后切换下载路径 | [预览与保存](../crates/orchestrator/src/imports.rs)使用五分钟单次凭证。包装链接先解包展示脱敏来源，用户确认后才拉取。私密来源保存在原 `sub-url-{id}`，普通索引只记脱敏来源和偏好。禁止包装源使用明文 HTTP、凭据、嵌套包装或跨源跳转。普通订阅保留原兼容范围。 |
| P0 | 过期结果覆盖用户编辑、提交一半、切换失败失去旧版本 | 手动和定时刷新复用一条路径。同配置去重，下载和候选编译在写锁外进行，提交前核对版本、来源、原文、内核和网络状态。[私有恢复记录](../crates/orchestrator/src/vault.rs)覆盖原文、编译产物、索引、最近可用配置（LKG）。实测注入写失败后恢复四份文件，旧用户态内核重新就绪。启动时先恢复残留记录，刷新不改写私密来源。 |
| P1 | 选中节点消失、后台反复重试、TUN 双开 | 活动组可查时，选中节点消失会暂停定时刷新。用户确认时重新拉取，用摘要绑定原版本、来源、选择状态和候选，变化后拒绝旧确认。定时失败依次等待 2、4、8、16 分钟，第五次暂停。模拟 TUN 活跃时仅预检、保存并提示重建，未启动第二个内核。 |
| P1 | 首次保存接管流量，恢复备份继承旧授权 | [桌面入口](../apps/desktop/src/pages/SubscriptionsPage.tsx)分开保存与启用，系统代理需用户选择。包装订阅初始关闭自动刷新，[恢复备份](../crates/orchestrator/src/backup.rs)重置授权，缺下载偏好时暂停。保留本地快照已保存的间隔，调度器只刷新远程源。 |
| P2 | 超大输入、主线程解析、长配置名溢出 | 订阅正文流式限制 16 MiB，包装请求共享 20 秒预算。限制 20 万行、单条 URI 64 KiB、预览诊断 64 条。主要解析放到阻塞任务。原主线在 880 px 窗口的分流推演选择器也有溢出，改用省略显示并保留完整标题，原冒烟断言通过。 |

**范围**　兼容入口支持节点、列表、Base64、`shadowrocket://add/` 和 `sub://`。普通 YAML、JSON 仍走现有编译流程。Hysteria v1、专有 VMess、AnyTLS、TLS SOCKS、未支持传输、SS 插件、整证固定和完整 .conf、规则 .list 暂不接入。只允许明确跳过已识别的不支持项。剔除安全阻断项后只能另存本地快照。零有效节点拒绝保存。没有改动系统 URL 注册、MITM、脚本执行或全局网络授权。

## 网络证据

[回环脚本](../scripts/protocol-loopback.py)使用 CLI 编译原始 URI、等价 Clash YAML、Base64、包装节点和别名，运行真实 `sing-box check` 并比较节点字段。随后将该出站作为唯一出口，避免默认私网直连造成假阳性。仅为测试注入临时证书信任，保留主机名校验。客户端、协议服务端、TLS 观察端和 HTTP 接收端均在本机。每次成功须有唯一随机路径和响应内容，失败须满足客户端报错且接收端计数不增加。

| 协议 | 正向验证 | 反向验证 |
| --- | --- | --- |
| VLESS + Reality + Vision | 省略 fp，补 chrome，握手和收发成功 | 错误 Reality 公钥被拦截 |
| Trojan TLS | peer 映射为 SNI，服务端实收预期名称，客户端保留 ALPN 顺序，协商 http/1.1，收发成功 | 证书名称不匹配、错误密码均失败 |
| Hysteria2 | hy2 与 hysteria2 输出一致。省略端口编译为 443，真实 QUIC 收发使用临时 UDP 端口 | 证书名称不匹配、错误密码及 UDP 无服务均失败 |

接收端共收到 3 次预期请求。6 个负例均无额外请求。独立 Trojan TLS 观察端仅完成握手，按预期不转发业务请求。该组使用 IP 回环，DNS 由另外的私域 DNS 和模式测试覆盖。

[订阅集成测试](../crates/orchestrator/src/migration_tests.rs)使用临时证书和本地双格式 HTTPS 服务。测试专用解析映射仅对夹具启用。验证预览零请求、普通 UA、包装来源固定 `Shadowrocket/2070`、同源重定向、跨源阻断、超时、格式漂移、并发编辑、过期确认、刷新补偿和调度退避。独立的失败代理测试走正式请求构造路径，本地 CONNECT 仅收到目标主机和端口，未收到订阅路径或令牌。代理端最终 DNS 解析结果不在客户端验证范围内。

## 可复现的检查

在仓库根目录将 `NODAL_ROUTE_TEST_SING_BOX` 设为已验证的 1.14.9 可执行文件绝对路径。协议脚本需要 Python 3、curl 和支持 TLS 1.3 的 OpenSSL。如指定外部 Cargo 构建目录，同步设置 `NODAL_ROUTE_CLI`。

```sh
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --no-fail-fast
cargo build --locked -p cli
python3 -B scripts/protocol-loopback.py
cargo test --locked -p orchestrator --lib -- --ignored migration_tests::https_migration_and_user_kernel_refresh managed_rules::tests::tls_download_limits_cache_and_stale_completion ai_guard::tests::real_selector_switch_rollback_and_manual_override --test-threads=1
cargo test --locked -p orchestrator -p singbox-compiler --test integration_e2e --test private_dns --test exit_protection -- --ignored --skip macos_coexistence_read_only --test-threads=1
python3 -B scripts/check-invariants.py
node --test apps/desktop/tests/*.test.mjs
pnpm --dir apps/desktop build
uv run --no-project --python 3.12 --with playwright==1.61.0 python -B scripts/desktop-smoke.py
```

- Clippy 通过。Rust 工作区 213 通过、0 失败、22 默认忽略，另选其中 9 项执行并全部通过。其余 13 项未计为通过。含真实用户态内核、AI 选择与回退、Exit Guard、托管规则 TLS、三种路由模式、链式代理、私域 DNS 和 TUN 配置预检。
- CLI 严格编译、显式 `--skip-unsupported`、错误脱敏抽查通过。Z3 既有模型、11 项 Node 测试、前端构建、Chromium 桌面冒烟和 4 项构建清理测试通过。浏览器使用模拟 IPC，未代替原生系统操作。
- `git diff --check` 通过。全仓 `cargo fmt --all -- --check` 未通过。按路径及变更行对比，主线已有 209 处格式差异，当前 178 处均可在主线找到，未对无关文件批量格式化。

## 性能对照

在同一台 macOS arm64 上用 `b9bbde5`（v1.0.7）和本次修改构建 CLI。`9bf2942` 仅改构建缓存维护。两份均使用 dev 配置，关闭调试信息并设依赖 opt-level 为 0。输入为独立名称和地址的 Trojan TLS URI 列表或 Clash SOCKS5 列表。各预热 1 次，交替顺序运行 5 次，记录 `nodalroute compile` 到文件退出的墙钟中位数，单位毫秒。

| 节点数 | URI 基线 | URI 当前 | YAML 基线 | YAML 当前 |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 29.5 | 32.3 | 33.5 | 37.6 |
| 5,000 | 126.3 | 139.2 | 145.6 | 163.9 |
| 10,000 | 250.7 | 274.8 | 287.7 | 321.8 |

1 万节点分别增加约 9.6% 和 11.9%。5 千到 1 万节点分别为 1.97 倍和 1.96 倍。测量含进程启动和文件写入，不能推断 Release 吞吐、峰值内存、长期刷新成本或公网延迟。未引入 #8 的规则覆写路径，未套用其规则覆写性能目标。

## 发布前剩余验证与回退

- macOS 已使用 v1.0.7 的真实代码和临时合成数据验证回读、拒绝包装刷新、回写丢弃新字段。新版另测缺字段重启后暂停及备份包恢复清除授权。未覆盖正式安装包原地升级或在线 WebDAV 往返。
- Windows GNU 目标的 `singbox-compiler` 交叉检查通过。整套构建缺 MinGW 交叉编译器和 Windows C 头文件，Windows 真机仍需验证导入、备份恢复、升级和降级。
- 系统级 TUN 交接与重载会影响主机网络，本轮只执行隔离的回环测试、模拟 TUN 归属及真实配置预检。提权授权取消、真机切换中断和现有连接连续性仍需独立测试。未接触用户订阅、外部机场、系统代理或系统 DNS 设置。
- 仅验证 sing-box 1.14.9。尚未验证其他内核版本、长时运行和真实服务商差异。确认时重新拉取并校验摘要，服务端内容持续变化时须重新预览。
- 回退前先暂停包装订阅自动刷新。保留已验证的原文、编译配置、LKG 和私密来源。若有 `refresh-undo.json`，先由支持该记录的版本完成对账。恢复失败时保留材料并停止自动刷新，禁止手动覆盖或公开恢复文件。确认一致后再降级。
