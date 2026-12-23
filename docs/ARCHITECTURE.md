# NodalRoute 架构与功能边界

本文按 1.2.16 的默认构建整理。判断一项功能是否可用时，分别核对源码、构建特性、目标平台和[已发布版本说明](releases/)。[开发方案](DEVELOPMENT.md)与 [M0 决策](adr/)保留原始设计。[审查记录](INVARIANTS.md)中的查询数、性能和实机结论只适用于对应基线。

## 沿用户操作定位代码

| 用户操作 | 入口与实现 | 评审重点 |
| --- | --- | --- |
| 主窗口、托盘发起命令 | [React API](../apps/desktop/src/api.ts) → [Tauri 注册与 guarded](../apps/desktop/src-tauri/src/main.rs) → [编排层](../crates/orchestrator/src/lib.rs) | 对照前端类型与 Rust 序列化。TRAY_COMMANDS 限制托盘调用，插件命令另查权限。参考[离线 IPC 用例](../apps/desktop/src-tauri/src/offline_ipc.rs)。 |
| 导入、覆写、切换内核 | [订阅](../crates/orchestrator/src/subscription.rs)、[配置编译](../crates/singbox-compiler/src/lib.rs)、[进程管理](../crates/singbox-manager/src/lib.rs)、[本地存储](../crates/orchestrator/src/vault.rs) | 检查原始输入与运行配置分离、候选预检、进程身份、失败恢复和敏感字段。 |
| 固定服务出口 | [策略与预览](../crates/orchestrator/src/service_routing.rs) → [编译规则](../crates/singbox-compiler/src/service_routing.rs) | 区分保存、实际生效、实测路径。节点失效、全局直连及保护范围变化分别验证。 |
| 系统代理、TUN 与升级 | [系统网络](../crates/macos-net/src/lib.rs)、[TUN 会话](../crates/orchestrator/src/tun_session.rs)、[保护](../crates/orchestrator/src/protection.rs)、[升级交接](../crates/orchestrator/src/app_update.rs) | 同名接口重建、外部 PAC 修改、授权取消、进程交接失败。独立数据目录只隔离文件。 |
| 流量统计与详情 | [计数及落盘](../crates/orchestrator/src/traffic_stats.rs) → [快照](../crates/core-model/src/observability.rs) → [应用详情](../apps/desktop/src/components/TrafficAppDetailView.tsx) | 复核连接增量、日期与归属、写入顺序、实时列表和时间窗口。见[验证矩阵](VALIDATION.md)。 |

## 当前范围与历史记录

- macOS 提供系统代理、TUN 与断线保护。Windows x64 使用当前用户的系统代理和 WebView2，不提供 TUN。共享 Rust 模块名称可能沿用 macOS，修改前检查目标平台条件编译和 Windows 工作流。
- [1.2.12](releases/1.2.12.md) 开放普通代理下的服务单节点出口。默认与 TUN、断线保护互斥。macOS 的 `service-tun-preview` 是显式验证特性，[隔离实机验收](SERVICE-ROUTING-VALIDATION.md)仍待完成。[显式跨订阅授权](SERVICE-ROUTING-AUTHORIZATION.md)与[网络工作空间](NETWORK-WORKSPACES.md)是独立提案。
- [1.2.14](releases/1.2.14.md) 的受保护 DoH 原节点会话恢复依赖内置内核及特定保护条件。[1.2.15](releases/1.2.15.md) 增加应用详情，旧数据可能缺少明细。[1.2.16](releases/1.2.16.md) 的安装前检查和失败回退由发起升级的版本执行。
- [发布流程](RELEASING.md)同时核验同一 main 提交的 CI 与 Windows installer。准备、签名、公证和发布有独立副作用。stage 上传草稿并触发发布，不能作为只读演练。
