<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/nodalroute-lockup-dark.svg">
    <img src="docs/brand/nodalroute-lockup.svg" width="360" alt="NodalRoute">
  </picture>
</h1>

<p align="center">
  基于 sing-box 的 macOS 和 Windows 代理客户端<br>
  预览分流规则，核对实际出口，防止 AI 服务意外直连。
</p>

<p align="center">
  <a href="https://github.com/akz142857/NodalRoute/releases/latest"><strong>下载最新版</strong></a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#快捷键">快捷键</a> ·
  <a href="#本地开发">本地开发</a> ·
  <a href="https://github.com/akz142857/NodalRoute/issues">反馈问题</a> ·
  <a href="#开源许可">开源许可</a>
</p>

## 核心特性

- **分流推演**　输入域名，查看命中的规则、DNS 服务器和出站路径，再与实时连接对照。
- **链路检测**　在「全局概览 → 查看链路」分别检测 GPT、Claude、Gemini 和直连路径，查看节点、地区和延迟。切页返回可回看上次 AI 目标检测，点击「重新检测」查看当前路径。切换订阅或重启后清空记录。
- **[AI 出口保护](docs/AI-EXIT-PROTECTION.md)**　发现服务可能直连时默认提醒，也可拦截。仅保护经过当前内核且能识别服务域名的新连接。
- **[本地 AI 接入](docs/LOCAL-AI-API-VALIDATION.md)**　在「网络医生」复制临时 HTTP 地址，或在「通用设置」登记 MCP 客户端。助手可读取脱敏诊断、申请联网检测并提交修复建议。变更由你在桌面端确认。 macOS 上验证应用分流建议使用本版内置内核。
- **[服务健康](docs/AI-EXIT-PROTECTION.md#服务健康)**　在「出口保护」展开「服务健康」，查看 OpenAI、Claude、Gemini 和 Antigravity 企业版的官方通报、异常组件和事件进展。点击服务名可打开官方状态页。
- **订阅管理**　支持 Clash YAML、sing-box JSON 和节点链接，兼容 VLESS、Trojan、Hysteria2、AnyTLS 等协议。刷新订阅时保留自定义分流规则。

## 界面预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img src="docs/screenshots/overview-light.png" width="100%" alt="NodalRoute 全局概览，展开 GPT 链路后显示请求经本机代理端口和 Seattle 节点从美国出站">
</picture>

<p align="center"><sub>macOS 全局概览 · 使用模拟数据 · <a href="docs/screenshots/overview-light.png">浅色</a> / <a href="docs/screenshots/overview-dark.png">深色</a></sub></p>

图中综合检测的出口在日本，GPT 请求则经 Seattle 节点从美国出站。

## 快速开始

从 [GitHub Releases](https://github.com/akz142857/NodalRoute/releases/latest) 下载安装包，请自备订阅或节点。当前代码构建的两个平台安装包均内置 sing-box 1.14.9，首次使用无需另行下载内核。

| 平台 | 安装包 | 系统集成 |
| --- | --- | --- |
| macOS 13 及以上 | `*_universal.dmg`，Apple Silicon 和 Intel 通用 | 系统代理、TUN、菜单栏、Wi-Fi 场景、本地网络与 Tailscale 诊断 |
| Windows x64 | `*_x64-setup.exe`，使用 WebView2 | 当前用户的系统代理和系统托盘，暂不支持 TUN |

macOS 请将应用拖入「应用程序」。Windows 安装包尚未做 Authenticode 签名，可能显示「未知发布者」，可用 PowerShell 的 `Get-FileHash` 与同版本的 `SHA256SUMS-windows` 核对。

1. 在「订阅服务」粘贴订阅网址，或选择「手动新建」导入本地配置。检查预览后保存。
2. 按需勾选「同时开启系统代理」，再点击「启用此配置」。仅保存不会启动内核。
3. 打开网页，在「网络活动 → 实时连接」查找域名，核对实际出口。

**切换内核**　在「偏好设置 → 内核管理」可独立下载官方版、切回内置版，或通过「注册本地内核」指定可执行文件路径。升级应用会保留你的选择，自动更新不会切换自定义内核。内置版未启用 NaiveProxy 出站和 USB/IP，也未嵌入 WinDivert 驱动。

**没有订阅也能试用分流推演。** 点击「订阅服务 → 示例配置」，在「网络活动 → 分流推演」选择 `Demo Clash YAML`，输入 `api.openai.com`，点击「推演分流与 DNS」。默认路径为 `Proxy → SG-Demo`。推演不会访问目标，示例节点仅供演示。

## 常用操作

| 任务 | 操作 |
| --- | --- |
| 从 Shadowrocket 迁移 | 在「订阅服务」粘贴节点列表、Base64 内容、`shadowrocket://add/` 或 `sub://` 链接。暂不支持完整的 `.conf` 和 `.list` 文件。 |
| 排查节点验证失败 | 启用或刷新运行中的配置时，应用会直连带证书指纹的节点进行验证。查看概览中的[隔离原因](docs/ANYTLS-HYSTERIA2-VALIDATION.md)，重启内核可重试。 |
| 保护自建节点 | 参考[自建 sing-box 加固清单](docs/SELF-HOSTED-SING-BOX.md)，核对管理接口、设备凭据、证书与换证流程。 |
| 切换节点 | 在「代理节点」中点击节点即可固定，点击「自动选择」恢复自动选优。全局代理可跟随原出口或单独选择节点。 |
| 防止意外换节点 | macOS 在「全局概览 → 流量接管 → 断线与防漂移保护」开启。默认关闭，遵循订阅策略。全局代理和 TUN 运行时可锁定受支持的固定节点、限定地区或仅防直连。保护优先于订阅，默认也阻断局域网直连。需管理员授权，仅本次开机有效。[查看限制与恢复方法](docs/LOGIN-PRIVACY-VALIDATION.md#全机断线保护macos-实验功能) |
| 访问内网域名 | Windows 和 macOS 全局代理下，仅解析到内网地址的域名自动直连，无需添加代理绕过。公私地址混合时仍走代理。详见[内网域名解析](#内网域名解析)。 |
| 设置链式代理 | 在「偏好设置 → 链式代理」选择中转、落地节点和目标策略组，再点击「应用并复测」。未选组时只能保存草稿。使用 TUN 时需重新开启 TUN。 |
| 恢复上次接管 | 在「偏好设置 → 通用设置 → 启动与退出」依次开启「启动时自动运行内核」和「启动时恢复流量接管」。 |
| 排查断网 | 打开「网络活动 → 网络医生」检查系统 Hosts 中的疑似 FakeIP。网络医生还会根据最近五分钟内可用的内核日志提示 Hosts 冲突、内网流量走代理，以及同一目标反复超时或拒绝连接。导出时这些提示只保留数量。 |
| 排查旧 FakeIP | 全局代理使用真实地址解析时，默认拒绝向节点转发 `198.18.0.0/15`。旧地址无法反推出原域名，请检查 Hosts 或应用缓存。启用 FakeIP 的配置不受此规则影响。 |
| 备份配置 | 在「偏好设置 → 同步与备份」使用 WebDAV 加密备份。公网服务器请填写最终 HTTPS 地址。 |
| 升级时保留代理端口（macOS） | 建议使用应用内更新。新版会等待旧实例退出，继续使用已配置的端口（默认 7890）。异常退出后，只有记录、进程身份、启动参数和监听端口均匹配的用户态内核才会被请求退出。缺少记录或无法确认归属时，请手动检查占用程序。 |
| 更新应用 | 保存修改，点击左上角版本号 →「更新并重启」。验签后自动还原系统代理、关闭 TUN 并停止内核，重启后恢复原运行状态。macOS 可能要求管理员授权。 |

系统代理只影响遵循系统设置的应用。macOS 可通过管理员授权开启 TUN，与系统代理同时使用。若正在使用 Tailscale 出口节点，需先停用该出口节点才能启动 TUN。

策略组选择按订阅保存。从共享缓存版本升级后，首次启动可能使用订阅默认值，请核对各组选择。应用链式代理可能重载内核并中断连接。如果上次变更未确认，应用会暂停自动启动，请在「偏好设置 → 链式代理」中核对。「保留当前状态」只清除恢复记录，不会再次切换节点。

### 离线启动与规则更新

- 桌面端为 Clash 和原生 sing-box 配置中可识别的 SagerNet 规则提供离线副本，包括 `geoip-cn` 和 `geosite-cn`。sing-box 1.14 及以上支持从初始文件启动。GeoIP 初始文件来自 DB-IP Lite，覆盖范围可能与在线版不同。
- 使用本应用随附的内核时，优先加载当前配置中同一标签、同一地址的有效缓存。缓存损坏时尝试上一个有效版本，再尝试初始文件。网络恢复后会按原下载路径刷新。默认每 24 小时检查，失败按 5、15、30、60 分钟重试，间隔上限为原规则周期。只有内核运行时才会检查。
- 在「分流覆写 → 规则集」查看当前来源、更新时间、下次检查和失败原因。切换到第三方内核后可能没有实时状态。用户托管的规则仍须确认候选版本后才能替换。首次使用无缓存、无初始文件的自定义规则需要联网，避免缺少分流或阻断规则时放行流量。
- 开启「屏蔽广告与遥测域名」保留本地拦截。在有代理 DNS 路径的受支持配置中，内核还会使用可更新的 DNS 广告规则。外部应用自行解析的域名可能不会经过这个过滤器。
- 「IP 情报与黑名单」输入公网 IP 或 AS 号可查看 [DB-IP Lite](https://db-ip.com/) 离线估计和数据月份。这项查询不发送输入内容，也不参与出口验证和风险评分。离线快照按月生成候选，审核后随应用发布。

### 内网域名解析

全局代理保留显式内网分流、订阅中的本地 DNS 域名规则和自定义 Hosts。使用内置内核时，也会检查系统 Hosts。内网直连仍受防火墙和断线保护约束，开启保护时需在允许的内网范围内。

- 对形如 `portal.test.example.com` 的地址，先查本地 DNS。识别的环境标签有 `test`、`dev`、`staging`、`intranet`、`internal` 和 `corp`，位于末两段之前。也识别 `.lan`、`.internal`、`.home.arpa`。名称只决定查询顺序，直连取决于实际返回的 IP。
- 其他域名默认查远程 DNS。域名不存在或 A 查询成功但没有地址时，再向本地 DNS 查询。普通公网域名已有公网地址时不会额外查询本地 DNS。仅缺少 AAAA 记录不会触发回查。
- Windows 和 macOS 系统代理使用系统解析器。macOS TUN 在启动前读取可用的私有 DNS 地址，避免查询回到隧道自身。更换公司网络后可重新开启 TUN 以更新地址。
- 该功能使用 sing-box 1.14 的 [DNS 响应匹配](https://sing-box.sagernet.org/configuration/dns/rule/)。旧版内核、已有自定义响应处理或旧式地址过滤的 DNS 规则保留原解析逻辑。没有配置 DNS 的原生订阅仍由节点解析。

## 快捷键

Windows 将 `⌘` 换成 `Ctrl`，例如 `Ctrl+K` 打开命令面板。

| 快捷键 | 操作 | 快捷键 | 操作 |
| --- | --- | --- | --- |
| `⌘1` | 全局概览 | `⌘6` | 本地网络（仅 macOS） |
| `⌘2` | 代理节点 | `⌘7` | 网络活动 |
| `⌘3` | 订阅服务 | `⌘8` | 路由伙伴 |
| `⌘4` | 分流覆写 | `⌘9` | 出口保护 |
| `⌘5` | 网络检测 | `⌘0` | 流量统计 |
| `⌘,` | 偏好设置 | `⌘K` | 搜索页面和操作 |
| `⌘F` | 在「网络活动」或「流量统计」列表中查找 | | |

## 本地开发

[当前架构](docs/ARCHITECTURE.md) · [Codex 与 Claude Code 共享规范](AGENTS.md) · [专项 Skills 与验证矩阵](docs/VALIDATION.md)

桌面端使用 Tauri 2、React、TypeScript 和 Rust。CI 使用 Rust 1.100.1、Node.js 24 和 pnpm 10.32.1。macOS 需安装 Xcode 命令行工具，Windows 需准备 MSVC C++ 构建工具、Windows SDK 和 WebView2。

在仓库根目录安装依赖，再按平台启动。`NODAL_ROUTE_HOME` 可将开发数据与正式版分开。

```sh
pnpm --dir apps/desktop install --frozen-lockfile
```

**macOS**

```sh
NODAL_ROUTE_HOME="$HOME/Library/Application Support/NodalRoute-Dev" pnpm --dir apps/desktop exec tauri dev
```

**Windows PowerShell**

```powershell
$env:NODAL_ROUTE_HOME = Join-Path $env:LOCALAPPDATA 'NodalRoute-Dev'
pnpm --dir apps/desktop exec tauri dev
```

<details>
<summary>命令行推演、构建与测试</summary>

将 `./profile.yaml` 替换为本地配置路径。分流推演无需启动桌面端。

```sh
cargo run --locked -p cli -- test api.openai.com --port 443 --file ./profile.yaml
```

macOS 构建与测试命令如下。Windows 见 [CI 工作流](.github/workflows/windows.yml)。打包安装程序还需 Python 3.12+ 和 Go（自动选用 1.26.11），首次构建会下载内核源码及依赖。

```sh
pnpm --dir apps/desktop build
pnpm --dir apps/desktop test
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

桌面回归使用模拟 IPC。依赖安装、关键场景、完整截图、Z3 模型和性能对照见[验证矩阵](docs/VALIDATION.md)。

</details>

[版本说明](docs/releases/) · [开发方案](docs/DEVELOPMENT.md) · [架构设计](docs/adr/001-architecture-and-singbox-control.md) · [运行时不变量](docs/INVARIANTS.md) · [发布流程](docs/RELEASING.md)

## 开源许可

NodalRoute 客户端采用 [MIT 许可证](LICENSE)，允许商用、修改和分发，须保留版权和许可声明。

内置的 [sing-box](https://github.com/SagerNet/sing-box#license) 作为独立进程运行，遵循 [GPL-3.0-or-later](licenses/GPL-3.0.txt)。对应源码、依赖和构建脚本随安装包在[同一发行页](https://github.com/akz142857/NodalRoute/releases)提供，文件名为 `sing-box-1.14.9-source.zip`。许可和源码说明位于 macOS 的 `NodalRoute.app/Contents/Resources/cores/` 或 Windows 安装目录的 `cores`。
