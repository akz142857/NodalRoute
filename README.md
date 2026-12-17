<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/nodalroute-lockup-dark.svg">
    <img src="docs/brand/nodalroute-lockup.svg" width="360" alt="NodalRoute">
  </picture>
</h1>

<p align="center">
  基于 sing-box 的 macOS 和 Windows 代理客户端<br>
  推演域名会命中哪条规则，核对实际连接经过的节点和出口，为 AI 服务设置出口保护。
</p>

<p align="center">
  <a href="https://github.com/akz142857/NodalRoute/releases/latest"><strong>下载 macOS / Windows 版</strong></a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#订阅导入与刷新">订阅导入</a> ·
  <a href="#流量接管与网络切换">流量接管</a> ·
  <a href="#快捷键">快捷键</a> ·
  <a href="#本地开发">本地开发</a> ·
  <a href="https://github.com/akz142857/NodalRoute/issues">反馈问题</a>
</p>

## 核心特性

| 想了解什么 | 从哪里看 |
| --- | --- |
| 访问某个域名时，哪条规则会生效？ | 在「网络活动 → 分流推演」选择配置，输入域名或 IP，查看命中的规则、DNS 服务器和出站路径。可补充端口、协议和进程名。 |
| 浏览器刚才走了哪个节点？ | 在「网络活动 → 实时连接」查找对应请求，核对实际出站。也可以从连接跳到分流推演，检查配置与实际结果是否一致。 |
| GPT、Claude 和 Gemini 的出口一样吗？ | 在「全局概览 → 查看链路」分别实测各个目标，查看经过的节点、出口地区、HTTP 状态和耗时。Gemini 单独显示 Google 识别的地区。 |
| 如何防止 AI 服务意外直连？ | 在「出口保护」选择服务和保护方式。默认只提示，也可以先拦截有风险的新连接，再决定是否临时放行。 |
| 代理启动后仍然无法上网？ | 在「全局概览」核对流量接管状态，再到「网络活动 → 网络医生」检查监听端口、系统代理归属和 DNS。 |

## 界面预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img src="docs/screenshots/overview-light.png" width="100%" alt="NodalRoute 全局概览，展开 GPT 链路后显示请求经本机代理端口和 Seattle 节点从美国出站">
</picture>

<p align="center"><sub>macOS 全局概览 · 使用模拟数据 · <a href="docs/screenshots/overview-light.png">浅色</a> / <a href="docs/screenshots/overview-dark.png">深色</a></sub></p>

图中「出口网络综合」显示日本，GPT 请求却经 Seattle 节点从美国出站。规则分流可以让不同目标走不同线路。展开「查看链路」后，选择「默认」可对照配置路径和实测路径，也可单独检测 GPT、Claude、Gemini 或「直连」。直连检测不使用本地代理端口，仍可能受 VPN 或 TUN 影响。

## 快速开始

从 [GitHub Releases](https://github.com/akz142857/NodalRoute/releases/latest) 下载对应平台的安装包。实际联网需要自备订阅或节点，也可以先用[示例配置推演分流](#先试一次分流推演)。

| 平台 | 安装包 | 流量接管与系统集成 |
| --- | --- | --- |
| macOS 13 及以上 | `*_universal.dmg`，Apple Silicon 和 Intel 通用。将 NodalRoute 拖入「应用程序」后打开。 | 系统代理、TUN、菜单栏、Wi-Fi 场景、本地网络与 Tailscale 诊断 |
| Windows x64 | `*_x64-setup.exe`，按当前用户安装，使用 Microsoft Edge WebView2。 | 当前用户的系统代理和系统托盘。暂不提供 TUN、Wi-Fi 场景和「本地网络」页面。 |

Windows 安装程序尚未做 Authenticode 签名，系统可能显示「未知发布者」。可在 PowerShell 中运行 `Get-FileHash .\NodalRoute_*_x64-setup.exe -Algorithm SHA256`，与同一版本的 `SHA256SUMS-windows` 核对。应用内更新会另行验证更新签名。

1. **准备内核。** 在「全局概览」点击「下载官方内核」。已有 sing-box 可执行文件时，可在「偏好设置 → 内核管理」指定路径。
2. **导入并保存。** 打开「订阅服务」，粘贴订阅网址并点击「导入订阅」，或选择「手动新建」粘贴本地配置。检查预览中的可导入节点和异常项，再保存配置。
3. **启用配置。** 保存后在弹窗中确认「启用此配置」，也可稍后点击订阅卡片启用。希望浏览器等应用使用系统代理时，勾选「同时开启系统代理」。仅保存不会启动内核，启用配置也不会自动开启 TUN。
4. **验证连接。** 在「全局概览 → 流量接管」确认接管方式。用浏览器打开网页，在「网络活动 → 实时连接」查找该域名，核对实际出口。

下次使用同一配置时，可直接在「全局概览」点击「启动代理」。若系统代理已关闭、流量尚未接管，应用会尝试自动开启系统代理。系统代理只影响遵循该设置的应用。终端用户可从命令面板复制代理环境变量，Windows 提供 PowerShell 命令。

## 先试一次分流推演

1. 在「订阅服务」点击「示例配置」，无需启动内核。
2. 打开「网络活动 → 分流推演」，选择 `Demo Clash YAML`。目标填 `api.openai.com`，端口填 `443`，协议选 `TCP`。
3. 点击「推演分流与 DNS」。默认设置下，DNS 服务器为 `remote-dns`，出站路径为 `Proxy → SG-Demo`。示例节点指向本机 `127.0.0.1:1080`，仅供演示。

**推演不会访问目标。** 选择「实测直连与代理」并确认后，应用才会向目标发送 HTTP(S) 请求。实测使用当前运行的内核，忽略推演表单中的协议和进程条件。

## 订阅导入与刷新

- **配置与节点。** 支持 Clash YAML、sing-box JSON、节点链接、列表和 Base64 内容。常用组合包括 VLESS + Reality + Vision、Trojan TLS、Hysteria2 和 AnyTLS。
- **从 Shadowrocket 迁移。** 可粘贴 `shadowrocket://add/`、`sub://` 或 Base64 编码的 VLESS 链接。遇到包装的订阅地址，先核对隐藏了敏感信息的来源，再选择下载路径并点击「拉取并预览」。暂不支持完整的 `.conf` 配置和 `.list` 规则文件。
- **处理异常项。** 预览会列出不支持的项目和阻断原因。移除阻断项后只能另存为本地快照。需要继续跟随订阅更新时，请先修正来源配置。
- **刷新与回退。** 可为各订阅分别设置刷新间隔和下载路径。若当前选中的节点被移除，应用会暂停定时刷新，等待确认切换。刷新失败时保留原配置，连续失败五次后暂停定时重试。

### 证书验证与节点隔离

启用配置或刷新正在运行的配置时，应用会直连指定了整张证书 SHA-256 指纹的节点，核对指纹、有效期和服务器名称。Hysteria2 使用 UDP，AnyTLS 使用 TCP。只有带指纹的 Hysteria2 节点明确允许跳过常规校验时，证书名称才可以与 SNI 不同，此时内核在连接时核对公钥。AnyTLS 仍会校验证书名称。

个别节点验证失败或超时时，应用会在本次运行中隔离它们，并在「全局概览」显示原因，订阅原文保持不变。若隔离会中断指定路由、导致没有可用代理或使默认流量转为直连，应用会取消切换并保留原配置。重启内核或重新开启 TUN 可再次验证。详见[证书验证与隔离测试](docs/ANYTLS-HYSTERIA2-VALIDATION.md)。

## 分流与出口保护

- **自定义分流。** 在「分流覆写」为单个订阅或全部订阅添加规则，刷新订阅时保留覆写。托管规则集可用应当命中和不应命中的两个域名检查新版，确认后再应用，必要时可回退。
- **链式代理。** 在「偏好设置 → 链式代理」选择中转和落地节点。例如设置 `SG-02 → US-01` 后，使用 `US-01` 的连接先经过 `SG-02`，网站看到的是 `US-01` 的出口。添加规则不会切换当前节点。保存后重载内核，使用 TUN 时需重新开启 TUN。
- **AI 服务评估。** 分别查看 Claude、GPT / Codex、Gemini 和 Antigravity 的端点响应、延迟和近期表现。端点有响应不代表账号一定能访问服务。授权专属策略组自动切换后，连续传输异常会触发候选比较。候选节点至少需要 3 次有效采样，且平均分领先当前节点至少 10 分。切换后复测未改善会回退，手动选点会暂停自动切换。
- **[出口保护](docs/AI-EXIT-PROTECTION.md)。** 「确认」和「拦截」都会先拒绝可能直连的新连接。「确认」允许对单项服务临时放行 5 分钟，影响经过同一内核的所有应用。TUN 下不支持临时放行。保护范围限于经过当前内核且能识别服务域名的新连接。

## 流量接管与网络切换

**启动时恢复。** 在「偏好设置 → 通用设置 → 启动与退出」开启「启动时自动运行内核」，再按需开启「启动时恢复流量接管」。后者默认关闭。应用会尝试恢复正常退出前启用的接管方式，保留其他应用的代理设置。关闭自动运行内核会清除已保存的接管恢复设置。

**内网 DNS。** 在「偏好设置 → DNS 设置」为办公室、家庭等场景指定域名后缀和内网 DNS。切换网络后手动选择场景，保存并重载内核或重新开启 TUN。内核会阻止对其他场景独有域名的解析和连接。此功能只覆盖经过内核的流量。

### macOS 上的 TUN 与 Wi-Fi

- **系统代理和 TUN** 可以同时运行，共用内核和分流模式。TUN 需要管理员授权，可按路由接管未使用系统代理的应用。启动时可单独恢复 TUN，即使其他应用已接管系统代理，也会保留其设置并尝试恢复 TUN。
- **Tailscale** 未使用出口节点时可与 TUN 共存。正在使用出口节点时，应用会阻止启动 TUN。若重试后仍无法确认状态，请先在 Tailscale 核对出口节点。手动开启 TUN 时可选「仅本次继续」，应用仍会再次检查。
- **TUN DNS** 在开启自动路由且上游 DNS 不依赖系统解析时，会先检查本机 DNS 应答，再申请临时默认解析器，保留 Wi-Fi 原有的 DNS 设置。概览会显示默认 DNS 是否指向 TUN。应用自带的加密 DNS 仍可能走其他路径。
- **Wi-Fi 场景** 可按网络名称自动切换订阅、分流模式或系统代理。

## 概览圆环与连接健康

全局概览与菜单栏或托盘弹窗共用连接健康结果。圆环只反映本次核实的线路。接管状态看「流量接管」，账号验证、访问限制和 IP 风险看「网络与 AI 环境评估」。

在「偏好设置 → 网络评估」可单独开关「连接健康监测」。开启后，代理运行期间通常每 30 秒检测一次，稳定后延长到 60 秒。切换节点、模式或网络会重新采样。超过 90 秒的结果不再显示等级。

- **规则分流和全局代理** 会核对测试请求的实际出站。只确认直连时会提示「尚未核实代理线路」。Apple 测试站点的直连对比单独显示，不影响圆环评级。
- **全局直连** 只使用已核实的直连结果评级。macOS 启用 **TUN** 后，检测会绑定虚拟网卡，核对 TUN 入站和实际出口。
- **灰色圆环** 表示正在检测、监测已关闭或状态未知。端口或多个站点无响应时，应用会在 3 秒后复测。确认故障后可点击红色圆环打开「网络医生」。

### 体验模式

在「偏好设置 → 通用设置 → 外观与体验」中切换。日常模式（默认）综合同一线路最近几次检测，减少偶发波动带来的提醒。专业模式按本次实测评级，显示响应时间及与上次同线路、同站点的耗时差。切换模式不会触发重新检测或改变自动切换策略。

## 快捷键

下表使用 macOS 快捷键。Windows 将 `⌘` 换成 `Ctrl`，例如 `Ctrl+K` 打开命令面板，`Ctrl+,` 打开偏好设置。关闭主窗口后，仍可从菜单栏或系统托盘管理代理。

| 快捷键 | 操作 | 快捷键 | 操作 |
| --- | --- | --- | --- |
| `⌘1` | 全局概览 | `⌘6` | 本地网络（仅 macOS） |
| `⌘2` | 代理节点 | `⌘7` | 网络活动 |
| `⌘3` | 订阅服务 | `⌘8` | 路由伙伴 |
| `⌘4` | 分流覆写 | `⌘9` | 出口保护 |
| `⌘5` | 网络检测 | `⌘K` | 搜索页面和操作 |
| `⌘,` | 偏好设置 | `⌘F` | 在「网络活动」的当前列表中查找 |

## 更新与恢复

- **应用更新。** 点击窗口左上角的版本号，或打开「偏好设置 → 应用更新」。正式版默认在启动时检查，开发版需手动检查。安装前保存修改，还原 NodalRoute 接管的系统代理，关闭已启用的 TUN 并停止内核，再点击「安装并重启」。macOS 1.0.0 用户需先通过 DMG 升级。sing-box 在「偏好设置 → 内核管理」单独更新。
- **已验签但无法安装。** 按更新页提示处理仍在运行的内核或 TUN。若系统代理已由其他工具接管，确认要保留它时，在「代理选项」选择「保留当前设置」并点击「保留设置」。这只会清除上次接管的还原记录。保持应用打开，返回更新页即可继续安装。
- **停止内核后断网。** 打开「网络活动 → 网络医生」。如果提示「代理仍指向已停止的内核」，先核对受影响的网络服务，再选择「恢复原代理设置」。直接使用「还原网络」可能会关闭其他工具设置的代理。
- **WebDAV 加密备份。** 在「偏好设置 → 同步与备份」将订阅和覆写规则在本机用 AES-256-GCM 加密，上传到自己的 WebDAV 服务器。恢复时使用同一口令。公网地址须填写最终 HTTPS 地址，应用不会跟随重定向。

## 本地开发

桌面端使用 Tauri 2、React 和 TypeScript，后端使用 Rust 工作区。[macOS CI](.github/workflows/ci.yml) 和 [Windows CI](.github/workflows/windows.yml) 使用 Rust 1.95.0、Node.js 24 和 pnpm 10.32.1。macOS 需安装 Xcode 命令行工具，Windows 需准备 MSVC C++ 构建工具、Windows SDK 和 WebView2。

在仓库根目录安装前端依赖，再按平台启动。示例用 `NODAL_ROUTE_HOME` 将开发数据与正式版分开，系统代理等系统设置仍然共用。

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

### 命令行工具

将 `./profile.yaml` 换成本地配置路径。以下命令可在不启动桌面端的情况下推演分流并导出 sing-box 配置。

```sh
cargo run --locked -p cli -- --help
cargo run --locked -p cli -- test api.openai.com --port 443 --file ./profile.yaml
cargo run --locked -p cli -- compile ./profile.yaml --out ./config.json
```

需要验证证书指纹时，桌面端只显示离线模板。CLI 导出时需在 `compile` 命令后追加 `--verify-pins`，明确允许直连节点验证证书。导出的配置可能包含节点凭据，请妥善保管。

### 构建与测试

在 macOS 上运行前端构建、单元测试和 Rust 工作区检查。Windows 安装包构建与回归测试见 [Windows 工作流](.github/workflows/windows.yml)。

```sh
pnpm --dir apps/desktop build
node --test apps/desktop/tests/*.test.mjs
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

桌面回归测试使用模拟 IPC 数据。安装 Python Playwright、Chromium 和 WebKit，完成前端构建后运行以下命令。

```sh
python3 -B scripts/desktop-smoke.py
BROWSER=webkit python3 -B scripts/desktop-smoke.py
```

macOS 上启动 Vite 开发或构建时，每 24 小时最多检查一次本地 `target/debug`。编译缓存超过 12 GiB 时优先清理 `incremental`，仍超限时再清理其他构建缓存。运行 `python3 -B scripts/clean_build.py --dry-run` 可预览清理范围。直接运行 Cargo 不触发检查。

## 项目文档

- [版本说明](docs/releases/) · [macOS 和 Windows 发布流程](docs/RELEASING.md) · [品牌与图标资源](docs/brand/README.md)
- [开发方案](DEVELOPMENT.md) · [架构与内核控制](docs/adr/001-architecture-and-singbox-control.md) · [macOS 系统代理与 TUN](docs/adr/002-macos-system-proxy-and-tun.md)
- [网络功能与验证范围](docs/NETWORK-INTELLIGENCE-STATUS.md) · [运行时不变量](docs/INVARIANTS.md) · [AI 出口保护](docs/AI-EXIT-PROTECTION.md)
