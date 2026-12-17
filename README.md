<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/nodalroute-lockup-dark.svg">
    <img src="docs/brand/nodalroute-lockup.svg" width="360" alt="NodalRoute">
  </picture>
</h1>

<p align="center">
  基于 sing-box 的 macOS 代理客户端<br>
  推演域名会走哪条线路，核对实际连接，为 AI 服务设置出口保护。
</p>

<p align="center">
  <a href="https://github.com/akz142857/NodalRoute/releases/latest"><strong>下载 macOS 版</strong></a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#快捷键">快捷键</a> ·
  <a href="#本地开发">本地开发</a> ·
  <a href="https://github.com/akz142857/NodalRoute/issues">反馈问题</a>
</p>

## 核心特性

### 分流规则与实际连接对照

- **分流与 DNS 推演**　输入域名，按需补充端口、协议和进程名，查看命中的规则、DNS 服务器和出站路径。若结果与预期不符，可以对照最近的活动连接，检查预览配置与内核正在使用的配置是否一致。
- **订阅与自定义规则分开管理**　导入 Clash YAML、sing-box JSON 或节点链接后，可为单个订阅或全部订阅添加覆写。比如把 GitHub 和软件包仓库交给指定策略组，刷新订阅时仍保留自己的规则。
- **规则集更新与回退**　为托管规则集指定两个测试域名，一个应当命中，另一个不应命中。新版通过检查后，再决定是否应用。若分流结果不符合预期，可回退到上一版。

### AI 服务选路与出口保护

- **按服务评估线路**　分别查看 Claude、GPT / Codex、Gemini 和 Antigravity 的端点响应、延迟与近期表现，区分无响应、需要验证和请求受限。端点有响应不代表账号一定可以访问该服务。
- **专属策略组自动切换**　按组授权后，同一服务连续出现传输异常时，NodalRoute 会比较候选节点的实测记录。只考虑至少有 3 次有效采样、平均分领先当前节点至少 10 分的候选节点。切换后复测未改善会回退，手动选点会暂停自动切换。
- **[出口保护](docs/AI-EXIT-PROTECTION.md)**　当指定服务可能直连时，默认只提示。也可以选择「确认」或「拦截」，先拒绝有风险的新连接。「确认」模式允许临时放行单项服务 5 分钟，TUN 下不支持临时放行。保护范围限于经过当前内核且能识别服务域名的新连接。

### 在不同网络间切换

- **系统代理与 TUN**　分别查看内核是否就绪、macOS 系统代理是否已接管、TUN 是否运行。遇到断网时，网络医生会检查端口和代理归属。确认存在本应用遗留的代理设置后，可预览恢复范围并还原。
- **内网 DNS 与 Tailscale**　为公司、家庭等场景分别配置域名后缀和内网 DNS。新场景生效后，内核会阻止对其他场景独有域名的解析和连接。使用外部 Tailscale 客户端时，还可检查 MagicDNS、路由重叠和设备连接路径。未使用出口节点时，Tailscale 可以和 TUN 同时运行。正在使用出口节点时，NodalRoute 会阻止启动 TUN。查询失败会自动重试两次。若仍无法确认，请先在 Tailscale 中核对出口节点。手动开启 TUN 时可选「仅本次继续」，应用会再次检查，发现出口节点仍会阻止启动。
- **Wi-Fi 自动化**　按 Wi-Fi 名称切换订阅、分流模式或系统代理。例如，连上办公室网络时自动使用工作配置，回家后切回个人配置。
- **WebDAV 加密备份**　换机时可将订阅和覆写规则在本机用 AES-256-GCM 加密，上传到自己的 WebDAV 服务器，再在另一台 Mac 上用同一口令恢复。

## 界面预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img src="docs/screenshots/overview-light.png" width="100%" alt="NodalRoute 全局概览，显示分流模式、实时流量、系统代理、TUN 和网络检测结果">
</picture>

<p align="center"><sub><a href="docs/releases/1.0.3.md">NodalRoute 1.0.3</a> 全局概览 · 截图使用模拟数据</sub></p>

在「全局概览」查看实时流量，切换规则分流、全局代理或全局直连。界面支持中英文和浅色、深色外观。拖动侧栏分隔线可调整宽度，双击可恢复默认宽度。

## 快速开始

支持 **macOS 13 及以上版本**。Apple Silicon 和 Intel Mac 使用同一个 Universal 安装包。请自备订阅或节点配置。

1. **安装应用。** 在 [GitHub Releases](https://github.com/akz142857/NodalRoute/releases/latest) 下载以 `_universal.dmg` 结尾的文件，打开后将 NodalRoute 拖入「应用程序」，再从那里启动。
2. **准备内核。** 在「全局概览」下载官方 sing-box 内核。如果已有本地可执行文件，可在「偏好设置 → 内核管理」指定路径。
3. **导入配置。** 按 `⌘3` 打开「订阅服务」，输入订阅网址。也可以选择「手动新建」，粘贴 Clash YAML、sing-box JSON 或多行节点链接。
4. **启动并验证。** 回到「全局概览」点击「启动代理」。如果系统代理已关闭且流量尚未接管，NodalRoute 会尝试自动接管 macOS 系统代理。确认「流量接管」中的状态后，打开一个网页，按 `⌘7` 到「实时连接」查看它走了哪个出口。

内核、系统代理和 TUN 各有独立状态。若内核已启动但看不到应用的连接，先检查该应用是否遵循系统代理设置。需要接管更多流量时可选用 TUN，启用时需要管理员授权。请避免多个客户端同时管理系统代理。

macOS 系统代理和 TUN 可以同时开启，二者共用同一内核和分流模式。若界面意外退出，重新打开后会核对 TUN、代理端口和原接管记录。核对通过后保留双开状态。运行中若网卡消失或代理端口持续无响应，概览会提示异常。

如需在正常退出后恢复接管，请在「偏好设置 → 通用设置 → 启动与退出」开启「启动时自动运行内核」和「启动时恢复流量接管」。后者默认关闭。退出前手动关闭的接管方式会保持关闭。系统代理只会恢复到原来的活动网络服务，且不会替换其他应用已启用的代理。自动启动 TUN 时仍需通过出口节点检查，macOS 可能会请求管理员授权。

开启自动路由且上游 DNS 不依赖系统解析时，TUN 会先检查本机 DNS 应答，再申请临时默认解析器，保留 Wi-Fi 原有的 DNS 设置。临时登记丢失时会重试，本机检查连续失败时会释放登记。概览显示 macOS 默认 DNS 是否指向 TUN。特定网络接口、内网域名和应用自带的加密 DNS 仍可能使用其他路径。

在「偏好设置 → 链式代理」中，从当前配置选择中转节点和落地节点。例如选择 `SG-02 → US-01` 后，使用 `US-01` 的连接会先经过 `SG-02`，网站看到的是 `US-01` 的出口。添加规则不会切换当前节点。保存后重载内核，使用 TUN 时需重新开启 TUN。

## 先试一次分流推演

没有订阅也可以查看规则如何生效。打开「订阅服务 → 示例配置」，再到「网络活动 → 分流推演」选择 `Demo Clash YAML`，输入 `api.openai.com`，端口填 `443`，协议选 `TCP`。点击「推演分流与 DNS」，即可查看匹配的规则、DNS 服务器和出站路径。

在默认设置下，示例路径为 `Proxy → SG-Demo`。`SG-Demo` 指向本机 `127.0.0.1:1080`，仅用于演示。**推演不会访问目标**，只有确认实测后才会向目标发送 HTTP(S) 请求。

## 概览圆环与连接健康

左上角圆环和菜单栏共用同一组检测结果。在「偏好设置 → 网络评估」中可单独开关「连接健康监测」。选择 AI 评估「仅手动」不会改变这个开关。升级前已选择「仅手动」的用户首次升级时会保留原来的停测选择。

代理运行时通常每 30 秒检测一次，稳定后延长到 60 秒。切换节点、模式或网络后重新采样。停止代理后暂停检测。圆环只表示本次核实的线路，系统代理与 TUN 是否接管流量请看「流量接管」。AI 服务访问限制、账号验证和 IP 风险仍在下方单独显示。

- **规则分流和全局代理**　通过本地代理端口访问 Google 的 gstatic 和 Cloudflare 测试站点，核对实际连接的出站记录。规则分流优先使用主策略组，全局代理只采纳经过全局出口的实测结果。只确认直连时会提示「尚未核实代理线路」。Apple 站点的直连对比单独显示在「流量接管」旁，对比失败只复测 Apple，不影响圆环评级。
- **全局直连**　通过内核访问 Apple 和 Cloudflare 测试站点，只用已核实的直连结果评级。
- **TUN**　检测请求绑定到当前虚拟网卡，核对 TUN 入站和实际出口，暂停独立的直连对比。

灰色圆环可能表示正在检测、监测已关闭或状态未知。有效结果超过 90 秒后停止显示旧等级。端口或多个站点测试失败会在 3 秒后复测。连续确认同类故障，或内核、接管出现明确异常时显示红色，点按圆环可打开网络医生。

## 体验模式

在「偏好设置 → 通用 → 外观与体验」中切换模式。选择会保存在本机，概览和菜单栏弹窗同步更新。

- **日常模式（默认）**　根据近期检测显示链路状态，减少偶发波动和重复提醒。近期加权平均最多使用同一线路最近三次检测，越新的结果权重越高。悬停在状态球上可查看本次实测数据。
- **专业模式**　每次检测后直接按实测指标评级。圆环旁显示本次响应时间及与上次同线路、同站点的耗时差。下方的 AI 评估保留独立的边缘波动和评分引擎信息。

两种模式都会提示已确认的代理故障。切换模式不会触发重新检测，也不会改变诊断数据、评分权重、自动切换策略或代理设置。

## 快捷键

按 `⌘K` 搜索页面和操作，按 `⌘,` 打开偏好设置。关闭主窗口后，仍可从 macOS 菜单栏管理代理。

| 快捷键 | 页面 | 快捷键 | 页面 |
| --- | --- | --- | --- |
| `⌘1` | 全局概览 | `⌘5` | 网络检测 |
| `⌘2` | 代理节点 | `⌘6` | 本地网络 |
| `⌘3` | 订阅服务 | `⌘7` | 网络活动 |
| `⌘4` | 分流覆写 | `⌘9` | 出口保护 |

## 更新与恢复

- **应用更新**　从 1.0.1 起，可在「偏好设置 → 应用更新」查看发行说明并确认下载安装。正式版默认启动时检查更新，开发版需手动检查。安装前请保存修改、还原 NodalRoute 接管的系统代理、关闭 TUN 并停止内核。1.0.0 用户请先[通过 DMG 升级](docs/releases/1.0.1.md)。
- **已验签但无法安装**　如果内核已停止、TUN 已关闭，系统代理却已切换到其他工具，请打开「代理选项」（旧版可从「全局概览」进入）。确认要保留当前代理后，选择「保留当前设置」并点按「保留设置」。这会清除上次接管的还原记录，当前系统代理保持不变。回到更新页即可继续安装。
- **版本提示**　从 1.0.3 起，点击窗口左上角的应用版本号即可打开更新页。发现新版时，版本号旁会出现蓝点，侧栏底部会显示可更新的版本。运行时左下角状态卡中的版本号属于 sing-box，可在「偏好设置 → 内核管理」单独更新。
- **网络异常**　打开「网络活动 → 网络医生」检查本地监听端口、系统代理归属和 DNS。若发现其他代理工具已接管网络，先确认要保留哪一套设置，再决定是否还原。

## 本地开发

桌面端使用 Tauri 2、React 和 TypeScript，后端使用 Rust 工作区。在 macOS 上准备 Xcode 命令行工具、Rust、Node.js 和 pnpm。[CI](.github/workflows/ci.yml) 使用 Rust 1.95.0、Node.js 24 和 pnpm 10.32.1。

在仓库根目录运行以下命令。示例将开发数据放在单独的目录里，避免与已安装版本共用订阅和设置。

```sh
pnpm --dir apps/desktop install --frozen-lockfile
NODAL_ROUTE_HOME="$HOME/Library/Application Support/NodalRoute-Dev" pnpm --dir apps/desktop exec tauri dev
```

### 命令行工具

使用本地配置文件推演路由，无需启动桌面端。将 `./profile.yaml` 换成自己的文件路径。

```sh
cargo run --locked -p cli -- --help
cargo run --locked -p cli -- test api.openai.com --port 443 --file ./profile.yaml
```

### 构建与测试

```sh
pnpm --dir apps/desktop build
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

在 macOS 上，Vite 开发和构建启动时每 24 小时最多检查一次本地 `target/debug`。编译缓存超过 12 GiB 时，优先清理 `incremental`。如果其余缓存仍超限，一并清理 `.fingerprint`、`build`、`deps` 和 `examples`，下次编译会慢一些。运行 `python3 -B scripts/clean_build.py --dry-run` 可预览当前会清理的路径。

检查会跳过 CI、预览模式、自定义 `CARGO_TARGET_DIR`、符号链接重定向的缓存以及正在构建的目录。直接运行 Cargo 不触发检查。发布目录按[发布流程](docs/RELEASING.md)单独清理。

桌面回归测试使用模拟 IPC 数据。先安装 Python Playwright、Chromium 和 WebKit，完成前端构建后运行以下命令。

```sh
python3 -B scripts/desktop-smoke.py
BROWSER=webkit python3 -B scripts/desktop-smoke.py
```

## 项目文档

- [开发方案](DEVELOPMENT.md) · [架构与内核控制](docs/adr/001-architecture-and-singbox-control.md) · [系统代理与 TUN](docs/adr/002-macos-system-proxy-and-tun.md)
- [网络功能与验证范围](docs/NETWORK-INTELLIGENCE-STATUS.md) · [运行时不变量](docs/INVARIANTS.md)
- [macOS 发布流程](docs/RELEASING.md) · [品牌与图标资源](docs/brand/README.md)
