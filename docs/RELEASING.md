# 同步发布 macOS 和 Windows 正式版

发布使用受信任的 Mac 和 GitHub Actions。Mac 负责构建、Developer ID 签名和 [Apple 公证](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)。Windows 安装包来自同一提交的 Windows installer 工作流。两个平台共用一份草稿，所有文件验证通过后才创建版本标签并公开 Latest Release。

## 准备

- 使用 macOS、Xcode 26 或更新版本、Rust 1.100.1、Node 24、pnpm 10.32.1 和已登录的 GitHub CLI。安装两个 Rust 目标，运行 `rustup target add aarch64-apple-darwin x86_64-apple-darwin`。
- 在钥匙串安装团队 `V49J3X8K3S` 的 Developer ID Application 证书及配对私钥。用 `security find-identity -v -p codesigning` 选择证书，把 40 位大写指纹设为 `APPLE_SIGNING_IDENTITY`。
- 公证优先使用 `APPLE_NOTARY_PROFILE` 指定已配置的 notarytool 钥匙串配置。也支持在签名步骤设置 `APPLE_API_KEY_PATH`、`APPLE_API_KEY`（Key ID）和 `APPLE_API_ISSUER`。先用 `xcrun notarytool history --keychain-profile "$APPLE_NOTARY_PROFILE"` 核对访问权限。凭据保留在本机。不要把私钥、密码或环境文件提交到仓库或 Release。
- 同步根 Cargo.toml、Cargo.lock、桌面 package.json 和 tauri.conf.json 的版本，准备 `docs/releases/<版本>.md` 和 `docs/releases/<版本>-windows.md`。在 main 推送全部发布改动。对应提交的 CI 和 Windows installer 均成功后才允许发布。
- [Tauri 更新签名](https://v2.tauri.app/plugin/updater/)使用 NodalRoute 独立密钥。客户端公钥在 `apps/desktop/src-tauri/tauri.conf.json`。签名机默认读取 `~/.tauri/nodalroute.key`，也可用 `TAURI_SIGNING_PRIVATE_KEY_PATH` 指定文件。若私钥加密，仅在 sign 时提供 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`。私钥权限设为 `0600`，另存加密备份。丢失旧私钥后，已安装客户端无法直接信任新密钥，需要重新分发 DMG。

## 内置 sing-box

两端均需 Python 3.12+ 和支持工具链自动下载的 Go。`scripts/bundle_core.py` 校验上游归档和 Go 模块，使用 Go 1.26.11 构建独立进程。Windows 由 Tauri 构建钩子调用，macOS 正式版由发布脚本调用。内置版关闭 NaiveProxy 出站和 USB/IP，使用外部 WinDivert，Windows 另附 Wintun 许可。

升级内核时复核上游许可、构建标签、依赖和最低系统要求，更新脚本里的版本、提交和校验值，并同步 README。用 `python3 -B scripts/test_bundle_core.py` 在 Mac 上验证两端内核及源码包离线重建。

发行页和两个更新清单都要指向同一版本的 `sing-box-<内核版本>-source.zip`。该包包含上游源码、实际依赖的 Go 模块和构建脚本。分发安装包或更新包期间，须保持对应源码可下载。镜像分发时也要提供对应源码和明确的下载说明。

## 执行

在已审核的提交上依次执行，每一步成功后继续。

发布脚本自动使用 `.github/workflows/ci.yml` 指定的 Rust 版本。构建前检查两个 macOS 编译目标，依次寻找满足 3.12 版本要求的 `python3`、`python3.12`、`python3.13` 或 `python3.14`。可先运行 `python3 -B scripts/github-release.py check` 校验双端更新地址、版本和发版说明。构建可与同一提交的 CI 并行，发布前必须确认双端工作流都已通过。

```sh
./scripts/release-macos.sh build
./scripts/release-macos.sh sign
python3 -B scripts/github-release.py windows
python3 -B scripts/windows-update.py "target/distribution/$(git rev-parse HEAD)"
./scripts/release-macos.sh stage
```

1. build 从 HEAD 归档构建前端、双架构应用、内核和图标，并生成两端共用的 sing-box 源码包。输出目录是 `target/distribution/<提交 SHA>/`。
2. sign 先签名 Contents/MacOS 下的 sing-box，再签名应用，两者均启用 Hardened Runtime 和安全时间戳，先提交应用 ZIP 并装订票据，再封装、签名、公证并装订 DMG。两次提交的 ID 和结果保存在输出目录。用同一份已装订的 Universal 应用生成 `NodalRoute.app.tar.gz`，签名绑定版本号。脚本挂载只读映像，验证双架构、团队、版本、源提交、Gatekeeper 和公证票据，逐文件对比更新包，使用客户端内置公钥在临时目录验签并替换测试应用。仅此步骤需要 Apple 凭据和更新私钥。
3. windows 下载并校验 Windows x64 的 CI 产物，拒绝覆盖已有安装包。`windows-update.py` 使用同一把更新私钥签署安装包，生成独立的 `latest-windows.json` 和 `SHA256SUMS-windows`。更新签名与 Authenticode 代码签名相互独立。
4. stage 比对 CI 安装包、用客户端公钥验签并复核磁盘映像，将两个平台的安装包、更新文件及内核源码包共九个文件纳入总表 `SHA256SUMS`。十个文件共同上传到草稿，并[触发工作流](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)。GitHub 重新下载并核验全部文件，独立发布任务再核对 main、两项 CI、正文和所有文件的摘要。公开后核实标签、`latest.json`、`latest-windows.json` 和版本化下载地址。

发布工作流成功后，在本机保持同一个提交并运行 `./scripts/release-macos.sh published`。它只读核对 Latest、标签指向、正文和十个文件的摘要，并从用户实际访问的地址下载两份更新清单及总校验表，与本地签名产物逐字节比对。若下载缓存尚未刷新，稍后单独重跑此检查，保留现有标签和版本。

## 构建文件清理

`sign` 成功并核对当前提交的校验和与更新清单后，自动清理该提交的 `target/`、`source/`、`volume/`、公证用 ZIP、图标临时文件和构建标记。DMG、签名更新包、内核源码包、清单、校验和、Apple 公证记录和 Windows 文件保留。校验失败或 Cargo 仍在构建时跳过清理。

如果清理被跳过，确认仍在对应提交后可运行 `python3 -B scripts/github-release.py cleanup "$(git rev-parse HEAD)"`。这条命令只在本机重新校验并清理，不会上传文件或发布版本。

## 应用内验收

- 没有升级入口的版本（包括 1.0.0）需要先通过 DMG 安装一次带更新功能的版本。从下一个版本开始，可在「偏好设置 → 应用更新」检查、下载和安装。正式版启动时默认检查一次，可单独关闭。调试构建只支持手动检查。设置与 sing-box 内核更新互相独立。
- 用较旧版本检查同版本、更新版本和缺失清单。只有更高的稳定版本应出现侧栏入口。检查不会自动下载。清单最多 256 KiB，压缩包最多 256 MiB，解压上限为 512 MiB。内核或 TUN 提供本地 mixed 端口时，检查与下载使用该端口。
- 验证取消后可重新下载，断网、错误签名和版本不符时无法安装。只在内存保留通过校验的更新包，正常退出后需要重新下载。退出设置并重新进入时应保留进度。
- 保存编辑后点击「更新并重启」，或「仅下载」后点击「安装并重启」。核对验签前代理不中断，安装前自动解除接管并停止内核。取消 TUN 授权、代理冲突或还原记录未清理时应拒绝安装。安装失败应尝试在原进程恢复。
- 分别验证已停止、仅内核、系统代理、TUN、双接管。新版首次启动按更新前的配置、分流模式及网络服务恢复一次，独立于日常启动偏好。确认更换网络或外部代理后不会覆盖新代理，TUN 重新授权被拒时显示错误。应用更新不改写配置目录，未提供跨版本数据迁移回滚。
- 复测升级后的端口交接时，先让旧版 TUN 的混合端口保持多条已建立的 TCP 连接，再启动更新。记录旧服务退出、端口可重新绑定、原模式及接管恢复的时间。仅验证签名包替换无法覆盖此场景。

### macOS 升级端口交接复测

普通启动、更新重启和安装失败回退共用端口等待逻辑。每 250 毫秒检查原端口，10 秒后若 TCP 仍无法绑定且未找到监听者，最多等待至总计 45 秒。等待期间不切换端口，不反复向进程发信号。确认持续监听或超时后才报告冲突。同一配置重试成功后继续恢复保存的服务和 TUN。停止、退出或紧急还原会中断等待。

2026-12-21 在 Apple Silicon Mac 上，以签名的内置 sing-box、独立端口及关闭自动路由的真实测试 TUN 复测。旧服务退出后，6 条 TCP 连接处于 `TIME_WAIT`，普通用户约 30.65 秒后才能重新绑定。另一次由 1.2.5 和修复版测试进程交接升级记录，关闭日常自动启动，修复版首次绑定失败，约 40 秒后在原端口恢复全局模式、测试系统代理和真实 TUN，期间未发出端口冲突。测试前后日常代理、默认路由、原内核进程和网卡列表一致。

跨进程测试使用临时数据目录、模拟系统代理服务和独立的管理员授权进程，未替换日常应用或正式 launchd 服务。正式安装包仍需单独验证应用内更新及真实网络接管。

验证异常退出时，分别将 `NODAL_ROUTE_TEST_SING_BOX` 指向两种已核验的内核。用签名内置版运行 `cargo test -p singbox-manager idle_kernel_exits -- --ignored`，确认父进程管道关闭后内核自动退出。用不带该机制的独立版运行 `cargo test -p orchestrator --lib kernel_handoff::tests::orphan_round_trip -- --ignored`，确认仅接管身份和配置均匹配的残留进程。内置版会自行退出，无法模拟持续监听的孤儿进程。

## 中断恢复

- 公证等待超时后在同一提交上重跑 sign，会复用已记录的提交 ID。若 Apple 拒绝，使用相同凭据运行 `xcrun notarytool log` 查看原因，修正后构建新提交。
- build 会拒绝覆盖同一提交的已有构建。重新构建前先移走该提交的整个输出目录，避免混用票据。
- 已有草稿时先检查资产与签名。需要重试时，在 Actions 的 Publish notarized macOS release 中选择 main，输入原草稿 ID 和本机 `shasum -a 256 SHA256SUMS` 得到的摘要。已有标签时停止，核实已发布版本，不移动标签。
