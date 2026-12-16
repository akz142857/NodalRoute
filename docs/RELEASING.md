# 发布 macOS 正式版

发布使用受信任的 Mac 和 GitHub Actions。Mac 负责构建、Developer ID 签名和 [Apple 公证](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)。GitHub 验证同一提交的 CI、草稿与下载的磁盘映像，通过后才创建版本标签并公开 Latest Release。

## 准备

- 使用 macOS、Xcode 26 或更新版本、Rust 1.95.0、Node 24、pnpm 10.32.1 和已登录的 GitHub CLI。安装两个 Rust 目标，运行 `rustup target add aarch64-apple-darwin x86_64-apple-darwin`。
- 在钥匙串安装团队 `V49J3X8K3S` 的 Developer ID Application 证书及配对私钥。用 `security find-identity -v -p codesigning` 选择证书，把 40 位大写指纹设为 `APPLE_SIGNING_IDENTITY`。
- 公证优先使用 `APPLE_NOTARY_PROFILE` 指定已配置的 notarytool 钥匙串配置。也支持在签名步骤设置 `APPLE_API_KEY_PATH`、`APPLE_API_KEY`（Key ID）和 `APPLE_API_ISSUER`。先用 `xcrun notarytool history --keychain-profile "$APPLE_NOTARY_PROFILE"` 核对访问权限。凭据保留在本机。不要把私钥、密码或环境文件提交到仓库或 Release。
- 同步根 Cargo.toml、Cargo.lock、桌面 package.json 和 tauri.conf.json 的版本，准备 `docs/releases/<版本>.md`。在 main 推送全部发布改动。PR 和 main 推送都会运行 CI。只有 main 上对应提交的 CI 成功才允许发布。

## 执行

在已审核的提交上依次执行，每一步成功后继续。

```sh
./scripts/release-macos.sh build
./scripts/release-macos.sh sign
./scripts/release-macos.sh stage
```

1. build 只读取 HEAD 归档中的源码，用锁文件构建前端、两种架构的 Rust 发行版和原生图标。输出目录是 `target/distribution/<提交 SHA>/`。应用通过现有内核管理功能单独安装 sing-box。
2. sign 对应用启用 Hardened Runtime 和安全时间戳，先提交应用 ZIP 并装订票据，再封装、签名、公证并装订 DMG。两次提交的 ID 和结果保存在输出目录。挂载只读映像，验证双架构、团队、版本、源提交、Gatekeeper 和公证票据，最后生成 SHA256SUMS。仅在此步骤提供 Apple 凭据。
3. stage 复核 main 与 CI，上传 DMG 和 SHA256SUMS 到草稿，并[手动触发工作流](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)。GitHub 使用限时仓库令牌读取[草稿资产](https://docs.github.com/en/rest/releases/releases)，在 macOS 上重新下载并验证。独立发布任务再次核对 main、CI 和两份资产的 SHA-256，然后公开版本。检查工作流结果、标签指向、Latest 和公开下载摘要。

## 中断恢复

- 公证等待超时后在同一提交上重跑 sign，会复用已记录的提交 ID。若 Apple 拒绝，使用相同凭据运行 `xcrun notarytool log` 查看原因，修正后构建新提交。
- build 会拒绝覆盖同一提交的已有构建。重新构建前先移走该提交的整个输出目录，避免混用票据。
- 已有草稿时先检查资产与签名。需要重试时，在 Actions 的 Publish notarized macOS release 中选择 main，输入原草稿 ID 和本机装订后 DMG 的 SHA-256。已有标签时停止，核实已发布版本，不移动标签。
