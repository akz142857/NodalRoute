# iOS 商业候选与发布演练

[开发方案](../NodalRoute-iOS-Development-Plan.md) · [许可核查](../LICENSE-REVIEW.md) · [M3 验收](../M3-ACCEPTANCE.md)

当前仅限本地开发。Store 采用候选 Bundle ID `com.claycosmos.nodalroute.ios`、独立共享钥匙串组与非消耗型内购 `.unlock`。不迁移 M0 凭据。Debug、Release 保留自用身份。不得把自用包用于分发。当前 Team 的开发签名许可不代表获准作为卖方。

## 10 组交付及人工复核项

1. **分发权**。inventory.py 从实际移动端 Go 模块、锁定 Rust 依赖和运行时生成 inventory.json、ThirdPartyNotices.txt，后者嵌入 Store。逐包核对缺失声明、嵌套源码、工具链、传递依赖和品牌授权。比对 [GPLv3 第 6、10、12 条](https://opensource.org/license/gpl-3-0)，要求针对实际组合和商店条款的书面分发结论、对应源码和重建说明或适用的额外授权。单独附声明不能解决冲突。未解决前禁止包括 Beta 在内的对外分发。
2. **主体与平台**。核实有权签约的海外法律实体、组织账号、D-U-N-S、合同及税务银行信息。按 [Apple 5.4](https://developer.apple.com/app-store/review/guidelines/#vpn-apps) 审核 VPN 用途和组织资质。核对 NETunnelProviderManager、两份签名描述文件、Packet Tunnel、钥匙串组、IPv6-only、无可执行规则下载、[提交 SDK](https://developer.apple.com/support/upcoming-requirements/) 及最终归档的 API 报告。
3. **数据与隐私**。首屏先展示数据用途，再进入功能；设置中可复查。两份 PrivacyInfo.xcprivacy 为草案。按[必要原因 API](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitypereasons) 核实计时、UserDefaults、文件时间、磁盘空间和所有静态库。复核 Apple 探测目标、直连 DNS、自动刷新、导出、备份、删除与留存、支持服务及 App Privacy 问卷。变更披露时递增 StoreRoot.current。核验组织、联系人和生效日后发布双语网页，回读两个公开 URL。
4. **地区与加密**。默认无地区。逐个记录允许销售的双字母地区、当地 VPN 许可或无需许可的依据、审核说明和有效期。明确排除中国大陆。复核节点协议、TLS、Reality、Go/Rust 加密和备份算法，按[出口合规说明](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance/)准备问卷和文件。未直接声明加密豁免。
5. **品牌和产品**。沿用仓库图标资产和产品名。复核商标、浅深色图标、首次体验、隐私入口、免费规则推演和连接失败处置。审核截图只用合成内容，覆盖首页、规则预览、配置管理、解锁及实际操作。
6. **双语**。[商店材料](listing.json)覆盖 en-US 与 zh-Hans。生成商店字段、隐私及支持 HTML 草稿、审核说明。真机复核大字号、本地化价格、辅助功能、截图和扩展授权弹窗。
7. **付费**。免费管理本地配置、预览规则。一次购买解锁新建及重连。4.99 仅为美国模拟商店测试值，显示价格来自 StoreKit。只认已验证的匹配交易。前台刷新、监听变更，恢复由用户触发。撤销或未验证时保留现有连接和断开操作。待真实沙盒验证跨安装恢复、退款、取消、待批准和离线场景。
8. **TestFlight**。经授权后另行签名归档，核对源码和归档摘要、App Store Connect 的版本与构建号、产品记录和定价。先小范围内部测试，外部组另行授权，按 [TestFlight 说明](https://developer.apple.com/help/app-store-connect/test-a-beta-version/testflight-overview/) 处理 Beta 审核和构建到期。反馈只含构建号、步骤、错误类别，禁止上传用户数据。
9. **提审**。用[审核手册](reviewer.md)准备隔离端点、验证页与限时凭据。只在受控审核字段另填。核对真实体验、地区文件、IAP 审核截图和双语素材，不把草稿、凭据或内部清单提交。审核拒绝时保留证据编号，修复后重新验证对应版本。
10. **发布与恢复**。人工选择已批准地区、小范围手动发布。首发不依赖分阶段更新。保护失效、数据泄露、错误扣费或持续崩溃立即冻结推广及新分发。按下表演练，禁止主动切断用户 VPN。

| 阶段 | 应急操作与核查 |
| --- | --- |
| Beta | 先停邀，再停测受影响构建，撤销测试凭据并复查可见组和版本 |
| 待审核或待发 | 暂停提交或撤回待审版本，保留现网版本，复核审核状态 |
| 已上线 | 按授权暂停[分阶段更新](https://developer.apple.com/help/app-store-connect/update-your-app/release-a-version-update-in-phases/)或移除受影响地区的销售，复查商店状态。已安装用户仍可能受影响 |
| 修复 | 从上一可信源码创建更高版本，先验证现有加密数据、密钥与购买可恢复，不覆盖用户新配置。复跑门槛，重新提审，抽验后恢复地区和监控 |

演练记录须含责任人、时间、受影响构建、冻结前后状态、恢复版本与双人复核编号。不得假设可远程降级或自动召回。

## 本地验证与交付

从仓库根目录运行下方统一验证。需已有 M0 依赖缓存和 iOS 27.0 模拟器。build 先生成工程并执行回归，rebuild 排错模式不生成候选。检查器没有签名上传或发布动作。

产物在 target/ios-store。把 [approvals.json](approvals.json) 复制到该目录后填写候选摘要、主体、地区和证据索引。各阶段输出 `stage-<阶段>.json` 列出缺项，独立于输入文件，证据用至少六位且含数字的内部记录编号，禁止填密钥或个人资料。外测可选。检查器会比对源码、提交、无签名包、依赖、文案及审核说明。缺证据返回 BLOCKED 和非零退出码。通过仅表示索引齐备，不能验证证据本身或线上状态。签名产物与候选的对应关系、实际授权和政策有效性须独立核实。

## 静态链接内核与源码交付

分发路径见[许可决策与授权询证](distribution.md)。本地构建会生成源码包，签名、分发和发布仍须独立审批。统一验证按以下顺序运行，模拟器须使用本次 build 生成的内核。

```sh
python3 -B -m unittest discover -s scripts/ios/store -p 'test_*.py'
python3 -Bu scripts/ios/store/check.py build
python3 -Bu scripts/ios/store/sourcekit.py rebuild
python3 -Bu scripts/ios/store/simulator.py
python3 -B scripts/ios/store/check.py beta
python3 -B scripts/ios/store/check.py external
python3 -B scripts/ios/store/check.py review
python3 -B scripts/ios/store/check.py release
```

本地重建会在临时目录解开从当前工作区生成的包，使用打包依赖、已安装的工具链和 Apple SDK。只对自己生成并核对过的源码运行重建。不要将第三方 ZIP 放入该目录执行。检查器未使用签名认证材料来源，哈希用于确认本地的一致性。
