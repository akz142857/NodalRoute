# iOS 分发许可决策与授权询证

当前选择保留自用和受控本地验证，商业分发默认关闭。产品如需保持闭源并通过 App Store 提供一次性内购，优先取得覆盖完整权利链和 Apple 渠道的书面额外许可。未核清权利前，不向测试用户交付该组合，也不将桌面许可证或开发签名视为移动端授权。

## 判断依据

[固定上游](https://github.com/SagerNet/sing-box/tree/45705f2fd5aaece9b64ee55802b5ec04e658c6a0) 的 LICENSE 与 README 含 GPL-3.0-or-later 及名称和关联声明。两个二进制分别静态链接内核。App 另含 Rust。独立仓库、进程拆分、FFI、收费与否都不能单独确定组合作品范围。免费试用和一次性内购也不能自动解决用户获得和修改代码的权利。

按 [GPLv3 第 4、5、6、10、12 条](https://opensource.org/license/gpl-3-0) 复核收取副本费用、修改标识、组合物的适用条款、对应源码与附加限制。安装信息条款是否触发取决于具体产品和交易，不能据此直接交付组织签名密钥。按 [Apple 开发者协议](https://developer.apple.com/support/terms/apple-developer-program-license-agreement/) 核对 FOSS 义务、签名和分发条款，并另核实际签署的付费协议、[标准或定制 EULA](https://www.apple.com/legal/internet-services/itunes/dev/stdeula/)、使用规则和地区法律。两边义务无法同时履行时，停止相应分发。

## 证据范围

- `inventory.json` 记录编译闭包、Rust 构建依赖、根声明与许可证原文摘要。主项目的 MIT 声明保留在自有代码范围。复核第三方文件、Go 运行时、Rust 标准库、MPL 组件、嵌套 LICENSE/NOTICE、品牌及授权链。自动识别基于冻结版本的许可证文本，不能代替完整法律判断。
- `rights.json` 列出识别出的 GPL 组件及版本。组织内部证据库逐项保留权利人、贡献者权利来源、适用提交或版本、文件、修改方式、签名主体、期限、地区、渠道、再许可、升级和终止后义务。不要把合同、凭据或用户数据放入源码库。相同授权可在确实覆盖多个组件时共用同一记录编号。
- `NodalRoute-iOS-source.zip` 是供审查的源码候选。内含移动端源码、依赖归档、配置、构建配方、修改记录和上游声明。源码重建结果与包摘要绑定。它不构成向公众提供源码的事实，也不会改变现有代码的许可。
- 将模板复制到本地审批文件后，用 `distribution` 绑定主体、排好序的地区代码、源码包摘要、有效期和 `modules` 字典。每个键必须为 `模块路径@版本`，值为证据编号。通用项覆盖组合物判断、苹果条款、全部第三方和品牌复核。外层 `candidate` 绑定对应无签名构建。

## 两条路径

1. `additionalPermission` 需要权利链和 App Store、TestFlight 实际授权编号。逐个确认覆盖第三方 GPL 依赖和修改，不能只向主项目取证。其余第三方义务独立履行。若无法取得，评估有清晰商用授权的替代内核，并重做协议、隐私、性能和断线保护验收。
2. `gpl` 需要组合物许可决定、源码交付、安装信息适用性与无附加限制的独立审核。若采用公开下载方式，在 `distribution.json` 填写经核实、长期可用的版本化 HTTPS 页面，使用固定路径避免构建摘要循环引用。页面应有准确的版本、源码包、摘要、重建说明、变更及许可证。把位置同时放入商店分发材料，验证用户可免费访问并保留交付记录。应用内显示链接不能代替渠道审核。公开源码、改动项目许可和托管服务另需明确授权。

## 询证草案，尚未发送

We are evaluating distribution of an independently branded iOS VPN client. Both the Swift host app and its Packet Tunnel extension statically link a modified Go engine. The host additionally links our Rust compiler. Users provide their own nodes. We are considering a free download with a non-consumable in-app purchase for connections.

Please confirm which modules, versions, files and contributors you can license, including transitive dependencies in the accompanying inventory. Can you grant written permission for modification, static linking, Apple's signing and distribution mechanisms, internal and external TestFlight, and paid App Store distribution of the combined application with proprietary components? Please specify any source, notice, branding, sublicensing, regional, support, fee, update, revocation and survival conditions, plus all third-party exclusions. We will check uncovered rights separately. No implied endorsement is sought.

发送前由主体负责人复核措辞与最小附件。只附可披露的模块名、版本、变更摘要和使用方式。不得直接发送整个本地源码包。
