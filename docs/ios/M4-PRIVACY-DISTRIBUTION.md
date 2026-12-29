# M4 隐私 API 与移动端许可验收

2026-12-28 · 接续 [首轮验收](M4-ACCEPTANCE.md) · [分发决策与询证草案](store/distribution.md)

## 隐私风险与改动

前一版 Store 扩展的未定义符号中含 `_stat`、`_lstat`、`_fstat`、`_fstatat`。Go 文件、解析器以及上游本地 DNS 组件都可能到达文件元数据操作。固定版本的 Darwin DNS 实现还包含直接使用 mDNSResponder 套接字的私有通信路径。链接不代表实际访问，不能依据容器文件访问理由解释系统配置读取。

- 移动端不再注册上游 Darwin 本地 DNS 组件。引导解析仅支持 IN A/AAAA，通过 Darwin 的 Go 系统解析器调用 getaddrinfo，使用上下文取消和五秒上限，无备用公共 DNS，不生成额外缓存时间。地址族缺失给出空结果，防止误将另一族当作不存在。未改变用户流量的规则、端口 53 保护或固定出站。
- 在固定 Go 工具链临时副本中，四个文件元数据操作返回 EPERM，并移除对应的系统调用绑定。只对 iOS arm64 设备与模拟器的 Go 内核生效。保留 Swift 容器和用户导入功能。没有修改宿主工具链、系统设置、桌面内核或全局文件权限。需要新增基于文件的功能或升级 Go 时必须复核。
- 比对原始工具链源文件摘要，检查移动内核归档、桥接库和扩展，拒绝私有 DNS 标记及未预期的文件时间戳和容量导入。扩展保留原来的计时理由 35F9.1。主 App 的用户选择文件与本地保存场景须分别核对 C617.1 和 3B52.1。参见 [Apple 必要原因 API](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitypereasons)。
- 使用模拟应答覆盖地址族、取消、非法请求和拒绝后不切换解析器。模拟器走已裁剪的 iOS 内核及合成的内存包。未在 Ziy 建立 VPN，未对真实域名、节点或蜂窝网络发起验证。上架前还需检查签名归档、各系统版本、真实节点域名解析、NAT64、网络切换和最终隐私报告。

## 验收过程

首次 Python 回归使用了应被拒绝的示例域名作为模拟成功样例。修正合成输入，保留对示例域名的拒绝。首次并发回归在绑定同号 UDP 测试端口时失败。旧测试先选 TCP 端口，稍后才尝试取得 UDP 端口，未记录具体系统错误。测试改为启动前同时绑定两者，仅遇到 EADDRINUSE 时重新选取，其他错误直接失败。未放宽实际连接断言。

## 编译产物核查

本机 Apple Silicon、Xcode 27.2、Go 1.26.11、sing-box 1.14.9，基线 f806961 加本地未提交改动。商店版以外的 Release 设备包、Debug 模拟器包也通过无签名检查。

| 目标 | 上轮到本轮的文件元数据符号变化 | 实测范围 |
| --- | --- | --- |
| PacketTunnel | 4 → 0 | Store 两个平台均无上述导入。保留 `_mach_absolute_time` 和计时理由，未添加容器文件理由 |
| NodalRoute App | 4 → 1 | 两个平台均仅余 `_fstat`。设备构建反汇编定位到 Rust 标准库 `backtrace_rs::symbolize::gimli::mmap`、`std::fs::read`。这些代码未链接进扩展。静态证据无法证明主 App 运行时实际读取的文件范围，仍需单独复核 |
| Go 归档及移动链接检查 | 38 → 37 个 Go 模块 | 移除 `golang.org/x/sync` 依赖，仍包含系统 `_getaddrinfo`。保留八个 GPL 模块 |

构建与分发的验证命令见[运行手册](store/README.md)。统一回归覆盖三轮竞态、隔离回环、认证与协议、加密交付、失败恢复、12 项隐私和发布检查。静态导入、资源键及候选一致性检查通过，不代表 Apple 审核决定。

## 源码和授权

本地清单扩展到 Rust 构建依赖，总计 114 条，均有声明文本。源码候选保留 36 个外部 Go 模块包、上游 sing-box 原始归档、72 个 Rust 依赖归档、移动端 Swift / Rust / Go 源码、3 个 Go 运行时文件的原始版本和补丁、48 项内核源文件变化及构建步骤。源码候选只用于内部复核，未向外部发送。没有加入签名密钥、描述文件、用户配置或审批凭据。

建议先就 fswatch、sing、sing-box、sing-mux、sing-shadowsocks2、sing-snell、sing-tun、sing-vmess 取得逐版本的权利依据。仍需审计其他依赖和嵌套文件。附带 GPL 全文、提供源码下载或获得单个维护者许可都不足以自动解除分发限制。

## 统一测试结论

- `check.py build` 通过。设备和模拟器的 Store 包均有 552 个成对本地化字段，App 与扩展的资源、用途、API 和标识检查通过。
- `simulator.py` 通过 4 项。新建的 iPhone 17 Pro Max 模拟器以受限 iOS 库完成 3 次独立启动、每次 IPv4 和 IPv6 各一组 DNS 回复与停止。另验证本地 StoreKit 交易、退款和首屏规则预览。已清理该模拟器。
- `sourcekit.py rebuild` 从源码 ZIP 在独立目录使用空的 Cargo、Go 模块和编译缓存，使用本地注册表、文件代理和已安装的工具链，成功重建 iPhoneOS Store 无签名 App 和扩展。核对模块闭包、隐私导入与嵌入关系。未验证签名归档或二进制逐字节相同。
- 4 个阶段应继续阻断。源码重建通过后不再要求补做本轮源码重建，尚须真实授权与主体证据。没有对外提交、联络上游或改变开源许可。
