# AnyTLS 与 Hysteria2 证书指纹兼容性验收

2026-12-17 · macOS arm64 · sing-box 1.14.9 · 基线 `origin/main` 7d247c1

本次补充[首版迁移验收](SHADOWROCKET-IMPORT-VALIDATION.md)。旧版在第一个不认识的协议或指纹字段处终止解析，并持久化该次失败。订阅卡片和预览错误由此出现。新版按解析器版本重查旧订阅，保留原文、订阅地址、节点和分组，只有成功解析才清除旧的兼容性告警。

## Hysteria2 指纹兼容与异常节点隔离

一份 48 节点的 Clash 订阅包含 35 个 VLESS 和 13 个带指纹的 Hysteria2 节点。第 35 项的整证指纹匹配，证书在有效期内，名称与 SNI 不匹配。订阅显式设置了 `skip-cert-verify: true`。使用临时文件和回环端口，原订阅和故意改错一位指纹的副本均通过 `sing-box check`。

- 原订阅的 13 个指纹全部验证通过。将第 35 项单独作为出站请求 HTTPS 测试页，返回 204。
- 在副本中，只有第 35 项变为阻断出站，三个策略组都不再包含该节点。第 36 项作为唯一出站返回 204。
- 另行替换第 35 项运行配置中的公钥哈希后，HTTPS 连接失败。测试未更改系统代理、TUN 或订阅原文。以上结果不代表其余节点都能转发业务流量。

## 早期版本的两份本地订阅实测

分别将本机保存的两份原文和对应的旧索引记录复制到临时私有目录。使用隔离的 `NODAL_ROUTE_HOME` 连续启动两次 CLI，经由编排层列出订阅、编译和模拟规则。两份旧告警均被清除，第二次启动未重复写索引，原文哈希未变。旧索引分别显示 8、20 个节点，原文实际为 5、48 个。没有请求服务商重新下发订阅。

先用本机 sing-box 检查完整编译结果，再将待测节点单独作为唯一出站，绑定临时回环端口，请求 `https://www.gstatic.com/generate_204`。客户端和代理都保留 TLS 校验。下表只统计本次目标协议。

| 订阅 | 原文节点 | 使用 HTTPS 验证的结果 |
| --- | --- | --- |
| A | 5，含 2 个带指纹的 Hysteria2 | 两个均通过 Salamander、QUIC 与整证校验，分别返回 204。逐个在内存中改错一位指纹，均在输出配置前失败，错误未包含密码、地址或指纹。另 3 个其他协议节点只做编译检查 |
| B | 48 个 AnyTLS | 26 个返回 204，其中 1 个首轮超时、复测成功。另 22 个原文要求跳过证书校验，在严格模式下全部被 TLS 拒绝。所有节点均保留 |

本机已有 TUN，B 的域名在系统 DNS 下返回 Fake-IP，测试前确认这些地址由 utun 接管。结果代表当前网络环境。未更改系统 DNS、代理、路由、证书信任或 TUN，也未验证移除现有 TUN 后的物理直连。配置检查与单出口收发不涵盖服务商全部分流规则的实际命中情况。

## 代码审查和约束

- [编译器](../crates/singbox-compiler/src/clash_translator.rs)支持 AnyTLS 的密码、SNI、ALPN 和会话参数，并处理样本用到的 REJECT 组成员、平坦 AND 规则及多段端口。未知或缺损的逻辑子句会阻止整条配置通过。AnyTLS 不接受订阅要求的跳过校验。参数映射依据 [sing-box AnyTLS 文档](https://sing-box.sagernet.org/en/docs/configuration/outbound/anytls/)。
- [指纹解析](../crates/singbox-compiler/src/source.rs)保留 32 字节 SHA-256 整证摘要，接受十六进制及冒号分隔形式，区分客户端模拟指纹、服务端整证和公钥哈希。原生 JSON 和覆写不能注入预检标记。离线预览保留待验证模板，不能当作运行配置复制。CLI 需明确使用 `nodalroute compile <file> --verify-pins` 才会联网验证并导出。
- [证书预检](../crates/orchestrator/src/pinning/mod.rs)只为指定了整证指纹的节点建立 TLS 1.3 握手。Hysteria2 使用 QUIC，可带 [Salamander](https://v2.hysteria.network/docs/developers/Protocol/)，AnyTLS 使用 TCP。逐一核对证书 DER 摘要、有效期和握手签名，默认还核对服务端名称。预检不会提交代理登录凭证或业务流量。域名解析、网络路径和 SNI 仍可被当地网络观察到。预检拒绝内网、Fake-IP、受保护域名和代理链出口。
- [Mihomo 的证书语义](https://wiki.metacubex.one/en/config/proxies/tls/#fingerprint)允许固定叶证书或签发证书。预检必须精确匹配服务端出示的首张证书。`pinSHA256` 只接受非 CA 证书。Clash `fingerprint` 另外接受匹配且签名有效的自签 CA。按 [sing-box 1.14.9 的 TLS 实现](https://github.com/SagerNet/sing-box/blob/v1.14.9/common/tls/std_client.go#L127-L184)，默认仅将验证通过的证书放入该出站的专用信任池。内核运行期间仍验证名称和有效期。自签 CA 作为信任根时，其为同名服务器签发的有效子证书也可能被接受，无法宣称每次重连都逐字节匹配原证书。
- 仅当 Hysteria2 同时指定了整证指纹和显式跳过常规校验的选项（Clash 的 `skip-cert-verify` 或节点链接的 `insecure`）时，允许证书名称与 SNI 不同。仍发送原 SNI。预检通过后，提取证书公钥的 SPKI，计算 SHA-256 并写入 `certificate_public_key_sha256`。此模式下[内核重连只核对公钥](https://github.com/SagerNet/sing-box/blob/v1.14.9/common/tls/std_client.go#L127-L135)，复用同一公钥的其他证书也可能被接受。重新启用或回滚时会再次验证整证摘要和有效期。AnyTLS 不启用此兼容模式。
- [刷新](../crates/orchestrator/src/refresh.rs)比较协议、服务器、端口、TLS、混淆和上游，阻止静默换目标或换指纹。未激活订阅只在临时检查文件中用阻断出站占位。运行中的刷新在写锁外取证，随后核对版本和出站摘要。正常启动和 TUN 配置生成在切换前做完整校验。[回滚](../crates/orchestrator/src/lifecycle.rs)另查旧运行文件摘要、来源要求和证书内容，避免恢复缺少固定证书的旧配置。
- 对显式指纹预检限制为单次 32 个、同时最多 4 个、单节点 4 秒、整轮 10 秒。超时或校验失败的节点仅在本次运行中隔离，重启内核或重新开启 TUN 会重新验证。超限、参数冲突、固定路由依赖异常节点、隔离后没有代理可用或默认路径可能转为直连时，取消切换并保留原配置。普通手动启动时验证占用生命周期操作锁，其他启动或停止操作可能排队。未指定指纹的 AnyTLS 由 sing-box 在实际连接时校验证书。
- 本机调试版 CLI 对 B 连续编译 7 次，含进程启动的中位耗时 19.0 毫秒。A 的一次完整编译及两个并发指纹握手共 905 毫秒。网络耗时随环境变化，未做发布版吞吐量或长期资源测试。

## 可复现的本地检查

下列网络夹具使用临时端口和证书，需设置 `NODAL_ROUTE_TEST_SING_BOX` 指向本机已验证的内核。无需真实订阅或系统证书安装。

```sh
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --no-fail-fast
cargo test --locked -p orchestrator --lib pinning::tests -- --include-ignored --test-threads=1
cargo test --locked -p orchestrator --lib migration_tests -- --include-ignored --test-threads=1
cargo build --locked -p cli
python3 -B scripts/protocol-loopback.py
node --test apps/desktop/tests/*.test.mjs
pnpm --dir apps/desktop build
python3 -B scripts/desktop-smoke.py
```

本地验证包括错误指纹、错误主机名、错误密码、覆写降级、旧告警重查、预检结果错配、旧证书回滚和订阅刷新补偿。桌面冒烟测试使用 Chromium 和模拟 IPC。未做原生应用升级安装、Windows 真机、系统级 TUN 切换或远程 CI 验收。
