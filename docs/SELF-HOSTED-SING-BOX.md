# 自建 sing-box 加固清单

适用于自己管理的 sing-box 服务。先确认服务端版本、入站协议、暴露端口和证书更新方式。下文按项目内置的 1.14.9 说明。NodalRoute 的出口保护只约束客户端流量，无法替远端修改防火墙或撤销凭据。

## 先收紧服务器入口

1. 在服务器本机核对监听地址和云防火墙规则，同时检查 IPv4、IPv6。仅对外开放实际使用的业务端口。先验证独立的管理通道和回滚方式，再收紧远程管理来源，避免把自己锁在服务器外。
2. 无需 [Clash API](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/experimental/clash-api.md) 时关闭它。有需要时把 `external_controller` 绑定到环回地址，设置独立的随机 `secret`，通过受控管理通道访问。不要把控制接口、令牌或完整订阅放进公开健康页。
3. [AnyTLS](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/inbound/anytls.md) 和 [Hysteria2](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/inbound/hysteria2.md) 支持用户列表。每台设备独立分配随机凭据。先验证新凭据可以建立连接，再删除旧凭据并验证旧凭据无法建立新连接。

## 在客户端核实节点身份

默认使用受信任证书，核对 `tls.server_name` 与证书名称，保持证书验证开启。不要为消除报错而启用 `insecure`。若需要额外固定证书身份，通过可信管理通道从服务器的公开证书文件获取指纹。无需复制私钥。

| 配置位置 | 所需值 | 轮换注意事项 |
| --- | --- | --- |
| NodalRoute 导入的 AnyTLS / Hysteria2 链接中的 `pinSHA256` | 叶证书 DER 的 SHA-256 十六进制指纹 | 重新签发证书后通常需要同步更新指纹。带指纹的节点会在启用时直连预检，详见[验证与隔离](ANYTLS-HYSTERIA2-VALIDATION.md)。 |
| 原生 sing-box 出站的 [`tls.certificate_public_key_sha256`](https://github.com/SagerNet/sing-box/blob/v1.14.9/docs/configuration/shared/tls.md#certificate_public_key_sha256) | 证书公钥 SPKI 的 SHA-256，Base64 编码 | 换密钥前可先下发新旧两枚公钥哈希，切换并验证后撤掉旧值。 |

两种值不能互换。可在服务器本机用以下命令分别计算，文件应为待部署的叶证书。

```sh
openssl x509 -in certificate.pem -noout -fingerprint -sha256
openssl x509 -in certificate.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64
```

## 验证和监控

变更前备份配置，用对应版本的 `sing-box check -c config.json` 校验。用测试设备验证新连接、错误凭据拒绝、目标站可达性和实际出口，再逐台迁移。保留旧配置和可用管理通道直到验证完成。

服务器侧分别监控进程可用性、证书到期时间和认证失败次数。客户端通过「网络检测」检查端到端访问，通过「出口保护 → 服务健康」查看上游厂商事件。厂商状态、节点可用性和本机出口是三种不同信号。

## 客户端内置自建节点体检与加固（P0）

在「代理节点」页面右键任意独立代理节点，可手动标记为自建节点并绑定 SSH（`user` / `host` / `port`）。

- **本地持久化与隔离边界**：绑定记录按「本地 `profile_id` + 真实端点（协议、服务器、端口）」保存在本机私有数据目录 `self-hosted-nodes.json`，不随 WebDAV 备份同步，订阅导入或刷新不会触发任何 SSH。所有自建节点 IPC 仅允许主窗口调用，后端对主机、用户名、端口与备份标识做严格校验。
- **系统 OpenSSH 复用与安全参数**：直接调用系统 OpenSSH（`-F none`、`BatchMode=yes`、`StrictHostKeyChecking=yes`、`ForwardAgent=no`、`ForwardX11=no`、`ClearAllForwardings=yes`、`PermitLocalCommand=no`、`ProxyCommand=none`、`ProxyJump=none`、`ControlMaster=no`、`Tunnel=no`），复用本机已有密钥或 `ssh-agent`，NodalRoute 不读取用户私钥，且对超时、输出长度和报错内容做脱敏限制。
- **默认只读安全体检**：面向 Debian systemd 部署，支持单文件 `-c /etc/sing-box/config.json` 及仅含唯一 `config.json`（其余仅证书子目录等非 JSON 文件）的 `-D /var/lib/sing-box -C /etc/sing-box` 部署，支持 Shadowsocks 2022（TCP）与 Hysteria2（UDP + Salamander 自签叶证书）。远端脚本在服务器侧提取白名单摘要（版本、进程隔离、既有 drop-in 内容白名单核验、文件权限、只读防火墙、监听与同机多入站摘要、TLS 摘要、认证摘要），不传输任何密码或私钥。
- **Hysteria2 可信叶证书指纹绑定（Fail-Closed）**：经已验证 SSH 读取受信任目录下的服务端叶证书 SHA-256，并与当前选中节点执行真实 QUIC/Salamander TLS 1.3 握手核验；两者一致且经用户显式确认后才写入本地可信指纹，复用现有 `pinning` 与异常节点隔离逻辑。编译期遇 detour、TLS 不兼容、无效指纹或订阅指纹冲突一律拒绝编译（绝不跳过或静默降级），订阅刷新时保护不会消失；指纹漂移时不自动替换，支持随时撤销；Shadowsocks 节点不套用 TLS。
- **最小范围增量可逆一键加固**：强绑定 5 分钟内新鲜体检与远端 `state_digest`，仅管理 `90-nodalroute-hardening.conf`（仅补充缺失的纯收紧指令，绝不扩大 `CapabilityBoundingSet` 或写权限、不覆盖既有纯加固 drop-in 如 `20-*.conf`、不修改 `config.json` 权限）。预检与执行使用实际 `-D`/`-C`/`-c` 参数，全程通过 `/run/nodalroute-sing-box.lock` 互斥加锁并逐条检查返回码；确认 `systemd-run --on-active` 独立定时器就绪后才写入并重启（预览会明确提示重启将短暂影响同机全部入站节点）。SSH 与选定节点实际转发均复测通过且未超时才解除定时器；失败、超时或断联时不中断正在执行的回滚服务，由立即回滚或服务端定时器恢复，亦支持校验最新备份后手动恢复。绝不修改防火墙、SSH、凭据、其他服务或执行自动升级，遇多实例、额外 JSON 或非白名单 drop-in 内容一律拒绝执行。
