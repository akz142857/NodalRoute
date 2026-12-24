//! Strict parser, finding evaluator, and minimal additive hardening planner for
//! self-hosted Debian systemd sing-box deployments (`-c /etc/sing-box/config.json`
//! or `-D /var/lib/sing-box -C /etc/sing-box` with a single `config.json`).

use chrono::Utc;
use core_model::{
    AuditFinding, AuditSeverity, AuthAuditSummary, DEFAULT_ROLLBACK_WINDOW_SECS, DeploymentSummary,
    DropInAuditSummary, FailureStage, FilePermissionSummary, FirewallSummary,
    HardeningActionPreview, HardeningPreview, IsolationSummary, ListenersSummary,
    MAX_ROLLBACK_WINDOW_SECS, MIN_ROLLBACK_WINDOW_SECS, RouteError, RouteResult,
    SelfHostedAuditReport, SelfHostedEndpoint, SelfHostedProtocol, TlsAuditSummary, VersionSummary,
    normalize_sha256_hex, redaction,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::scripts::{
    BACKUP_ROOT, DROPIN_FULL_PATH, SINGBOX_CONFIG_DIR, SINGBOX_CONFIG_PATH, SINGBOX_UNIT_NAME,
    validate_generated_dropin,
};

#[derive(Debug, Deserialize)]
struct RawAuditPayload {
    #[serde(default)]
    deployment: DeploymentSummary,
    #[serde(default)]
    version: VersionSummary,
    #[serde(default)]
    isolation: IsolationSummary,
    #[serde(default)]
    permissions: Vec<FilePermissionSummary>,
    #[serde(default)]
    firewall: FirewallSummary,
    #[serde(default)]
    listeners: ListenersSummary,
    #[serde(default)]
    tls: TlsAuditSummary,
    #[serde(default)]
    auth: AuthAuditSummary,
}

fn clean_text(raw: &str, max_len: usize) -> String {
    let redacted = redaction::redact_diagnostic_text(raw);
    let trimmed = redacted.trim();
    if trimmed.chars().count() <= max_len {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_len).collect()
    }
}

fn clean_opt(opt: Option<String>, max_len: usize) -> Option<String> {
    opt.map(|s| clean_text(&s, max_len))
        .filter(|s| !s.is_empty())
}

pub fn parse_and_evaluate_audit(
    stdout: &str,
    binding_id: &str,
    profile_id: &str,
    node_tag: &str,
    endpoint: &SelfHostedEndpoint,
) -> RouteResult<SelfHostedAuditReport> {
    let raw: RawAuditPayload = serde_json::from_str(stdout.trim()).map_err(|e| {
        RouteError::new(
            FailureStage::NetProbe,
            "无法解析远端体检摘要（返回格式不符合预期）。",
        )
        .with_detail(clean_text(&e.to_string(), 200))
    })?;

    let mut deployment = raw.deployment;
    deployment.os_id = clean_text(&deployment.os_id, 40).to_ascii_lowercase();
    deployment.os_pretty = clean_text(&deployment.os_pretty, 120);
    deployment.unit_name = if deployment.unit_name.trim().is_empty() {
        SINGBOX_UNIT_NAME.into()
    } else {
        clean_text(&deployment.unit_name, 64)
    };
    deployment.unit_load_state = clean_text(&deployment.unit_load_state, 32);
    deployment.unit_active_state = clean_text(&deployment.unit_active_state, 32);
    deployment.unit_sub_state = clean_text(&deployment.unit_sub_state, 32);
    deployment.unit_fragment_path = clean_opt(deployment.unit_fragment_path, 160);
    deployment.unit_dropins = deployment
        .unit_dropins
        .into_iter()
        .take(16)
        .map(|s| clean_text(&s, 200))
        .collect();
    deployment.dropin_details = deployment
        .dropin_details
        .into_iter()
        .take(16)
        .map(|mut d| {
            d.path = clean_text(&d.path, 200);
            d.directives = d
                .directives
                .into_iter()
                .take(32)
                .map(|s| clean_text(&s, 120))
                .collect();
            d.rejected_reason = clean_opt(d.rejected_reason, 120);
            d
        })
        .collect();
    deployment.config_path = if deployment.config_path.trim().is_empty() {
        SINGBOX_CONFIG_PATH.into()
    } else {
        clean_text(&deployment.config_path, 160)
    };
    deployment.config_mode = if deployment.config_mode.trim().is_empty() {
        if deployment.single_file_deployment {
            "single_file".into()
        } else {
            "unsupported".into()
        }
    } else {
        clean_text(&deployment.config_mode, 32)
    };
    deployment.config_dir_extra_json = deployment
        .config_dir_extra_json
        .into_iter()
        .take(16)
        .map(|s| clean_text(&s, 200))
        .collect();
    deployment.other_singbox_units = deployment
        .other_singbox_units
        .into_iter()
        .take(16)
        .map(|s| clean_text(&s, 80))
        .collect();
    deployment.exec_start_summary = clean_opt(deployment.exec_start_summary, 200);
    deployment.state_digest = deployment
        .state_digest
        .as_deref()
        .and_then(|s| normalize_sha256_hex(s).ok());

    let mut version = raw.version;
    version.sing_box_version = clean_opt(version.sing_box_version, 120);
    version.binary_path = clean_opt(version.binary_path, 160);

    let mut isolation = raw.isolation;
    isolation.service_user = clean_opt(isolation.service_user, 64);
    isolation.service_group = clean_opt(isolation.service_group, 64);
    isolation.protect_system = clean_opt(isolation.protect_system, 32);
    isolation.protect_home = clean_opt(isolation.protect_home, 32);
    isolation.system_call_architectures = clean_opt(isolation.system_call_architectures, 64);
    isolation.umask = clean_opt(isolation.umask, 16);
    isolation.capability_bounding_set = clean_opt(isolation.capability_bounding_set, 160);
    isolation.latest_backup_id = clean_opt(isolation.latest_backup_id, 64);
    isolation.restorable_backup_id = clean_opt(isolation.restorable_backup_id, 64);
    isolation.restored_backup_ids.retain(|id| super::validate_backup_id(id).is_ok());
    isolation.restored_backup_ids.truncate(64);

    let permissions: Vec<FilePermissionSummary> = raw
        .permissions
        .into_iter()
        .take(8)
        .map(|mut p| {
            p.role = clean_text(&p.role, 32);
            p.path = clean_text(&p.path, 200);
            p.mode_octal = clean_opt(p.mode_octal, 8);
            p.owner = clean_opt(p.owner, 64);
            p.group = clean_opt(p.group, 64);
            p
        })
        .collect();

    let mut firewall = raw.firewall;
    firewall.backend = clean_text(&firewall.backend, 32);
    firewall.default_incoming = clean_opt(firewall.default_incoming, 32);
    firewall.note = clean_opt(firewall.note, 160);

    let mut listeners = raw.listeners;
    listeners.listening_ports.truncate(32);
    for port in &mut listeners.listening_ports {
        port.proto = clean_text(&port.proto, 16);
        port.bind_addr = clean_text(&port.bind_addr, 64);
    }
    listeners.all_inbounds.truncate(32);
    for ib in &mut listeners.all_inbounds {
        ib.inbound_type = clean_text(&ib.inbound_type, 32);
        ib.tag = clean_opt(ib.tag.take(), 64);
        ib.protocol_family = clean_text(&ib.protocol_family, 16);
    }
    listeners.clash_api_listen = clean_opt(listeners.clash_api_listen, 80);
    if let Some(ref mut matched) = listeners.matched_inbound {
        matched.inbound_type = clean_text(&matched.inbound_type, 32);
        matched.tag = clean_opt(matched.tag.take(), 64);
        matched.listen = clean_opt(matched.listen.take(), 64);
        matched.protocol_family = clean_text(&matched.protocol_family, 16);
        matched.ss_method = clean_opt(matched.ss_method.take(), 64);
    }

    let mut tls = raw.tls;
    // Strict rule: Shadowsocks does NOT use TLS.
    if endpoint.protocol == SelfHostedProtocol::Shadowsocks {
        tls = TlsAuditSummary {
            applicable: false,
            ..Default::default()
        };
    } else {
        tls.applicable = endpoint.protocol == SelfHostedProtocol::Hysteria2;
        tls.cert_path = clean_opt(tls.cert_path, 200);
        tls.leaf_sha256 = tls
            .leaf_sha256
            .as_deref()
            .and_then(|s| normalize_sha256_hex(s).ok());
        tls.spki_sha256_b64 = clean_opt(tls.spki_sha256_b64, 64);
        tls.subject_cn = clean_opt(tls.subject_cn, 120);
        tls.san_dns_names = tls
            .san_dns_names
            .into_iter()
            .take(16)
            .map(|s| clean_text(&s, 120))
            .collect();
        tls.not_before = clean_opt(tls.not_before, 64);
        tls.not_after = clean_opt(tls.not_after, 64);
    }

    let mut auth = raw.auth;
    auth.protocol = endpoint.protocol.as_str().into();
    auth.ss_method = clean_opt(auth.ss_method, 64);
    auth.weak_findings = auth
        .weak_findings
        .into_iter()
        .take(16)
        .map(|s| clean_text(&s, 64))
        .collect();

    let findings = evaluate_findings(
        endpoint,
        &deployment,
        &version,
        &isolation,
        &permissions,
        &firewall,
        &listeners,
        &tls,
        &auth,
    );

    let (hardening_eligible, hardening_blockers) = evaluate_hardening_eligibility(
        endpoint,
        &deployment,
        &isolation,
        &permissions,
        &listeners,
        &tls,
    );

    let audit_id = format!("aud-{}", uuid::Uuid::new_v4());
    let audited_at = Utc::now();

    let digest_payload = serde_json::to_vec(&(
        binding_id,
        profile_id,
        endpoint.canonical_key(),
        &deployment,
        &version,
        &isolation,
        &permissions,
        &listeners,
        &tls.leaf_sha256,
        &auth,
    ))
    .unwrap_or_default();
    let audit_digest = hex::encode(Sha256::digest(&digest_payload));

    Ok(SelfHostedAuditReport {
        audit_id,
        audit_digest,
        binding_id: binding_id.to_string(),
        profile_id: profile_id.to_string(),
        node_tag: node_tag.to_string(),
        endpoint: endpoint.clone(),
        audited_at,
        deployment,
        version,
        isolation,
        permissions,
        firewall,
        listeners,
        tls,
        auth,
        findings,
        hardening_eligible,
        hardening_blockers,
    })
}

pub fn check_mode_token(deployment: &DeploymentSummary) -> Option<&'static str> {
    match (deployment.config_mode.as_str(), deployment.has_state_dir_flag) {
        ("single_file", false) => Some("file"),
        ("single_file", true) => Some("file_d"),
        ("config_dir_single_json", false) if deployment.config_dir_extra_json.is_empty() => {
            Some("dir")
        }
        ("config_dir_single_json", true) if deployment.config_dir_extra_json.is_empty() => {
            Some("dir_d")
        }
        _ => None,
    }
}

/// Computes the strictly additive, non-privilege-expanding systemd directives missing from
/// the current effective unit state. Never emits `CapabilityBoundingSet`, `ReadWritePaths`,
/// `AmbientCapabilities`, or any path interpolated from JSON.
pub fn missing_hardening_directives(isolation: &IsolationSummary) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if isolation.no_new_privileges != Some(true) {
        missing.push("NoNewPrivileges=yes");
    }
    if isolation.private_tmp != Some(true) {
        missing.push("PrivateTmp=yes");
    }
    if isolation.private_devices != Some(true) {
        missing.push("PrivateDevices=yes");
    }
    if !matches!(isolation.protect_home.as_deref(), Some("yes" | "true")) {
        missing.push("ProtectHome=yes");
    }
    if isolation.protect_system.as_deref() != Some("strict") {
        missing.push("ProtectSystem=strict");
    }
    if isolation.protect_kernel_tunables != Some(true) {
        missing.push("ProtectKernelTunables=yes");
    }
    if isolation.protect_kernel_modules != Some(true) {
        missing.push("ProtectKernelModules=yes");
    }
    if isolation.protect_kernel_logs != Some(true) {
        missing.push("ProtectKernelLogs=yes");
    }
    if isolation.protect_control_groups != Some(true) {
        missing.push("ProtectControlGroups=yes");
    }
    if isolation.restrict_suid_sgid != Some(true) {
        missing.push("RestrictSUIDSGID=yes");
    }
    if isolation.lock_personality != Some(true) {
        missing.push("LockPersonality=yes");
    }
    if isolation.restrict_namespaces != Some(true) {
        missing.push("RestrictNamespaces=yes");
    }
    if isolation.system_call_architectures.as_deref() != Some("native") {
        missing.push("SystemCallArchitectures=native");
    }
    if !matches!(isolation.umask.as_deref(), Some("0077" | "077")) {
        missing.push("UMask=0077");
    }
    missing
}

/// Directives for our own drop-in. Writing it replaces the previous version, so
/// when one exists the whole baseline is kept instead of only the missing part.
fn hardening_directives(isolation: &IsolationSummary) -> Vec<&'static str> {
    if isolation.nodalroute_dropin_present {
        missing_hardening_directives(&IsolationSummary::default())
    } else {
        missing_hardening_directives(isolation)
    }
}

pub fn generate_hardening_dropin(isolation: &IsolationSummary) -> RouteResult<String> {
    let directives = hardening_directives(isolation);
    let mut lines = vec![
        "# Managed by NodalRoute (minimal reversible security drop-in for sing-box.service)",
        "[Service]",
    ];
    lines.extend(directives);
    let mut text = lines.join("\n");
    text.push('\n');
    validate_generated_dropin(&text).map_err(|_| {
        RouteError::new(
            FailureStage::SchemaGuard,
            "生成的 systemd 安全 drop-in 未通过固定白名单校验。",
        )
    })?;
    Ok(text)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_findings(
    endpoint: &SelfHostedEndpoint,
    deployment: &DeploymentSummary,
    version: &VersionSummary,
    isolation: &IsolationSummary,
    permissions: &[FilePermissionSummary],
    firewall: &FirewallSummary,
    listeners: &ListenersSummary,
    tls: &TlsAuditSummary,
    auth: &AuthAuditSummary,
) -> Vec<AuditFinding> {
    let mut findings = Vec::new();

    // 1. Deployment topology
    let mode_ok = check_mode_token(deployment).is_some();
    if deployment.is_debian
        && deployment.systemd_available
        && deployment.unit_active_state == "active"
        && deployment.config_exists
        && mode_ok
        && deployment.other_singbox_units.is_empty()
    {
        let mode_label = if deployment.config_mode == "config_dir_single_json" {
            format!("-C {SINGBOX_CONFIG_DIR}（仅唯一 config.json）")
        } else {
            format!("-c {SINGBOX_CONFIG_PATH}")
        };
        findings.push(AuditFinding {
            id: "deployment_supported".into(),
            category: "deployment".into(),
            severity: AuditSeverity::Pass,
            title: "Debian systemd 单配置部署已识别".into(),
            detail: format!(
                "{} · {} ({}) · {}{}",
                deployment.os_pretty,
                deployment.unit_name,
                deployment.unit_active_state,
                mode_label,
                if deployment.has_state_dir_flag {
                    " · -D /var/lib/sing-box"
                } else {
                    ""
                }
            ),
            remediation: None,
        });
    } else {
        findings.push(AuditFinding {
            id: "deployment_scope".into(),
            category: "deployment".into(),
            severity: AuditSeverity::Warn,
            title: "部署形态超出自动加固范围".into(),
            detail: format!(
                "OS={} · systemd={} · active={} · mode={} · extra_json={} · extra_units={}",
                deployment.os_id,
                deployment.systemd_available,
                deployment.unit_active_state,
                deployment.config_mode,
                deployment.config_dir_extra_json.len(),
                deployment.other_singbox_units.len()
            ),
            remediation: Some(
                "仅支持 Debian systemd 且为单实例 -c /etc/sing-box/config.json 或仅含唯一 config.json 的 -C /etc/sing-box 部署。"
                    .into(),
            ),
        });
    }

    // 2. Version
    match &version.sing_box_version {
        Some(ver) => findings.push(AuditFinding {
            id: "version_detected".into(),
            category: "version".into(),
            severity: AuditSeverity::Info,
            title: "已读取远端 sing-box 版本".into(),
            detail: ver.clone(),
            remediation: None,
        }),
        None => findings.push(AuditFinding {
            id: "version_missing".into(),
            category: "version".into(),
            severity: AuditSeverity::Warn,
            title: "未能读取远端 sing-box 版本".into(),
            detail: "无法执行 sing-box version。".into(),
            remediation: Some("确认 sing-box 可执行文件路径并核对服务配置。".into()),
        }),
    }

    // 3. Process isolation
    let missing = missing_hardening_directives(isolation);
    if missing.is_empty() {
        findings.push(AuditFinding {
            id: "isolation_hardened".into(),
            category: "isolation".into(),
            severity: AuditSeverity::Pass,
            title: "systemd 进程隔离已达目标基线".into(),
            detail: format!(
                "运行用户={} · NoNewPrivileges=yes · ProtectSystem=strict · 附加沙箱完整",
                isolation.service_user.as_deref().unwrap_or("root")
            ),
            remediation: None,
        });
    } else {
        findings.push(AuditFinding {
            id: "isolation_partial".into(),
            category: "isolation".into(),
            severity: AuditSeverity::Warn,
            title: format!("sing-box.service 尚可补充 {} 项 systemd 隔离指令", missing.len()),
            detail: format!(
                "运行用户={} · 待补充：{}",
                isolation.service_user.as_deref().unwrap_or("root"),
                missing.join(", ")
            ),
            remediation: Some(
                "可通过「一键加固」写入专属 90-nodalroute-hardening.conf 增量收紧隔离（绝不扩大已有权限或覆盖现有 drop-in）。"
                    .into(),
            ),
        });
    }

    // 4. File permissions (read-only assessment; hardening never modifies config.json permissions)
    for p in permissions {
        if !p.exists {
            findings.push(AuditFinding {
                id: format!("perm_missing_{}", p.role),
                category: "permissions".into(),
                severity: AuditSeverity::Warn,
                title: format!("未找到文件（{}）", p.role),
                detail: p.path.clone(),
                remediation: None,
            });
            continue;
        }
        let sensitive = matches!(p.role.as_str(), "config" | "tls_private_key");
        if p.world_writable || (sensitive && p.world_readable) {
            findings.push(AuditFinding {
                id: format!("perm_loose_{}", p.role),
                category: "permissions".into(),
                severity: AuditSeverity::Critical,
                title: format!("敏感文件权限过宽（{}）", p.role),
                detail: format!(
                    "{} 权限 {} ({}:{})",
                    p.path,
                    p.mode_octal.as_deref().unwrap_or("?"),
                    p.owner.as_deref().unwrap_or("?"),
                    p.group.as_deref().unwrap_or("?")
                ),
                remediation: Some(
                    "建议在服务器侧手动核对属主属组并收紧为 0640 或 0600；一键加固不会改动配置文件权限。"
                        .into(),
                ),
            });
        } else {
            findings.push(AuditFinding {
                id: format!("perm_ok_{}", p.role),
                category: "permissions".into(),
                severity: AuditSeverity::Pass,
                title: format!("文件权限正常（{}）", p.role),
                detail: format!(
                    "{} 权限 {} ({}:{})",
                    p.path,
                    p.mode_octal.as_deref().unwrap_or("?"),
                    p.owner.as_deref().unwrap_or("?"),
                    p.group.as_deref().unwrap_or("?")
                ),
                remediation: None,
            });
        }
    }

    // 5. Firewall (read-only)
    match firewall.active {
        Some(true) => findings.push(AuditFinding {
            id: "firewall_active".into(),
            category: "firewall".into(),
            severity: AuditSeverity::Pass,
            title: "主机防火墙处于启用状态（只读核验）".into(),
            detail: format!(
                "{} · 默认入站={}",
                firewall.backend,
                firewall.default_incoming.as_deref().unwrap_or("unknown")
            ),
            remediation: None,
        }),
        Some(false) => findings.push(AuditFinding {
            id: "firewall_inactive".into(),
            category: "firewall".into(),
            severity: AuditSeverity::Warn,
            title: "主机防火墙未启用（只读核验）".into(),
            detail: format!("检测到 {} 但未处于激活状态。", firewall.backend),
            remediation: Some(
                "请在确认独立管理通道与云安全组规则后，于服务器侧手动收紧防火墙。NodalRoute 不会自动修改防火墙。"
                    .into(),
            ),
        }),
        None => findings.push(AuditFinding {
            id: "firewall_unknown".into(),
            category: "firewall".into(),
            severity: AuditSeverity::Info,
            title: "未能确认主机防火墙状态（只读核验）".into(),
            detail: format!("backend={}", firewall.backend),
            remediation: None,
        }),
    }

    // 6. Listeners & Clash API
    if listeners.clash_api_exposed_externally {
        findings.push(AuditFinding {
            id: "clash_api_exposed".into(),
            category: "listeners".into(),
            severity: AuditSeverity::Critical,
            title: "服务端 Clash API 监听在非环回地址".into(),
            detail: format!(
                "external_controller={} · secret={}",
                listeners.clash_api_listen.as_deref().unwrap_or("?"),
                if listeners.clash_api_has_secret == Some(true) {
                    "已配置"
                } else {
                    "未配置"
                }
            ),
            remediation: Some(
                "建议关闭服务端 clash_api 或将其绑定至 127.0.0.1 并配置随机 secret。".into(),
            ),
        });
    } else if listeners.clash_api_enabled {
        findings.push(AuditFinding {
            id: "clash_api_loopback".into(),
            category: "listeners".into(),
            severity: AuditSeverity::Pass,
            title: "服务端 Clash API 仅绑定环回地址".into(),
            detail: listeners.clash_api_listen.clone().unwrap_or_default(),
            remediation: None,
        });
    }

    match &listeners.matched_inbound {
        Some(matched) => findings.push(AuditFinding {
            id: "inbound_matched".into(),
            category: "listeners".into(),
            severity: AuditSeverity::Pass,
            title: "已匹配服务端入站监听".into(),
            detail: format!(
                "{} · {}:{} ({}){}",
                matched.inbound_type,
                matched.listen.as_deref().unwrap_or("::"),
                matched.listen_port,
                matched.protocol_family,
                if listeners.all_inbounds.len() > 1 {
                    format!(" · 同机共 {} 个入站", listeners.all_inbounds.len())
                } else {
                    String::new()
                }
            ),
            remediation: None,
        }),
        None => findings.push(AuditFinding {
            id: "inbound_missing".into(),
            category: "listeners".into(),
            severity: AuditSeverity::Warn,
            title: "未在 /etc/sing-box/config.json 中匹配到对应协议与端口的入站".into(),
            detail: format!("期望 {} 端口 {}", endpoint.protocol.as_str(), endpoint.server_port),
            remediation: Some("请核对所选节点与绑定的 SSH 主机是否为同一台服务器。".into()),
        }),
    }

    // 7. TLS (Hysteria2 only)
    if endpoint.protocol == SelfHostedProtocol::Shadowsocks {
        findings.push(AuditFinding {
            id: "tls_not_applicable_ss".into(),
            category: "tls".into(),
            severity: AuditSeverity::Info,
            title: "Shadowsocks 不套用 TLS 证书绑定".into(),
            detail: "Shadowsocks 2022 使用对称 AEAD 加密与 PSK 认证，不适用叶证书 SHA-256 绑定。"
                .into(),
            remediation: None,
        });
    } else if tls.applicable {
        if tls.enabled == Some(true) && tls.leaf_sha256.is_some() {
            let sev = if tls.days_until_expiry.is_some_and(|d| d <= 14) {
                AuditSeverity::Warn
            } else {
                AuditSeverity::Pass
            };
            findings.push(AuditFinding {
                id: "tls_leaf_cert".into(),
                category: "tls".into(),
                severity: sev,
                title: "已获取 Hysteria2 叶证书摘要".into(),
                detail: format!(
                    "CN={} · 剩余 {} 天 · {}",
                    tls.subject_cn.as_deref().unwrap_or("-"),
                    tls.days_until_expiry
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "?".into()),
                    if tls.self_signed == Some(true) {
                        "自签证书"
                    } else {
                        "CA 签发证书"
                    }
                ),
                remediation: if sev == AuditSeverity::Warn {
                    Some("证书即将到期或已过期，请及时续签并重新核验指纹。".into())
                } else {
                    Some("可使用「核验并绑定可信叶证书指纹」替代 insecure 跳过校验。".into())
                },
            });
        } else {
            findings.push(AuditFinding {
                id: "tls_missing".into(),
                category: "tls".into(),
                severity: AuditSeverity::Warn,
                title: "未读取到 Hysteria2 叶证书文件".into(),
                detail: format!("tls.enabled={:?} · cert_path={:?}", tls.enabled, tls.cert_path),
                remediation: Some(
                    "确认 Hysteria2 入站已配置位于 /etc/sing-box、/etc/letsencrypt 或 /etc/ssl 下的有效 certificate_path。"
                        .into(),
                ),
            });
        }
    }

    // 8. Auth
    match endpoint.protocol {
        SelfHostedProtocol::Shadowsocks => {
            if auth.ss_2022_enabled == Some(true) && auth.password_length_ok == Some(true) {
                findings.push(AuditFinding {
                    id: "auth_ss2022_ok".into(),
                    category: "auth".into(),
                    severity: AuditSeverity::Pass,
                    title: "Shadowsocks 2022 加密与密钥长度合规".into(),
                    detail: format!("cipher={}", auth.ss_method.as_deref().unwrap_or("-")),
                    remediation: None,
                });
            } else {
                findings.push(AuditFinding {
                    id: "auth_ss2022_warn".into(),
                    category: "auth".into(),
                    severity: AuditSeverity::Warn,
                    title: "Shadowsocks 加密套件或密钥强度待改进".into(),
                    detail: format!(
                        "cipher={} · 2022={:?} · password_ok={:?}",
                        auth.ss_method.as_deref().unwrap_or("-"),
                        auth.ss_2022_enabled,
                        auth.password_length_ok
                    ),
                    remediation: Some(
                        "建议使用 2022-blake3-aes-128-gcm 或 2022-blake3-aes-256-gcm 并使用随机 PSK。"
                            .into(),
                    ),
                });
            }
        }
        SelfHostedProtocol::Hysteria2 => {
            if auth.password_present && auth.password_length_ok == Some(true) {
                findings.push(AuditFinding {
                    id: "auth_hy2_ok".into(),
                    category: "auth".into(),
                    severity: AuditSeverity::Pass,
                    title: "Hysteria2 认证与混淆摘要正常".into(),
                    detail: format!(
                        "用户数={} · Salamander={}",
                        auth.user_count.unwrap_or(0),
                        if auth.salamander_enabled == Some(true) {
                            "已启用"
                        } else {
                            "未启用"
                        }
                    ),
                    remediation: None,
                });
            } else {
                findings.push(AuditFinding {
                    id: "auth_hy2_warn".into(),
                    category: "auth".into(),
                    severity: AuditSeverity::Warn,
                    title: "Hysteria2 用户凭据缺失或偏短".into(),
                    detail: format!(
                        "用户数={} · password_ok={:?}",
                        auth.user_count.unwrap_or(0),
                        auth.password_length_ok
                    ),
                    remediation: Some("为每台设备分配至少 16 字节以上的随机密码。".into()),
                });
            }
        }
        SelfHostedProtocol::Other => {}
    }

    findings
}

/// Validates a single `[Service]` drop-in directive string (`Key=Value`) against the
/// strict read-only pure-hardening allowlist mirrored in `AUDIT_SCRIPT`.
/// Allows truly empty `AmbientCapabilities=` (after trimming surrounding whitespace) and
/// existing `CapabilityBoundingSet=` / `CAP_NET_BIND_SERVICE`; rejects any non-empty
/// `AmbientCapabilities`, `~`, or unknown/privilege-expanding directive.
pub(crate) fn is_pure_hardening_dropin_directive(raw: &str) -> bool {
    let Some((raw_key, raw_val)) = raw.split_once('=') else {
        return false;
    };
    let key = raw_key.trim();
    let val = raw_val.trim();
    let lower = val.to_ascii_lowercase();
    match key {
        "NoNewPrivileges"
        | "PrivateTmp"
        | "PrivateDevices"
        | "ProtectKernelTunables"
        | "ProtectKernelModules"
        | "ProtectKernelLogs"
        | "ProtectControlGroups"
        | "RestrictSUIDSGID"
        | "LockPersonality"
        | "RestrictNamespaces" => matches!(lower.as_str(), "yes" | "true" | "1"),
        "ProtectSystem" => matches!(lower.as_str(), "strict" | "full" | "yes" | "true"),
        "ProtectHome" => matches!(lower.as_str(), "yes" | "true" | "read-only"),
        "SystemCallArchitectures" => lower == "native",
        "UMask" => matches!(lower.as_str(), "0077" | "0027" | "077" | "027"),
        "CapabilityBoundingSet" => matches!(val, "" | "CAP_NET_BIND_SERVICE"),
        "AmbientCapabilities" => val.is_empty(),
        _ => false,
    }
}

/// Defense-in-depth drop-in compatibility check shared by P0 audit hardening eligibility
/// and P2 read-only upgrade assessment.
pub(crate) fn is_pure_hardening_dropin_compatible(detail: &DropInAuditSummary) -> bool {
    detail.compatible_pure_hardening
        && detail.rejected_reason.is_none()
        && detail
            .directives
            .iter()
            .all(|d| is_pure_hardening_dropin_directive(d))
}

fn check_cert_paths_safe(permissions: &[FilePermissionSummary]) -> Result<(), String> {
    for p in permissions {
        if !matches!(p.role.as_str(), "tls_certificate" | "tls_private_key") || !p.exists {
            continue;
        }
        if p.path.starts_with("/home/")
            || p.path.starts_with("/root/")
            || p.path == "/home"
            || p.path == "/root"
        {
            return Err(format!(
                "证书或私钥路径位于用户目录（{}），应用 ProtectHome=yes 存在断服风险，已拒绝自动加固。",
                p.path
            ));
        }
        let trusted = p.path.starts_with("/etc/sing-box/")
            || p.path.starts_with("/etc/letsencrypt/")
            || p.path.starts_with("/etc/ssl/");
        if !trusted || p.path.split('/').any(|seg| seg == "..") {
            return Err(format!(
                "证书或私钥路径（{}）不在受信任配置目录内，为避免影响服务已拒绝自动加固。",
                p.path
            ));
        }
    }
    Ok(())
}

fn evaluate_hardening_eligibility(
    endpoint: &SelfHostedEndpoint,
    deployment: &DeploymentSummary,
    isolation: &IsolationSummary,
    permissions: &[FilePermissionSummary],
    listeners: &ListenersSummary,
    tls: &TlsAuditSummary,
) -> (bool, Vec<String>) {
    let mut blockers = Vec::new();

    if !deployment.is_debian {
        blockers.push("远端系统不是 Debian，拒绝执行自动加固。".into());
    }
    if !deployment.systemd_available {
        blockers.push("未检测到可用的 systemd 环境。".into());
    }
    if deployment.unit_load_state != "loaded" || deployment.unit_active_state != "active" {
        blockers.push(format!(
            "sing-box.service 当前状态异常（load={}, active={}），请先恢复服务。",
            deployment.unit_load_state, deployment.unit_active_state
        ));
    }
    if !deployment.config_exists {
        blockers.push("未找到 /etc/sing-box/config.json，已拒绝执行。".into());
    }
    if check_mode_token(deployment).is_none() {
        if !deployment.config_dir_extra_json.is_empty() {
            blockers.push(format!(
                "配置目录 /etc/sing-box 包含额外的 JSON 文件（{}），非单配置部署，已拒绝执行。",
                deployment.config_dir_extra_json.join(", ")
            ));
        } else {
            blockers.push(
                "仅支持 -c /etc/sing-box/config.json 或仅含唯一 config.json 的 -C /etc/sing-box（可选 -D /var/lib/sing-box）部署，检测到其他配置方式，已拒绝执行。"
                    .into(),
            );
        }
    }
    if deployment.state_digest.is_none() {
        blockers.push("缺少远端配置与 unit 状态摘要，无法确保变更前一致性，已拒绝执行。".into());
    }
    if !deployment.other_singbox_units.is_empty() {
        blockers.push(format!(
            "检测到其他 sing-box systemd 实例（{}），为避免影响其他实例已拒绝执行。",
            deployment.other_singbox_units.join(", ")
        ));
    }
    if !deployment.can_privilege_escalate {
        blockers.push("当前 SSH 账号无 root 或免密 sudo 权限，无法安装 systemd 安全 drop-in。".into());
    }

    // Strict content-whitelisted check for every existing non-distro drop-in (NEVER trust filename!)
    for dp in &deployment.unit_dropins {
        if dp == DROPIN_FULL_PATH
            || dp.starts_with("/usr/lib/systemd/system/")
            || dp.starts_with("/lib/systemd/system/")
        {
            continue;
        }
        let detail = deployment.dropin_details.iter().find(|d| &d.path == dp);
        match detail {
            Some(d) if is_pure_hardening_dropin_compatible(d) => {}
            Some(d) => blockers.push(format!(
                "现有 drop-in（{}）内容包含非纯加固项或存在冲突（{}），已拒绝执行。",
                dp,
                d.rejected_reason.as_deref().unwrap_or("non_whitelisted_directive")
            )),
            None => blockers.push(format!(
                "无法按内容核验现有 drop-in（{}），拒绝按文件名放行，已中止加固。",
                dp
            )),
        }
    }

    match endpoint.protocol {
        SelfHostedProtocol::Shadowsocks => {
            if listeners
                .matched_inbound
                .as_ref()
                .is_none_or(|m| m.inbound_type != "shadowsocks")
            {
                blockers.push("未在 /etc/sing-box/config.json 中匹配到对应的 Shadowsocks 入站。".into());
            }
        }
        SelfHostedProtocol::Hysteria2 => {
            if listeners
                .matched_inbound
                .as_ref()
                .is_none_or(|m| m.inbound_type != "hysteria2")
            {
                blockers.push("未在 /etc/sing-box/config.json 中匹配到对应的 Hysteria2 入站。".into());
            }
            if tls.enabled != Some(true) {
                blockers.push("Hysteria2 入站未启用 TLS，存在配置疑义，已拒绝执行。".into());
            }
        }
        SelfHostedProtocol::Other => {
            blockers.push("仅支持 Shadowsocks 2022 或 Hysteria2 协议的自建节点一键加固。".into());
        }
    }

    if let Err(path_err) = check_cert_paths_safe(permissions) {
        blockers.push(path_err);
    }

    let missing = missing_hardening_directives(isolation);
    if blockers.is_empty() && missing.is_empty() {
        blockers.push("当前 sing-box.service 已满足目标最小加固基线，无需重复变更。".into());
    }

    (blockers.is_empty(), blockers)
}

pub fn build_hardening_preview(
    audit: &SelfHostedAuditReport,
    rollback_window_secs: Option<u64>,
    local_kernel_ready_for_profile: bool,
) -> RouteResult<(HardeningPreview, String, Vec<String>)> {
    let window = rollback_window_secs
        .unwrap_or(DEFAULT_ROLLBACK_WINDOW_SECS)
        .clamp(MIN_ROLLBACK_WINDOW_SECS, MAX_ROLLBACK_WINDOW_SECS);

    let mut blockers = audit.hardening_blockers.clone();
    if !local_kernel_ready_for_profile {
        blockers.push(
            "本地内核未在当前配置上运行：执行加固前请先启动当前配置，以便变更后对实际选定节点进行转发复测。"
                .into(),
        );
    }

    let missing = missing_hardening_directives(&audit.isolation);
    let dropin_content = if !missing.is_empty() {
        generate_hardening_dropin(&audit.isolation)?
    } else {
        String::new()
    };

    let check_cmd_desc = match check_mode_token(&audit.deployment) {
        Some("dir_d") => "sing-box -D /var/lib/sing-box -C /etc/sing-box check",
        Some("dir") => "sing-box -C /etc/sing-box check",
        Some("file_d") => "sing-box -D /var/lib/sing-box -c /etc/sing-box/config.json check",
        _ => "sing-box -c /etc/sing-box/config.json check",
    };

    let co_hosted_inbounds = audit.listeners.all_inbounds.clone();
    let restart_impact_notice = if co_hosted_inbounds.len() > 1 {
        let summary = co_hosted_inbounds
            .iter()
            .map(|ib| format!("{} {}:{}", ib.inbound_type, ib.protocol_family.to_uppercase(), ib.listen_port))
            .collect::<Vec<_>>()
            .join("、");
        Some(format!(
            "注意：重启 sing-box.service 会短暂中断同一台服务器上的全部入站节点（共 {} 个：{}）。",
            co_hosted_inbounds.len(),
            summary
        ))
    } else {
        Some("注意：重启 sing-box.service 会短暂中断当前服务器上的代理连接。".into())
    };

    let mut actions = Vec::new();
    let backup_dir_preview = format!("{BACKUP_ROOT}/<backup-id>");
    actions.push(HardeningActionPreview {
        kind: "backup_and_timer".into(),
        target_path: backup_dir_preview.clone(),
        summary: format!(
            "加互斥锁并复核配置与 unit 摘要，备份现有 90-nodalroute-hardening.conf 状态，并在确认服务端独立定时回滚（{window} 秒）就绪后再执行修改。"
        ),
        before: None,
        after: Some(format!("systemd-run --on-active={window}s rollback.sh")),
    });
    actions.push(HardeningActionPreview {
        kind: "systemd_dropin".into(),
        target_path: DROPIN_FULL_PATH.into(),
        summary: "仅写入 sing-box.service 专属增量安全 drop-in（绝不覆盖现有 drop-in、不扩大原有权限、不修改 config.json 权限）。".into(),
        before: Some(if audit.isolation.nodalroute_dropin_present {
            "已有 90-nodalroute-hardening.conf".into()
        } else {
            "未安装 90-nodalroute-hardening.conf".into()
        }),
        after: Some(hardening_directives(&audit.isolation).join(" · ")),
    });
    actions.push(HardeningActionPreview {
        kind: "validate_and_restart".into(),
        target_path: SINGBOX_UNIT_NAME.into(),
        summary: format!(
            "使用实际启动参数执行 `{check_cmd_desc}`、systemctl daemon-reload、重启 sing-box.service（将短暂影响同机全部节点），随后执行 SSH 隔离复核与维护目标节点的实际转发复测。"
        ),
        before: None,
        after: Some("两项复测全部通过后在窗口内解除服务端定时回滚".into()),
    });

    let explicit_exclusions = vec![
        "不会修改 /etc/sing-box/config.json 内容或文件权限".into(),
        "不会覆盖或修改任何既有 drop-in（如 20-*.conf）或主单元文件".into(),
        "不会扩大 CapabilityBoundingSet 或写路径权限".into(),
        "不会修改服务器防火墙规则（ufw / nftables / iptables / 云安全组）".into(),
        "不会修改 SSH 配置、端口或 authorized_keys".into(),
        "不会修改或读取任何代理密码、用户列表或 TLS 私钥".into(),
        "不会修改其他系统服务或其他 sing-box 实例，也不会执行自动升级".into(),
    ];

    let plan_id = format!("plan-{}", uuid::Uuid::new_v4());
    let expires_at = Utc::now() + chrono::Duration::minutes(5);
    let preview = HardeningPreview {
        plan_id,
        audit_id: audit.audit_id.clone(),
        binding_id: audit.binding_id.clone(),
        profile_id: audit.profile_id.clone(),
        node_tag: audit.node_tag.clone(),
        eligible: blockers.is_empty(),
        blockers,
        rollback_window_secs: window,
        backup_dir_preview,
        dropin_path: DROPIN_FULL_PATH.into(),
        dropin_content: dropin_content.clone(),
        actions,
        co_hosted_inbounds,
        restart_impact_notice,
        explicit_exclusions,
        expires_at,
    };

    Ok((
        preview,
        dropin_content,
        // Everything the baseline promises must hold afterwards, including the
        // directives that were already in effect.
        missing_hardening_directives(&IsolationSummary::default())
            .into_iter()
            .map(str::to_string)
            .collect(),
    ))
}
