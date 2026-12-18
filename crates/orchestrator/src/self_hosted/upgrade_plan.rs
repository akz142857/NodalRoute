//! P2 read-only remote sing-box kernel upgrade & rollback assessment and planning.
//!
//! Per project agreement, remote kernel upgrade and rollback execution MUST NOT be
//! enabled until real-host acceptance testing is completed. This module provides
//! strictly read-only version comparison against NodalRoute's project-locked baseline
//! (`1.14.9`), blocker/risk analysis, impact scope, backup/rollback preparation,
//! verification checklist, and explicit unverified items — with ZERO remote writes,
//! ZERO downloads, ZERO remote execution, and ZERO fake success.

use chrono::{DateTime, Utc};
use core_model::{
    PROJECT_LOCKED_SINGBOX_VERSION, RemoteUpgradeAssessment, RemoteVersionComparison,
    SelfHostedAuditReport, SelfHostedNodeRecord, UpgradeImpactScope, UpgradePlanReadiness,
};

use super::audit::{check_mode_token, is_pure_hardening_dropin_compatible};
use super::scripts::{DROPIN_FULL_PATH, SINGBOX_CONFIG_PATH, SINGBOX_UNIT_NAME};

const AUDIT_FRESHNESS_SECS: i64 = 1800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSemver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl ParsedSemver {
    pub fn canonical_string(&self) -> String {
        match &self.prerelease {
            Some(pre) => format!("{}.{}.{}-{}", self.major, self.minor, self.patch, pre),
            None => format!("{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

/// Parses a `sing-box version` banner or semver string (e.g. `"sing-box version 1.14.9"`,
/// `"v1.13.14"`, `"1.14.10-rc.1"`). Returns `None` for missing or unparseable banners.
pub fn parse_singbox_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_banner = trimmed
        .strip_prefix("sing-box version")
        .or_else(|| trimmed.strip_prefix("sing-box"))
        .unwrap_or(trimmed)
        .trim();
    let token = after_banner.split_whitespace().next()?;
    let token = token.trim_start_matches(['v', 'V']);
    if token.is_empty() {
        return None;
    }

    let (core, prerelease) = match token.split_once('-') {
        Some((c, pre)) => {
            let pre_clean = pre.split('+').next().unwrap_or(pre).trim();
            (c, (!pre_clean.is_empty()).then(|| pre_clean.to_string()))
        }
        None => (token.split('+').next().unwrap_or(token), None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return None;
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = if parts.len() == 3 {
        parts[2].parse::<u64>().ok()?
    } else {
        0
    };
    Some(ParsedSemver {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Compares a remote installed version string against the project-locked sing-box baseline.
pub fn compare_version_to_baseline(
    raw: Option<&str>,
    baseline: &str,
) -> (Option<String>, RemoteVersionComparison) {
    let Some(base) = parse_singbox_semver(baseline) else {
        return (None, RemoteVersionComparison::Unknown);
    };
    let Some(installed) = raw.and_then(parse_singbox_semver) else {
        return (None, RemoteVersionComparison::Unknown);
    };
    let canonical = installed.canonical_string();
    let inst_core = (installed.major, installed.minor, installed.patch);
    let base_core = (base.major, base.minor, base.patch);

    let cmp = if inst_core < base_core {
        RemoteVersionComparison::BehindBaseline
    } else if inst_core > base_core {
        RemoteVersionComparison::AheadOfBaseline
    } else if installed.prerelease.is_some() {
        RemoteVersionComparison::PrereleaseOrCustom
    } else {
        RemoteVersionComparison::MatchesBaseline
    };
    (Some(canonical), cmp)
}

/// Builds a strictly read-only remote kernel upgrade & rollback assessment and manual plan.
/// Never performs any remote writes, downloads, or execution.
pub fn build_remote_upgrade_assessment(
    binding: &SelfHostedNodeRecord,
    node_tag: &str,
    audit: Option<&SelfHostedAuditReport>,
    persisted_version_raw: Option<&str>,
    persisted_binary_path: Option<&str>,
    co_hosted_bindings_count: usize,
    now: DateTime<Utc>,
) -> RemoteUpgradeAssessment {
    let baseline = PROJECT_LOCKED_SINGBOX_VERSION;
    let baseline_is_not_latest_note = format!(
        "{baseline} 为 NodalRoute 项目锁定基线版本（与项目文档一致），不代表上游 sing-box 最新发布版；本评估纯只读，不会联网检查或下载安装包。"
    );
    let execution_disabled_reason =
        "按前期约定，远程内核升级与回滚的自动执行须在真机验收后实施；当前版本仅提供只读评估、风险阻断核验与人工操作/回滚计划，绝不向服务器写入、下载或替换二进制。".into();

    let installed_version_raw = audit
        .and_then(|a| a.version.sing_box_version.clone())
        .or_else(|| persisted_version_raw.map(str::to_owned));
    let binary_path = audit
        .and_then(|a| a.version.binary_path.clone())
        .or_else(|| persisted_binary_path.map(str::to_owned));

    let (installed_version_parsed, version_comparison) =
        compare_version_to_baseline(installed_version_raw.as_deref(), baseline);

    let (source_audit_id, source_audited_at, audit_stale) = match audit {
        Some(a) => {
            let age = (now - a.audited_at).num_seconds();
            (
                Some(a.audit_id.clone()),
                Some(a.audited_at),
                !(-30..=AUDIT_FRESHNESS_SECS).contains(&age),
            )
        }
        None => (None, None, true),
    };

    let mut blockers = Vec::new();
    let mut risks = Vec::new();

    if binding.ssh.is_none() {
        blockers.push("尚未绑定该自建节点的 SSH 用户名、主机和端口，无法采集远端基线信息。".into());
    }

    let (unit_name, config_mode, config_path, co_hosted_inbounds, check_cmd_desc) = match audit {
        Some(a) => {
            if !a.deployment.is_debian {
                blockers.push(format!(
                    "远端系统为 {}（非 Debian），超出当前评估的 Debian systemd 范围。",
                    if a.deployment.os_pretty.is_empty() {
                        &a.deployment.os_id
                    } else {
                        &a.deployment.os_pretty
                    }
                ));
            }
            if !a.deployment.systemd_available {
                blockers
                    .push("未检测到可用的 systemd 环境，无法通过标准单元流程验证与回滚。".into());
            }
            if a.deployment.unit_load_state != "loaded"
                || a.deployment.unit_active_state != "active"
            {
                blockers.push(format!(
                    "sing-box.service 当前非健康运行状态（load={}，active={}），升级前须先恢复基线服务。",
                    a.deployment.unit_load_state, a.deployment.unit_active_state
                ));
            }
            if !a.deployment.config_exists {
                blockers.push(format!(
                    "未找到 {}，无法在切换前校验配置兼容性。",
                    a.deployment.config_path
                ));
            }
            if check_mode_token(&a.deployment).is_none() {
                if !a.deployment.config_dir_extra_json.is_empty() {
                    blockers.push(format!(
                        "配置目录包含额外 JSON 文件（{}），非单配置部署，存在未知入站或配置差异风险。",
                        a.deployment.config_dir_extra_json.join(", ")
                    ));
                } else {
                    blockers.push(
                        "启动参数不属于受支持的单配置模式（-c /etc/sing-box/config.json 或仅含唯一 config.json 的 -C /etc/sing-box）。".into(),
                    );
                }
            }
            if !a.deployment.other_singbox_units.is_empty() {
                blockers.push(format!(
                    "同机检测到其他 sing-box systemd 单元（{}），替换共享二进制会波及多个实例。",
                    a.deployment.other_singbox_units.join(", ")
                ));
            }
            if !a.deployment.can_privilege_escalate {
                blockers.push("当前 SSH 账号无 root 或免密 sudo 权限，无法执行二进制备份、替换与 systemctl 重启。".into());
            }
            if a.deployment.state_digest.is_none() {
                blockers.push("缺少远端配置与 systemd 单元状态摘要，请先重新执行只读体检。".into());
            }

            // Check non-whitelisted drop-ins
            for dp in &a.deployment.unit_dropins {
                if dp == DROPIN_FULL_PATH
                    || dp.starts_with("/usr/lib/systemd/system/")
                    || dp.starts_with("/lib/systemd/system/")
                {
                    continue;
                }
                let detail = a.deployment.dropin_details.iter().find(|d| &d.path == dp);
                match detail {
                    Some(d) if is_pure_hardening_dropin_compatible(d) => {}
                    Some(d) => blockers.push(format!(
                        "检测到自定义 systemd drop-in（{}：{:?}），可能覆写 ExecStart 或路径，升级前须人工核对。",
                        dp,
                        d.rejected_reason.as_deref().unwrap_or("non_whitelisted")
                    )),
                    None => blockers.push(format!(
                        "未能按内容核验既有 drop-in（{}），升级前须人工核对。",
                        dp
                    )),
                }
            }

            if binary_path.is_none() {
                blockers.push("未能识别远端 sing-box 可执行文件路径。".into());
            } else if let Some(ref bp) = binary_path
                && bp != "/usr/bin/sing-box"
                && bp != "/usr/local/bin/sing-box"
            {
                risks.push(format!(
                    "远端二进制位于非标准路径（{bp}），请确认 systemd ExecStart 与包管理来源。"
                ));
            }

            if a.listeners.matched_inbound.is_none() {
                risks.push(
                    "未在远端配置中匹配到当前绑定入站，请核对 SSH 目标与节点归属是否一致。".into(),
                );
            }
            if a.listeners.clash_api_exposed_externally {
                risks.push(
                    "检测到服务端 Clash API 暴露在非环回地址，建议在维护窗口同步收紧。".into(),
                );
            }
            if a.tls.applicable && a.tls.days_until_expiry.is_some_and(|d| d <= 14) {
                risks.push("Hysteria2 服务端证书将在 14 天内到期或已过期，建议与内核维护分开验证避免混淆故障源。".into());
            }

            let cmd_desc = match check_mode_token(&a.deployment) {
                Some("dir_d") => "sing-box -D /var/lib/sing-box -C /etc/sing-box check",
                Some("dir") => "sing-box -C /etc/sing-box check",
                Some("file_d") => {
                    "sing-box -D /var/lib/sing-box -c /etc/sing-box/config.json check"
                }
                _ => "sing-box -c /etc/sing-box/config.json check",
            };
            (
                a.deployment.unit_name.clone(),
                a.deployment.config_mode.clone(),
                a.deployment.config_path.clone(),
                a.listeners.all_inbounds.clone(),
                cmd_desc,
            )
        }
        None => (
            SINGBOX_UNIT_NAME.to_string(),
            "unknown".to_string(),
            SINGBOX_CONFIG_PATH.to_string(),
            Vec::new(),
            "sing-box -c /etc/sing-box/config.json check",
        ),
    };

    match version_comparison {
        RemoteVersionComparison::AheadOfBaseline => {
            blockers.push(format!(
                "远端已装版本（{}）高于项目锁定基线（{baseline}），禁止默认降级；降级可能导致配置字段不兼容。",
                installed_version_parsed
                    .as_deref()
                    .or(installed_version_raw.as_deref())
                    .unwrap_or("?")
            ));
        }
        RemoteVersionComparison::PrereleaseOrCustom => {
            risks.push(format!(
                "远端版本（{}）为预发布或自定义构建，切换至锁定基线 {baseline} 前须人工核对配置兼容性与构建标签（build tags）。",
                installed_version_parsed
                    .as_deref()
                    .or(installed_version_raw.as_deref())
                    .unwrap_or("?")
            ));
        }
        RemoteVersionComparison::BehindBaseline => {
            if let (Some(inst), Some(base)) = (
                installed_version_raw
                    .as_deref()
                    .and_then(parse_singbox_semver),
                parse_singbox_semver(baseline),
            ) && (inst.major != base.major || inst.minor != base.minor)
            {
                risks.push(format!(
                    "存在跨次版本升级（{}.{}.{} → {baseline}），可能涉及 sing-box 配置字段废弃或默认行为变化，务必先用新版本执行 `{check_cmd_desc}`。",
                    inst.major, inst.minor, inst.patch
                ));
            }
        }
        RemoteVersionComparison::Unknown => {
            if audit.is_some() {
                blockers.push("未能解析远端 sing-box 版本号，无法确认升级方向与跨度。".into());
            }
        }
        RemoteVersionComparison::MatchesBaseline => {}
    }

    if audit_stale && audit.is_some() {
        risks.push("本次评估基于超过 30 分钟的旧体检快照，建议先刷新只读体检再规划维护。".into());
    }

    if co_hosted_inbounds.len() > 1 {
        let inbound_list = co_hosted_inbounds
            .iter()
            .map(|ib| {
                format!(
                    "{} {}:{}",
                    ib.inbound_type,
                    ib.protocol_family.to_uppercase(),
                    ib.listen_port
                )
            })
            .collect::<Vec<_>>()
            .join("、");
        risks.push(format!(
            "重启 {unit_name} 将短暂中断同机全部 {} 个入站（{inbound_list}）上的现有连接。",
            co_hosted_inbounds.len()
        ));
    } else {
        risks.push(format!(
            "升级替换并重启 {unit_name} 将短暂中断当前服务器上的全部活跃代理连接。"
        ));
    }

    if binary_path.as_deref() == Some("/usr/bin/sing-box") {
        risks.push(
            "二进制位于 /usr/bin/sing-box（通常由 apt/dpkg 管理）；直接覆盖可能与后续 apt 升级冲突，建议确认包管理方式（dpkg -S /usr/bin/sing-box）。".into(),
        );
    }

    let impact_summary = if co_hosted_inbounds.len() > 1 || co_hosted_bindings_count > 1 {
        format!(
            "影响单元 {unit_name}（配置模式 {config_mode}）；同机共识别 {} 个入站，本机 NodalRoute 中共有 {} 个绑定指向同一 SSH 端点。",
            co_hosted_inbounds.len(),
            co_hosted_bindings_count.max(1)
        )
    } else {
        format!(
            "影响单元 {unit_name}（配置模式 {config_mode}，配置文件 {config_path}）；重启期间代理连接短暂中断。"
        )
    };

    let mut backup_preparation = vec![
        format!(
            "核对当前二进制路径（{}）、完整版本输出（sing-box version）及 SHA-256 校验值，并在安全目录备份当前可执行文件副本。",
            binary_path.as_deref().unwrap_or("/usr/bin/sing-box")
        ),
        format!(
            "备份 {config_path} 及 /etc/systemd/system/sing-box.service.d/ 下的全部 drop-in，记录 `dpkg -S` 包归属与构建 tags。"
        ),
        "确认至少保留一条不依赖该代理节点的独立 SSH 管理通道（或云控制台串行终端），避免维护期间失联。".into(),
    ];
    if let Some(ref bid) = binding.last_backup_id {
        backup_preparation.push(format!(
            "注：已有 P0 加固备份 {bid} 仅覆盖 90-nodalroute-hardening.conf，不包含 sing-box 二进制本体，升级前须单独备份二进制。"
        ));
    }

    let rollback_preparation = vec![
        "保留升级前的旧版 sing-box 二进制完整备份及其 SHA-256，切勿在验收通过前删除。".into(),
        format!(
            "若新版启动失败或转发异常：原子替换回旧版二进制，使用旧版执行 `{check_cmd_desc}` 后执行 `systemctl restart {unit_name}`。"
        ),
        "建议在真机人工执行时配合独立超时回滚定时器（如 systemd-run --on-active），在确认 SSH 与节点转发均正常后再手动解除。".into(),
        "回滚完成后复核 `sing-box version`、`systemctl is-active sing-box.service`、全部入站监听端口及客户端转发连通性。".into(),
    ];

    let verification_steps = vec![
        format!("核对目标 Debian 架构（amd64/arm64）与官方 release 归档 SHA-256，确认版本为 {baseline} 且包含所需 build tags（如 with_quic / with_utls）。"),
        format!("在替换运行进程前，先使用暂存的新版二进制执行只读配置校验：`{check_cmd_desc}`。"),
        format!("切换并重启 `{unit_name}` 后，核验 `systemctl is-active {unit_name}`、`journalctl -u {unit_name} -n 50` 无致命报错。"),
        "核验同机所有入站端口均处于监听状态（SS2022 TCP / Hysteria2 UDP），并通过 NodalRoute 实测选定节点转发延迟与可用性。".into(),
        "若节点已绑定 Hysteria2 本地可信叶证书指纹，确认重启后未发生指纹异常或节点被隔离。".into(),
    ];

    let unverified_items = vec![
        "未核验远端 CPU 架构（amd64 / arm64）、glibc 版本与当前二进制编译标签（build tags）一致性。".into(),
        "未核验远端 /usr/bin/sing-box 是否由 apt/dpkg 托管及是否设置 apt-mark hold。".into(),
        "未核验目标磁盘分区（/usr/bin、/var/backups、/tmp）剩余可用空间与只读挂载状态。".into(),
        format!("未联网核验上游是否存在比项目锁定基线 {baseline} 更新的 sing-box 发行版，亦未下载或校验任何远端安装包 SHA-256。"),
        format!("未在远端实际运行 {baseline} 版本的 `{check_cmd_desc}` 语法兼容性预检。"),
        "尚未完成真机远程升级与定时回滚全链路验收，因此本版本严格禁止远程二进制写入与执行。".into(),
    ];

    let readiness = if audit.is_none() {
        UpgradePlanReadiness::AuditRequired
    } else if version_comparison == RemoteVersionComparison::AheadOfBaseline {
        UpgradePlanReadiness::DowngradeWarning
    } else if !blockers.is_empty() {
        UpgradePlanReadiness::Blocked
    } else if version_comparison == RemoteVersionComparison::MatchesBaseline {
        UpgradePlanReadiness::NoUpgradeNeeded
    } else {
        UpgradePlanReadiness::ReadyForManualPlan
    };

    RemoteUpgradeAssessment {
        binding_id: binding.id.clone(),
        profile_id: binding.profile_id.clone(),
        node_tag: node_tag.to_string(),
        endpoint: binding.endpoint.clone(),
        assessed_at: now,
        source_audit_id,
        source_audited_at,
        audit_stale,
        execution_supported: false,
        execution_disabled_reason,
        installed_version_raw,
        installed_version_parsed,
        binary_path,
        project_locked_version: baseline.to_string(),
        baseline_is_not_latest_note,
        version_comparison,
        readiness,
        blockers,
        risks,
        impact_scope: UpgradeImpactScope {
            unit_name,
            config_mode,
            config_path,
            co_hosted_inbounds,
            co_hosted_bindings_count: co_hosted_bindings_count.max(1),
            restart_required: true,
            summary: impact_summary,
        },
        backup_preparation,
        rollback_preparation,
        verification_steps,
        unverified_items,
    }
}
