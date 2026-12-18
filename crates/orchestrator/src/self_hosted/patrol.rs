//! P2 periodic read-only security patrol: local-only persistence, missed-cycle
//! skipping scheduler math, sanitized anomaly extraction, and alert deduplication.
//!
//! Security & reliability invariants:
//! - Opt-in per binding, default OFF.
//! - Strictly read-only (reuses P0 read-only audit + P1 read-only monitor only).
//! - Persisted only in local private vault `self-hosted-patrol.json`, never synced.
//! - Never stores passwords, private keys, raw SSH dumps, or unredacted errors.
//! - Skips missed intervals cleanly across sleep/suspend/restart (never bursts).
//! - Deduplicates repeated identical alerts and emits explicit recovery notifications.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use core_model::{
    ALLOWED_PATROL_INTERVAL_MINS, AuditFinding, AuditSeverity, FailureStage,
    MAX_PATROL_HISTORY_PER_NODE, PatrolAlertState, PatrolAnomalyKind, PatrolAnomalySummary,
    PatrolHealthStatus, PatrolHistoryEntry, RouteError, RouteResult, SelfHostedAuditReport,
    SelfHostedMonitorSample, SelfHostedNodeRecord, SelfHostedPatrolAlertKind,
    SelfHostedPatrolNodeState, SelfHostedPatrolPolicy, SelfHostedProtocol,
};
use serde::{Deserialize, Serialize};

use super::ssh::sanitize_ssh_message;

const PATROL_STORE_VERSION: u32 = 1;

fn default_patrol_store_version() -> u32 {
    PATROL_STORE_VERSION
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredPatrolRecord {
    #[serde(default)]
    pub policy: SelfHostedPatrolPolicy,
    #[serde(default)]
    pub state: SelfHostedPatrolNodeState,
}

impl StoredPatrolRecord {
    /// Safely disarms periodic patrol, records `reason`, increments policy revision,
    /// and clears `next_check_at`. Returns `true` if anything actually changed.
    pub fn disable_for_reason(&mut self, reason: impl Into<String>, now: DateTime<Utc>) -> bool {
        if !self.policy.enabled && self.state.next_check_at.is_none() {
            return false;
        }
        self.policy.enabled = false;
        self.policy.disabled_reason = Some(reason.into());
        self.policy.updated_at = Some(now);
        self.policy.revision = self.policy.revision.saturating_add(1);
        self.state.next_check_at = None;
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedPatrolStore {
    #[serde(default = "default_patrol_store_version")]
    pub version: u32,
    #[serde(default)]
    pub entries: HashMap<String, StoredPatrolRecord>,
}

impl Default for SelfHostedPatrolStore {
    fn default() -> Self {
        Self {
            version: PATROL_STORE_VERSION,
            entries: HashMap::new(),
        }
    }
}

pub fn validate_patrol_interval_mins(mins: u32) -> RouteResult<u32> {
    if !ALLOWED_PATROL_INTERVAL_MINS.contains(&mins) {
        return Err(RouteError::new(
            FailureStage::SchemaGuard,
            "不支持的定期巡检周期，请选择 15 分钟至 24 小时之间的预设间隔。",
        ));
    }
    Ok(mins)
}

pub fn compute_next_check_at(from: DateTime<Utc>, interval_mins: u32) -> DateTime<Utc> {
    let mins = i64::from(if ALLOWED_PATROL_INTERVAL_MINS.contains(&interval_mins) {
        interval_mins
    } else {
        core_model::DEFAULT_PATROL_INTERVAL_MINS
    });
    from + Duration::minutes(mins)
}

/// Advances a missed schedule strictly into the future without catch-up bursts.
pub fn advance_future_slot(
    previous_due: DateTime<Utc>,
    interval_mins: u32,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    let interval_secs = i64::from(if ALLOWED_PATROL_INTERVAL_MINS.contains(&interval_mins) {
        interval_mins
    } else {
        core_model::DEFAULT_PATROL_INTERVAL_MINS
    }) * 60;
    if previous_due > now {
        return previous_due;
    }
    let elapsed_secs = (now - previous_due).num_seconds().max(0);
    let steps = (elapsed_secs / interval_secs).saturating_add(1);
    let delta = steps.saturating_mul(interval_secs);
    previous_due
        .checked_add_signed(Duration::seconds(delta))
        .unwrap_or_else(|| now + Duration::seconds(interval_secs))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleDecision {
    NotDue,
    RunNow { next_after: DateTime<Utc> },
    SkipMissed { rescheduled_to: DateTime<Utc> },
}

/// Evaluates whether an enabled node is due to run right now, not yet due,
/// or missed one or more cycles (e.g. system sleep / long pause) and must skip forward.
pub fn evaluate_schedule_slot(
    next_check_at: Option<DateTime<Utc>>,
    interval_mins: u32,
    now: DateTime<Utc>,
) -> ScheduleDecision {
    let safe_mins = if ALLOWED_PATROL_INTERVAL_MINS.contains(&interval_mins) {
        interval_mins
    } else {
        core_model::DEFAULT_PATROL_INTERVAL_MINS
    };
    let Some(due) = next_check_at else {
        return ScheduleDecision::SkipMissed {
            rescheduled_to: compute_next_check_at(now, safe_mins),
        };
    };
    if now < due {
        return ScheduleDecision::NotDue;
    }
    let lateness_secs = (now - due).num_seconds().max(0);
    let interval_secs = i64::from(safe_mins) * 60;
    // Allow normal scheduler jitter (capped at 120s, or interval/4 if shorter), beyond which we
    // treat the cycle as missed (e.g. sleep/wake) and skip forward cleanly without catch-up bursts.
    let grace_secs = (interval_secs / 4).min(120);
    if lateness_secs > grace_secs {
        ScheduleDecision::SkipMissed {
            rescheduled_to: advance_future_slot(due, safe_mins, now),
        }
    } else {
        ScheduleDecision::RunNow {
            next_after: compute_next_check_at(now, safe_mins),
        }
    }
}

/// Cleans transient runtime fields, prunes orphaned binding records, caps history,
/// and skips any overdue schedule from before app startup so launch never triggers an SSH burst.
pub fn normalize_store_on_load(
    store: &mut SelfHostedPatrolStore,
    records: &[SelfHostedNodeRecord],
    now: DateTime<Utc>,
) -> bool {
    let mut changed = false;
    if store.version != PATROL_STORE_VERSION {
        store.version = PATROL_STORE_VERSION;
        changed = true;
    }
    let valid_ids: BTreeSet<&str> = records.iter().map(|r| r.id.as_str()).collect();
    let before = store.entries.len();
    store
        .entries
        .retain(|id, _| valid_ids.contains(id.as_str()));
    if store.entries.len() != before {
        changed = true;
    }

    for (binding_id, entry) in &mut store.entries {
        if entry.state.in_progress {
            entry.state.in_progress = false;
            changed = true;
        }
        if entry.state.history.len() > MAX_PATROL_HISTORY_PER_NODE {
            entry.state.history.truncate(MAX_PATROL_HISTORY_PER_NODE);
            changed = true;
        }
        if !ALLOWED_PATROL_INTERVAL_MINS.contains(&entry.policy.interval_mins) {
            entry.policy.interval_mins = core_model::DEFAULT_PATROL_INTERVAL_MINS;
            changed = true;
        }
        let rec = records.iter().find(|r| &r.id == binding_id);
        if entry.policy.enabled {
            let ssh_mismatch = rec.is_none_or(|r| {
                r.ssh.is_none()
                    || entry.policy.bound_ssh.as_ref() != r.ssh.as_ref()
                    || entry
                        .policy
                        .bound_endpoint
                        .as_ref()
                        .is_none_or(|ep| !ep.matches_endpoint(&r.endpoint))
            });
            if ssh_mismatch {
                entry.disable_for_reason("binding_changed", now);
                changed = true;
            } else if entry.state.next_check_at.is_none_or(|due| due <= now) {
                // Skip missed cycles accumulated while the application was not running.
                entry.state.next_check_at =
                    Some(compute_next_check_at(now, entry.policy.interval_mins));
                changed = true;
            }
        } else if entry.state.next_check_at.is_some() {
            entry.state.next_check_at = None;
            changed = true;
        }
    }
    changed
}

fn is_path_prefix_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '(' | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '"'
                | '\''
                | '`'
                | '='
                | ':'
                | ','
                | ';'
                | '（'
                | '）'
                | '：'
                | '，'
                | '；'
                | '「'
                | '」'
                | '【'
                | '】'
        )
}

fn is_path_body_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '/' | '\\' | '.' | '_' | '-' | '~')
}

fn redact_inline_paths(input: &str) -> String {
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < chars.len() {
        let prev_is_delim = i == 0 || is_path_prefix_delimiter(chars[i - 1].1);
        let cur = chars[i].1;
        let is_unix_path = prev_is_delim
            && cur == '/'
            && i + 1 < chars.len()
            && (chars[i + 1].1.is_ascii_alphanumeric()
                || matches!(chars[i + 1].1, '.' | '_' | '-'));
        let is_home_path =
            prev_is_delim && cur == '~' && i + 1 < chars.len() && chars[i + 1].1 == '/';
        let is_win_path = prev_is_delim
            && cur.is_ascii_alphabetic()
            && i + 2 < chars.len()
            && chars[i + 1].1 == ':'
            && (chars[i + 2].1 == '\\' || chars[i + 2].1 == '/');
        if is_unix_path || is_home_path || is_win_path {
            let start = i;
            i += if is_win_path {
                3
            } else if is_home_path {
                2
            } else {
                1
            };
            while i < chars.len() && is_path_body_char(chars[i].1) {
                i += 1;
            }
            if i > start + 1 && chars[i - 1].1 == '.' {
                i -= 1;
            }
            out.push_str("[REDACTED-PATH]");
        } else {
            out.push(cur);
            i += 1;
        }
    }
    out
}

fn looks_like_ip_or_hostport(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | ','
                | ';'
                | ':'
                | '.'
                | '"'
                | '\''
                | '（'
                | '）'
                | '。'
                | '，'
                | '；'
        )
    });
    if trimmed.is_empty() {
        return false;
    }
    let without_cidr = trimmed
        .split_once('/')
        .filter(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .map_or(trimmed, |(ip, _)| ip);
    // Check full IP literal BEFORE splitting on ':' so bare IPv6 (e.g. 2001:db8::1) is matched.
    if without_cidr.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((host, port)) = without_cidr.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        let unbracketed = host.trim_matches(['[', ']']);
        if unbracketed.parse::<IpAddr>().is_ok() {
            return true;
        }
    }
    false
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let lower_hay = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if !lower_hay.contains(&lower_needle) {
        return haystack.to_string();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    let h_bytes = haystack.as_bytes();
    let n_bytes = lower_needle.as_bytes();
    while cursor < h_bytes.len() {
        if cursor + n_bytes.len() <= h_bytes.len()
            && h_bytes[cursor..cursor + n_bytes.len()]
                .iter()
                .zip(n_bytes)
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            out.push_str(replacement);
            cursor += n_bytes.len();
        } else {
            let ch = haystack[cursor..].chars().next().unwrap();
            out.push(ch);
            cursor += ch.len_utf8();
        }
    }
    out
}

fn redact_addr_segment(seg: &str) -> String {
    if let Some((k, v)) = seg.split_once('=')
        && !k.is_empty()
        && !v.is_empty()
        && looks_like_ip_or_hostport(v)
    {
        return format!("{k}=[REDACTED-ADDR]");
    }
    if let Some((_, host_part)) = seg.split_once('@')
        && looks_like_ip_or_hostport(host_part)
    {
        return "[REDACTED-ADDR]".to_string();
    }
    if looks_like_ip_or_hostport(seg) {
        return "[REDACTED-ADDR]".to_string();
    }
    seg.to_string()
}

fn redact_inline_addrs(input: &str) -> String {
    let mut out_tokens = Vec::new();
    for tok in input.split_whitespace() {
        // Also split comma/semicolon-delimited sub-tokens (e.g. `host=203.0.113.10,port=22`).
        if tok.contains([',', ';', '/']) && !looks_like_ip_or_hostport(tok) {
            let mut rebuilt = String::with_capacity(tok.len());
            let mut start = 0usize;
            for (idx, ch) in tok.char_indices() {
                if matches!(ch, ',' | ';' | '/') {
                    rebuilt.push_str(&redact_addr_segment(&tok[start..idx]));
                    rebuilt.push(ch);
                    start = idx + ch.len_utf8();
                }
            }
            rebuilt.push_str(&redact_addr_segment(&tok[start..]));
            out_tokens.push(rebuilt);
            continue;
        }
        out_tokens.push(redact_addr_segment(tok));
    }
    out_tokens.join(" ")
}

/// Shared sanitizer for patrol summaries, diagnosis errors, and alert details so credentials,
/// URLs, server/SSH host addresses (case-insensitively), IPv4/IPv6 literals, and optional
/// remote filesystem paths never leak.
pub fn redact_sensitive_text(
    raw: &str,
    forbidden_hosts: &[&str],
    redact_paths: bool,
    max_chars: usize,
) -> String {
    let mut text = sanitize_ssh_message(raw, max_chars.saturating_mul(2).max(256));
    for host in forbidden_hosts {
        let h = host.trim();
        if h.len() >= 4 {
            text = replace_ascii_case_insensitive(&text, h, "[REDACTED-HOST]");
        }
    }
    let after_paths = if redact_paths {
        redact_inline_paths(&text)
    } else {
        text
    };
    let no_addrs = redact_inline_addrs(&after_paths);
    let trimmed = no_addrs.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let prefix: String = trimmed.chars().take(max_chars).collect();
        format!("{prefix}…")
    }
}

/// Sanitizes patrol summaries, anomaly descriptions, and alert details so credentials,
/// URLs, server/SSH host addresses, IP literals, and remote filesystem paths never leak.
pub fn sanitize_patrol_text(raw: &str, forbidden_hosts: &[&str], max_chars: usize) -> String {
    redact_sensitive_text(raw, forbidden_hosts, true, max_chars)
}

fn stable_finding_key(raw_id: &str) -> String {
    let sanitized: String = raw_id
        .trim()
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "unknown".to_string()
    } else {
        sanitized
    }
}

fn build_audit_finding_anomaly(
    finding: &AuditFinding,
    forbidden_hosts: &[&str],
) -> PatrolAnomalySummary {
    let is_critical = finding.severity == AuditSeverity::Critical;
    let fid = stable_finding_key(&finding.id);
    let key = if is_critical {
        format!("critical_security_risk:{fid}")
    } else {
        format!("security_warning:{fid}")
    };
    let kind = if is_critical {
        PatrolAnomalyKind::CriticalSecurityRisk
    } else {
        PatrolAnomalyKind::SecurityWarning
    };
    let title = sanitize_patrol_text(&finding.title, forbidden_hosts, 100);
    let detail = if finding.id.starts_with("perm_missing_") {
        "受检文件缺失，请在单节点「安全体检」中核对配置与证书状态。".into()
    } else if finding.id.starts_with("perm_loose_") {
        "敏感文件权限过宽，请在单节点「安全体检」中核对属主与权限。".into()
    } else if finding.id == "clash_api_exposed" {
        "服务端 Clash API 暴露在非环回监听地址，建议关闭或仅绑定环回地址并配置随机 secret。".into()
    } else {
        sanitize_patrol_text(&finding.detail, forbidden_hosts, 180)
    };
    PatrolAnomalySummary {
        key,
        kind,
        severity: finding.severity,
        title,
        detail,
    }
}

pub fn extract_patrol_anomalies_from_audit(
    binding: &SelfHostedNodeRecord,
    audit: &SelfHostedAuditReport,
    monitor: Option<&SelfHostedMonitorSample>,
) -> (PatrolHealthStatus, Vec<PatrolAnomalySummary>, bool) {
    let mut forbidden_hosts: Vec<&str> = Vec::with_capacity(2);
    if !binding.endpoint.server.trim().is_empty() {
        forbidden_hosts.push(binding.endpoint.server.as_str());
    }
    if let Some(ref ssh) = binding.ssh
        && !ssh.host.trim().is_empty()
    {
        forbidden_hosts.push(ssh.host.as_str());
    }

    let mut anomalies = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let mut push_unique = |item: PatrolAnomalySummary| {
        if seen_keys.insert(item.key.clone()) {
            anomalies.push(item);
        }
    };
    let mut cert_drifted = false;

    // 1. systemd unit liveness
    let effective_active = monitor
        .map(|m| m.process.active_state.as_str())
        .filter(|s| !s.is_empty() && *s != "unknown")
        .unwrap_or(audit.deployment.unit_active_state.as_str());
    if effective_active != "active" {
        push_unique(PatrolAnomalySummary {
            key: "service_inactive".into(),
            kind: PatrolAnomalyKind::ServiceInactive,
            severity: AuditSeverity::Critical,
            title: "sing-box 服务未处于运行状态".into(),
            detail: sanitize_patrol_text(
                &format!(
                    "unit={} · active={}",
                    audit.deployment.unit_name, effective_active
                ),
                &forbidden_hosts,
                160,
            ),
        });
    }

    // 2. Inbound presence / listening check
    let port_listening = monitor.and_then(|m| m.process.inbound_port_listening);
    if audit.listeners.matched_inbound.is_none() || port_listening == Some(false) {
        let reason = if audit.listeners.matched_inbound.is_none() {
            format!(
                "服务端配置未匹配到 {} 端口 {}",
                binding.endpoint.protocol.as_str(),
                binding.endpoint.server_port
            )
        } else {
            format!(
                "入站端口 {}（{}）当前未监听",
                binding.endpoint.server_port,
                binding.endpoint.protocol.as_str()
            )
        };
        push_unique(PatrolAnomalySummary {
            key: "inbound_not_listening".into(),
            kind: PatrolAnomalyKind::InboundNotListening,
            severity: AuditSeverity::Critical,
            title: "目标入站端口未监听或未匹配".into(),
            detail: sanitize_patrol_text(&reason, &forbidden_hosts, 160),
        });
    }

    // 3. Critical security risks from P0 read-only audit (e.g. exposed Clash API, loose key/config perms)
    for finding in &audit.findings {
        if finding.severity == AuditSeverity::Critical {
            push_unique(build_audit_finding_anomaly(finding, &forbidden_hosts));
        }
    }

    // 4. Hysteria2 TLS certificate expiry, missing cert, and trusted pin drift
    let hy2_tls_checked =
        binding.endpoint.protocol == SelfHostedProtocol::Hysteria2 && audit.tls.applicable;
    if hy2_tls_checked {
        if audit.tls.enabled != Some(true) || audit.tls.leaf_sha256.is_none() {
            push_unique(PatrolAnomalySummary {
                key: "cert_missing".into(),
                kind: PatrolAnomalyKind::CertMissing,
                severity: AuditSeverity::Warn,
                title: "未读取到 Hysteria2 服务端叶证书".into(),
                detail: sanitize_patrol_text(
                    &format!(
                        "tls.enabled={:?} · 未检测到受信任目录下的可用叶证书",
                        audit.tls.enabled
                    ),
                    &forbidden_hosts,
                    160,
                ),
            });
        } else {
            if let Some(days) = audit.tls.days_until_expiry {
                if days <= 0 {
                    push_unique(PatrolAnomalySummary {
                        key: "cert_expired".into(),
                        kind: PatrolAnomalyKind::CertExpired,
                        severity: AuditSeverity::Critical,
                        title: "Hysteria2 服务端证书已过期".into(),
                        detail: sanitize_patrol_text(
                            &format!(
                                "到期时间：{}（剩余 {} 天）",
                                audit.tls.not_after.as_deref().unwrap_or("-"),
                                days
                            ),
                            &forbidden_hosts,
                            160,
                        ),
                    });
                } else if days <= 14 {
                    push_unique(PatrolAnomalySummary {
                        key: "cert_expiring_soon".into(),
                        kind: PatrolAnomalyKind::CertExpiringSoon,
                        severity: AuditSeverity::Warn,
                        title: "Hysteria2 服务端证书即将到期".into(),
                        detail: sanitize_patrol_text(
                            &format!(
                                "剩余 {} 天（到期：{}）",
                                days,
                                audit.tls.not_after.as_deref().unwrap_or("-")
                            ),
                            &forbidden_hosts,
                            160,
                        ),
                    });
                }
            }
            if let (Some(pin), Some(remote_fp)) =
                (&binding.trusted_cert_pin, &audit.tls.leaf_sha256)
                && !pin.leaf_sha256.eq_ignore_ascii_case(remote_fp)
            {
                cert_drifted = true;
                push_unique(PatrolAnomalySummary {
                    key: "cert_fingerprint_drift".into(),
                    kind: PatrolAnomalyKind::CertFingerprintDrift,
                    severity: AuditSeverity::Critical,
                    title: "Hysteria2 叶证书指纹与本地可信绑定不一致".into(),
                    detail:
                        "检测到远端证书指纹漂移，NodalRoute 不会自动替换本地可信指纹，请手动核验。"
                            .into(),
                });
            }
        }
    }

    // 5. Severe host resource pressure from P1 read-only monitor (if available)
    if let Some(mon) = monitor {
        let mem_high = mon
            .resources
            .host_mem_used_percent
            .is_some_and(|pct| pct >= 92.0);
        let load_high = match (mon.resources.load_avg_1m, mon.resources.host_cpu_cores) {
            (Some(load), Some(cores)) if cores > 0 => load >= f64::from(cores) * 2.5,
            _ => false,
        };
        let cpu_high = mon
            .resources
            .host_cpu_percent
            .is_some_and(|pct| pct >= 95.0);
        if mem_high || load_high || cpu_high {
            let mut parts = Vec::new();
            if let Some(pct) = mon.resources.host_mem_used_percent {
                parts.push(format!("内存 {:.1}%", pct));
            }
            if let Some(load) = mon.resources.load_avg_1m {
                parts.push(format!("1m 负载 {:.2}", load));
            }
            if let Some(cpu) = mon.resources.host_cpu_percent {
                parts.push(format!("CPU {:.1}%", cpu));
            }
            push_unique(PatrolAnomalySummary {
                key: "resource_pressure".into(),
                kind: PatrolAnomalyKind::ResourcePressure,
                severity: AuditSeverity::Warn,
                title: "服务器资源负载过高".into(),
                detail: sanitize_patrol_text(&parts.join(" · "), &forbidden_hosts, 160),
            });
        }
    }

    // 6. Warning-level security audit findings (e.g. `isolation_partial`, `firewall_inactive`,
    //    `deployment_scope`, `perm_missing_*`, `auth_*_warn`) so `Warning` NEVER has empty
    //    `active_anomalies`, while skipping findings already covered by dedicated checks above.
    for finding in &audit.findings {
        if finding.severity != AuditSeverity::Warn {
            continue;
        }
        if finding.id == "inbound_missing" && seen_keys.contains("inbound_not_listening") {
            continue;
        }
        if hy2_tls_checked
            && (finding.id == "tls_missing"
                || (finding.id == "tls_leaf_cert"
                    && (seen_keys.contains("cert_expired")
                        || seen_keys.contains("cert_expiring_soon"))))
        {
            continue;
        }
        let item = build_audit_finding_anomaly(finding, &forbidden_hosts);
        if seen_keys.insert(item.key.clone()) {
            anomalies.push(item);
        }
    }

    let has_critical = anomalies
        .iter()
        .any(|a| a.severity == AuditSeverity::Critical);
    let has_warn = anomalies.iter().any(|a| a.severity == AuditSeverity::Warn);

    let health = if has_critical {
        PatrolHealthStatus::Critical
    } else if has_warn {
        PatrolHealthStatus::Warning
    } else {
        PatrolHealthStatus::Healthy
    };

    (health, anomalies, cert_drifted)
}

pub fn extract_offline_anomaly(err_msg: &str) -> (PatrolHealthStatus, Vec<PatrolAnomalySummary>) {
    extract_offline_anomaly_for(err_msg, &[])
}

pub fn extract_offline_anomaly_for(
    err_msg: &str,
    forbidden_hosts: &[&str],
) -> (PatrolHealthStatus, Vec<PatrolAnomalySummary>) {
    let safe = sanitize_patrol_text(err_msg, forbidden_hosts, 180);
    (
        PatrolHealthStatus::Offline,
        vec![PatrolAnomalySummary {
            key: "ssh_unreachable".into(),
            kind: PatrolAnomalyKind::SshUnreachable,
            severity: AuditSeverity::Critical,
            title: "服务器 SSH 巡检不可达或执行失败".into(),
            detail: if safe.is_empty() {
                "SSH 连接失败或超时。".into()
            } else {
                safe
            },
        }],
    )
}

fn severity_rank(sev: AuditSeverity) -> u8 {
    match sev {
        AuditSeverity::Pass => 0,
        AuditSeverity::Info => 1,
        AuditSeverity::Warn => 2,
        AuditSeverity::Critical => 3,
    }
}

/// Evaluates deduplicated alert transitions (AnomalyDetected / AnomalyChanged / Recovered).
/// Repeated identical active anomaly sets NEVER emit duplicate alerts.
pub fn evaluate_alert_transition(
    prev: &PatrolAlertState,
    anomalies: &[PatrolAnomalySummary],
    now: DateTime<Utc>,
) -> (PatrolAlertState, Option<SelfHostedPatrolAlertKind>) {
    let mut keys: Vec<String> = anomalies
        .iter()
        .map(|a| a.key.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    keys.sort();
    let max_sev = anomalies
        .iter()
        .map(|a| a.severity)
        .max_by_key(|s| severity_rank(*s));

    if keys.is_empty() {
        let next = PatrolAlertState {
            in_alert_state: false,
            active_signature: None,
            active_keys: Vec::new(),
            active_max_severity: None,
            last_notified_signature: None,
            last_notified_at: if prev.in_alert_state {
                Some(now)
            } else {
                prev.last_notified_at
            },
        };
        let kind = prev
            .in_alert_state
            .then_some(SelfHostedPatrolAlertKind::Recovered);
        return (next, kind);
    }

    let sig = keys.join(",");
    if !prev.in_alert_state {
        let next = PatrolAlertState {
            in_alert_state: true,
            active_signature: Some(sig.clone()),
            active_keys: keys,
            active_max_severity: max_sev,
            last_notified_signature: Some(sig),
            last_notified_at: Some(now),
        };
        return (next, Some(SelfHostedPatrolAlertKind::AnomalyDetected));
    }

    // Already in alert state: suppress identical signature to prevent notification spam.
    if prev.active_signature.as_deref() == Some(sig.as_str()) {
        return (
            PatrolAlertState {
                in_alert_state: true,
                active_signature: Some(sig),
                active_keys: keys,
                active_max_severity: max_sev,
                last_notified_signature: prev.last_notified_signature.clone(),
                last_notified_at: prev.last_notified_at,
            },
            None,
        );
    }

    let has_new_key = keys.iter().any(|k| !prev.active_keys.contains(k));
    let escalated = max_sev
        .zip(prev.active_max_severity)
        .is_some_and(|(n, p)| severity_rank(n) > severity_rank(p))
        || (max_sev == Some(AuditSeverity::Critical) && prev.active_max_severity.is_none());
    // De-escalating from a Critical/Offline state (e.g. `ssh_unreachable`) back to lower-severity
    // warnings must NOT fire a false "新风险" (`AnomalyChanged`) alert on recovery.
    let de_escalated_from_critical = prev.active_max_severity == Some(AuditSeverity::Critical)
        && max_sev.is_some_and(|s| severity_rank(s) < severity_rank(AuditSeverity::Critical));

    if escalated || (has_new_key && !de_escalated_from_critical) {
        let next = PatrolAlertState {
            in_alert_state: true,
            active_signature: Some(sig.clone()),
            active_keys: keys,
            active_max_severity: max_sev,
            last_notified_signature: Some(sig),
            last_notified_at: Some(now),
        };
        (next, Some(SelfHostedPatrolAlertKind::AnomalyChanged))
    } else {
        // Subset of prior anomalies or de-escalation from critical to warning: update quietly.
        let next = PatrolAlertState {
            in_alert_state: true,
            active_signature: Some(sig),
            active_keys: keys,
            active_max_severity: max_sev,
            last_notified_signature: prev.last_notified_signature.clone(),
            last_notified_at: prev.last_notified_at,
        };
        (next, None)
    }
}

pub fn push_bounded_history(state: &mut SelfHostedPatrolNodeState, entry: PatrolHistoryEntry) {
    state.history.insert(0, entry);
    if state.history.len() > MAX_PATROL_HISTORY_PER_NODE {
        state.history.truncate(MAX_PATROL_HISTORY_PER_NODE);
    }
}
