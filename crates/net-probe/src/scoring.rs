use std::collections::{BTreeMap, BTreeSet};

use core_model::{
    AddressFamily, AiEndpointProbe, AiReadinessReport, CheckStatus, EXIT_EVIDENCE_SCHEMA_VERSION,
    ExitEvidenceSummary, MergedNetworkType, ObservationTargetKind, SHADOW_SCORING_VERSION,
    ScoreBreakdown, ScoringPolicy, ScoringProfileMode, ShadowCategoryPenalty,
    ShadowScoreComparison, SourceOutcome,
};

pub const SCORING_ENGINE_VERSION: &str = "v3.1";
pub const PRIOR_RISK_UNCONFIRMED_MSG: &str = "上次命中，本次未能确认";

/// Validates a loaded or user-edited `ScoringPolicy` to prevent invalid/corrupted remote JSON
/// from breaking evaluation math or probing arbitrary non-HTTPS URLs.
pub fn validate_scoring_policy(policy: &ScoringPolicy) -> Result<(), String> {
    if policy.version != SCORING_ENGINE_VERSION {
        return Err(format!(
            "策略版本不受支持，仅接受显式版本 {SCORING_ENGINE_VERSION}"
        ));
    }
    if policy.latency_max_ms <= policy.latency_free_ms {
        return Err("latency_max_ms 必须大于 latency_free_ms".into());
    }
    if policy.jitter_max_ms <= policy.jitter_free_ms {
        return Err("jitter_max_ms 必须大于 jitter_free_ms".into());
    }
    if !(0.1..=1.0).contains(&policy.same_ip_ema_alpha) {
        return Err("same_ip_ema_alpha 必须在 0.1 到 1.0 之间".into());
    }
    for (name, val) in [
        ("cf_waf_challenge_penalty", policy.cf_waf_challenge_penalty),
        ("claude_hosting_penalty", policy.claude_hosting_penalty),
        ("default_hosting_penalty", policy.default_hosting_penalty),
        ("proxycheck_network_max_penalty", policy.proxycheck_network_max_penalty),
        ("proxycheck_service_max_penalty", policy.proxycheck_service_max_penalty),
        ("dnsbl_per_hit_penalty", policy.dnsbl_per_hit_penalty),
        ("network_latency_max_penalty", policy.network_latency_max_penalty),
        ("service_latency_max_penalty", policy.service_latency_max_penalty),
        ("jitter_max_penalty", policy.jitter_max_penalty),
        ("unreachable_endpoint_penalty", policy.unreachable_endpoint_penalty),
        ("cf_trace_failed_penalty", policy.cf_trace_failed_penalty),
        ("proxy_disabled_penalty", policy.proxy_disabled_penalty),
        ("geo_blocked_penalty", policy.geo_blocked_penalty),
        ("region_unsupported_penalty", policy.region_unsupported_penalty),
        ("region_unknown_penalty", policy.region_unknown_penalty),
        ("proxy_or_tor_penalty", policy.proxy_or_tor_penalty),
        ("dnsbl_max_penalty", policy.dnsbl_max_penalty),
        ("unreachable_max_penalty", policy.unreachable_max_penalty),
        ("official_degraded_penalty", policy.official_degraded_penalty),
        ("timezone_mismatch_penalty", policy.timezone_mismatch_penalty),
    ] {
        if !(0..=100).contains(&val) {
            return Err(format!("策略惩罚项 {name} 超出合法范围 (0..=100)"));
        }
    }
    if policy.services.len() > 12 {
        return Err("services 数量超过安全上限 (12)".into());
    }
    for svc in &policy.services {
        if svc.endpoints.len() > 8 {
            return Err(format!("服务 {} 端点数量超过安全上限 (8)", svc.id));
        }
        for ep in &svc.endpoints {
            let url = url::Url::parse(&ep.url)
                .map_err(|_| format!("端点 {} URL 格式非法: {}", ep.name, ep.url))?;
            crate::validate_https_public_redirect_url(&url).map_err(|reason| {
                format!("端点 {} URL 安全校验未通过 ({reason}): {}", ep.name, ep.url)
            })?;
        }
    }
    Ok(())
}

pub struct NetworkScoreInput<'a> {
    pub via_proxy: bool,
    pub proxycheck_risk: Option<u8>,
    pub proxycheck_type: Option<&'a str>,
    pub proxycheck_subnet_devices: u64,
    pub geo_is_proxy: bool,
    pub geo_is_hosting: bool,
    pub geo_org_hint: Option<&'a str>,
    pub dnsbl_hits: usize,
    pub tor_exit: bool,
    pub ipapi_abuser: bool,
    pub abuseipdb_confidence: Option<u8>,
    pub avg_latency_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub same_cn_direct_exit: bool,
    pub cf_trace_ok: bool,
    pub failed_endpoints: usize,
    pub total_endpoints: usize,
}

pub struct ServiceScoreInput<'a> {
    pub service_id: &'a str,
    pub service_name: &'a str,
    pub any_geo_blocked: bool,
    pub cf_challenged: bool,
    pub cf_mitigated_val: Option<&'a str>,
    pub region_supported: Option<bool>,
    pub exit_country_code: Option<&'a str>,
    pub is_proxy_or_tor: bool,
    pub is_hosting: bool,
    pub org_hint: Option<&'a str>,
    pub proxycheck_risk: Option<u8>,
    pub dnsbl_hits: usize,
    pub dnsbl_total: usize,
    pub ipapi_abuser: bool,
    pub abuseipdb_confidence: Option<u8>,
    pub timezone_mismatch: bool,
    pub unreachable_endpoints: usize,
    pub avg_reachable_latency_ms: Option<u64>,
    pub official_degraded: bool,
    pub official_desc: Option<&'a str>,
}

pub struct ScoreOutcome {
    pub score: u8,
    pub label: String,
    pub breakdown: ScoreBreakdown,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PenaltyFact {
    pub category: &'static str,
    pub source: String,
    pub penalty: i32,
    pub cap: i32,
}

/// Deduplicates penalty facts by canonical category: within each category, takes the
/// capped maximum penalty across distinct sources while preserving full source provenance.
/// Order-independent, duplicate-independent, and absent/zero facts contribute zero.
pub fn deduplicate_category_penalties(facts: &[PenaltyFact]) -> Vec<ShadowCategoryPenalty> {
    let mut grouped: BTreeMap<&'static str, (i32, i32, BTreeSet<String>)> = BTreeMap::new();
    for fact in facts {
        let cap = fact.cap.clamp(0, 100);
        let pen = fact.penalty.clamp(0, cap);
        if pen <= 0 || cap <= 0 {
            continue;
        }
        let entry = grouped
            .entry(fact.category)
            .or_insert_with(|| (0, cap, BTreeSet::new()));
        entry.0 = entry.0.max(pen);
        entry.1 = entry.1.max(cap);
        if !fact.source.trim().is_empty() {
            entry.2.insert(fact.source.clone());
        }
    }
    grouped
        .into_iter()
        .map(|(category, (max_pen, cap, sources))| ShadowCategoryPenalty {
            category: category.to_string(),
            applied_penalty: max_pen.min(cap).clamp(0, 100) as u8,
            cap: cap.clamp(0, 100) as u8,
            sources: sources.into_iter().collect(),
        })
        .collect()
}

fn avg_reachable_latency_ms(endpoints: &[AiEndpointProbe]) -> Option<u64> {
    let mut sum = 0u64;
    let mut count = 0u64;
    for ep in endpoints {
        if ep.reachable
            && let Some(ms) = ep.latency_ms
        {
            sum = sum.saturating_add(ms);
            count += 1;
        }
    }
    (count > 0).then(|| sum / count)
}

fn same_cn_direct_exit(report: &AiReadinessReport) -> bool {
    report.via_proxy
        && report
            .exit_geo
            .as_ref()
            .zip(report.direct_exit.as_ref())
            .is_some_and(|(g, dir)| {
                dir.ip == g.ip
                    && g.country_code
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case("CN"))
            })
}

fn same_evidence_context(
    prev: Option<&ExitEvidenceSummary>,
    curr: Option<&ExitEvidenceSummary>,
) -> bool {
    match (prev, curr) {
        (Some(p), Some(c)) => {
            !p.stale
                && !c.stale
                && p.schema_version == EXIT_EVIDENCE_SCHEMA_VERSION
                && c.schema_version == EXIT_EVIDENCE_SCHEMA_VERSION
                && p.target.kind == c.target.kind
                && p.target.service_id == c.target.service_id
                && (p.target.kind != ObservationTargetKind::ServiceHost
                    || p.target.host == c.target.host)
                && p.target.ip.is_some()
                && p.target.ip == c.target.ip
                && p.target.address_family != AddressFamily::Unknown
                && p.target.address_family == c.target.address_family
                && p.target.probe_method == c.target.probe_method
                && p.target.route_generation == c.target.route_generation
                && p.target.auth_generation == c.target.auth_generation
                && p.target.proves_live_exit == c.target.proves_live_exit
        }
        (None, None) => true,
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct EvidenceRiskFingerprint<'a> {
    net_kind: MergedNetworkType,
    net_conflict: bool,
    vpn_or_proxy: Option<bool>,
    tor_exit: Option<bool>,
    proxy_conflict: bool,
    observed_cc: Option<&'a str>,
    location_conflict: bool,
    has_risk_signal: Option<bool>,
    dnsbl_hits: Option<usize>,
    proxycheck_risk: Option<u8>,
    ipapi_abuser: Option<bool>,
    abuseipdb_confidence: Option<u8>,
    prior_risk_unconfirmed: bool,
}

fn evidence_risk_fingerprint(ev: Option<&ExitEvidenceSummary>) -> Option<EvidenceRiskFingerprint<'_>> {
    let ev = ev?;
    Some(EvidenceRiskFingerprint {
        net_kind: ev.verdict.network_type.kind,
        net_conflict: ev.verdict.network_type.conflict,
        vpn_or_proxy: ev.verdict.proxy_attribute.vpn_or_proxy,
        tor_exit: ev.verdict.proxy_attribute.tor_exit,
        proxy_conflict: ev.verdict.proxy_attribute.conflict,
        observed_cc: ev.verdict.location.observed_country_code.as_deref(),
        location_conflict: ev.verdict.location.observed_location_conflict,
        has_risk_signal: ev.verdict.reputation.has_risk_signal,
        dnsbl_hits: ev.verdict.reputation.dnsbl_hits,
        proxycheck_risk: ev.verdict.reputation.proxycheck_risk,
        ipapi_abuser: ev.verdict.reputation.ipapi_abuser,
        abuseipdb_confidence: ev.verdict.reputation.abuseipdb_confidence,
        prior_risk_unconfirmed: ev.verdict.reputation.prior_risk_unconfirmed,
    })
}

fn prior_confirmed_risk_sources(ev: &ExitEvidenceSummary) -> BTreeSet<String> {
    let mut sources = BTreeSet::new();
    let rep = &ev.verdict.reputation;
    let proxy = &ev.verdict.proxy_attribute;
    let proxy_pos = if !proxy.positive_sources.is_empty() {
        &proxy.positive_sources
    } else {
        &proxy.supporting_sources
    };
    if rep.dnsbl_hits.is_some_and(|h| h > 0)
        || (proxy.tor_exit == Some(true)
            && ev
                .sources
                .iter()
                .any(|s| s.source == "dnsbl" && s.outcome == SourceOutcome::Value))
    {
        sources.insert("dnsbl".to_string());
    }
    if rep.ipapi_abuser == Some(true)
        || ((proxy.vpn_or_proxy == Some(true) || proxy.tor_exit == Some(true))
            && proxy_pos.iter().any(|s| s == "ipapi.is"))
    {
        sources.insert("ipapi.is".to_string());
    }
    if rep.abuseipdb_confidence.is_some_and(|c| c >= 15) {
        sources.insert("abuseipdb".to_string());
    }
    if rep.proxycheck_risk.is_some_and(|r| r >= 33)
        || (proxy.vpn_or_proxy == Some(true) && proxy_pos.iter().any(|s| s == "proxycheck.io"))
    {
        sources.insert("proxycheck.io".to_string());
    }
    if rep.prior_risk_unconfirmed {
        for src in &rep.prior_risk_sources {
            sources.insert(src.clone());
        }
    }
    sources
}

/// Preserves a prior confirmed risk hit when the same IP/path/epoch/version fails to reconfirm
/// on recheck, preventing a timeout or provider error from looking like risk clearance.
fn reconcile_prior_risk_unconfirmed(
    prev: &ExitEvidenceSummary,
    curr: &mut ExitEvidenceSummary,
) -> bool {
    let prior_hits = prior_confirmed_risk_sources(prev);
    if prior_hits.is_empty() {
        return false;
    }
    if curr.verdict.reputation.has_risk_signal == Some(true) {
        curr.verdict.reputation.prior_risk_unconfirmed = false;
        curr.verdict.reputation.prior_risk_sources.clear();
        return false;
    }
    let mut unconfirmed = BTreeSet::new();
    for src in prior_hits {
        if curr
            .sources
            .iter()
            .any(|rec| rec.source == src && rec.outcome.is_failure())
        {
            unconfirmed.insert(src);
        }
    }
    if unconfirmed.is_empty() {
        return false;
    }
    curr.verdict.reputation.prior_risk_unconfirmed = true;
    curr.verdict.reputation.prior_risk_sources = unconfirmed.into_iter().collect();
    if curr.verdict.reputation.has_risk_signal == Some(false) {
        curr.verdict.reputation.has_risk_signal = None;
    }
    true
}

fn prepend_prior_risk_reason(reasons: &mut Vec<String>) {
    reasons.retain(|r| {
        !r.contains("未发现额外风险") && !r.contains("本次实测未见 WAF 挑战或额外风险信号")
    });
    if !reasons
        .iter()
        .any(|r| r.contains(PRIOR_RISK_UNCONFIRMED_MSG))
    {
        reasons.insert(0, PRIOR_RISK_UNCONFIRMED_MSG.to_string());
    }
}

fn evidence_hosting_sources(ev: &ExitEvidenceSummary) -> Vec<String> {
    let net = &ev.verdict.network_type;
    if !matches!(
        net.kind,
        MergedNetworkType::Hosting | MergedNetworkType::Conflict
    ) {
        return Vec::new();
    }
    let mut out = BTreeSet::new();
    if net.kind == MergedNetworkType::Hosting {
        for src in &net.supporting_sources {
            out.insert(src.clone());
        }
    } else {
        for src in &net.supporting_sources {
            if src == "local_hosting_heuristic" {
                out.insert(src.clone());
                continue;
            }
            let rec = ev.sources.iter().find(|r| &r.source == src);
            let is_non_hosting = rec.is_some_and(|r| {
                let summary = r.summary.as_deref().unwrap_or("").to_ascii_lowercase();
                (src == "proxycheck.io"
                    && !summary.contains("hosting")
                    && !summary.contains("datacenter"))
                    || (src == "ipapi.is" && summary == "isp" && !summary.contains("datacenter"))
            });
            if !is_non_hosting {
                out.insert(src.clone());
            }
        }
    }
    if out.is_empty() {
        out.insert("merged_evidence".to_string());
    }
    out.into_iter().collect()
}

fn evidence_allows_ip_facts(ev: &ExitEvidenceSummary) -> bool {
    !ev.stale
        && ev.schema_version == EXIT_EVIDENCE_SCHEMA_VERSION
        && ev.target.ip.is_some()
        && (ev.target.kind != ObservationTargetKind::ServiceHost || ev.target.proves_live_exit)
}

fn update_shadow_category(
    shadow: &mut ShadowScoreComparison,
    category: &str,
    new_penalty: i32,
    cap: i32,
    source: &str,
) {
    let bounded_cap = cap.clamp(0, 100) as u8;
    let bounded_pen = new_penalty.clamp(0, i32::from(bounded_cap)) as u8;
    if let Some(existing) = shadow.categories.iter_mut().find(|c| c.category == category) {
        if bounded_pen == 0 {
            shadow.categories.retain(|c| c.category != category);
        } else {
            existing.applied_penalty = bounded_pen;
            existing.cap = bounded_cap;
        }
    } else if bounded_pen > 0 {
        shadow.categories.push(ShadowCategoryPenalty {
            category: category.to_string(),
            applied_penalty: bounded_pen,
            cap: bounded_cap,
            sources: vec![source.to_string()],
        });
        shadow
            .categories
            .sort_by(|a, b| a.category.cmp(&b.category));
    }
}

fn recompute_shadow_totals(shadow: &mut ShadowScoreComparison, legacy_score: u8) {
    let total_pen: i32 = shadow
        .categories
        .iter()
        .map(|c| i32::from(c.applied_penalty))
        .sum();
    let link_pen: i32 = shadow
        .categories
        .iter()
        .filter(|c| c.category.starts_with("link_"))
        .map(|c| i32::from(c.applied_penalty))
        .sum();
    if shadow.link_quality_score.is_some() {
        shadow.link_quality_score = Some((100 - link_pen).clamp(0, 100) as u8);
    }
    shadow.legacy_score = legacy_score;
    shadow.shadow_score = (100 - total_pen).clamp(0, 100) as u8;
    shadow.delta = i16::from(shadow.shadow_score) - i16::from(shadow.legacy_score);
}

#[derive(Debug, Clone, Default)]
pub struct ScoringEngine {
    pub policy: ScoringPolicy,
    pub mode: ScoringProfileMode,
}

fn scale_i32(val: i32, factor: f64) -> i32 {
    ((val as f64) * factor).round().max(0.0) as i32
}

impl ScoringEngine {
    pub fn new(policy: ScoringPolicy) -> Self {
        Self {
            policy,
            mode: ScoringProfileMode::Balanced,
        }
    }

    pub fn with_policy_and_mode(policy: ScoringPolicy, mode: ScoringProfileMode) -> Self {
        Self { policy, mode }
    }

    pub fn version(&self) -> &str {
        &self.policy.version
    }

    /// Returns a scenario-adjusted copy of the active `ScoringPolicy`.
    pub fn effective_policy(&self) -> ScoringPolicy {
        let mut p = self.policy.clone();
        match self.mode {
            ScoringProfileMode::Balanced => p,
            ScoringProfileMode::AiRiskFirst => {
                p.cf_waf_challenge_penalty = scale_i32(p.cf_waf_challenge_penalty, 1.35);
                p.claude_hosting_penalty = scale_i32(p.claude_hosting_penalty, 1.30);
                p.default_hosting_penalty = scale_i32(p.default_hosting_penalty, 1.30);
                p.proxycheck_network_max_penalty = scale_i32(p.proxycheck_network_max_penalty, 1.25);
                p.proxycheck_service_max_penalty = scale_i32(p.proxycheck_service_max_penalty, 1.30);
                p.dnsbl_per_hit_penalty = scale_i32(p.dnsbl_per_hit_penalty, 1.25);
                p.network_latency_max_penalty = scale_i32(p.network_latency_max_penalty, 0.50);
                p.service_latency_max_penalty = scale_i32(p.service_latency_max_penalty, 0.50);
                p.jitter_max_penalty = scale_i32(p.jitter_max_penalty, 0.50);
                p
            }
            ScoringProfileMode::LowLatencyDev => {
                p.network_latency_max_penalty = scale_i32(p.network_latency_max_penalty, 1.55);
                p.service_latency_max_penalty = scale_i32(p.service_latency_max_penalty, 1.55);
                p.jitter_max_penalty = scale_i32(p.jitter_max_penalty, 1.50);
                p.unreachable_endpoint_penalty = scale_i32(p.unreachable_endpoint_penalty, 1.35);
                p.claude_hosting_penalty = scale_i32(p.claude_hosting_penalty, 0.65);
                p.default_hosting_penalty = scale_i32(p.default_hosting_penalty, 0.65);
                p.proxycheck_network_max_penalty = scale_i32(p.proxycheck_network_max_penalty, 0.75);
                p.proxycheck_service_max_penalty = scale_i32(p.proxycheck_service_max_penalty, 0.75);
                p
            }
        }
    }

    pub fn is_country_restricted(&self, code: &str) -> bool {
        self.policy
            .restricted_ai_countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(code))
    }

    pub fn matches_extra_hosting_keyword(&self, asn: Option<&str>, org: Option<&str>) -> bool {
        if self.policy.extra_hosting_keywords.is_empty() {
            return false;
        }
        let combined = format!("{} {}", asn.unwrap_or(""), org.unwrap_or("")).to_ascii_lowercase();
        self.policy
            .extra_hosting_keywords
            .iter()
            .filter(|k| !k.trim().is_empty())
            .any(|k| combined.contains(&k.trim().to_ascii_lowercase()))
    }

    /// Continuous linear latency penalty (eliminates hard cliff jumps at arbitrary ms thresholds).
    pub fn smooth_latency_penalty(&self, ms: u64, max_penalty: i32) -> i32 {
        if ms <= self.policy.latency_free_ms {
            return 0;
        }
        let span = self
            .policy
            .latency_max_ms
            .saturating_sub(self.policy.latency_free_ms)
            .max(1);
        let ratio = ((ms - self.policy.latency_free_ms) as f64 / span as f64).clamp(0.0, 1.0);
        (ratio * max_penalty as f64).round() as i32
    }

    /// Continuous linear jitter penalty respecting active `ScoringProfileMode`.
    pub fn smooth_jitter_penalty(&self, jitter_ms: u64) -> i32 {
        self.smooth_jitter_penalty_with_max(jitter_ms, self.effective_policy().jitter_max_penalty)
    }

    pub fn smooth_jitter_penalty_with_max(&self, jitter_ms: u64, max_penalty: i32) -> i32 {
        if jitter_ms <= self.policy.jitter_free_ms {
            return 0;
        }
        let span = self
            .policy
            .jitter_max_ms
            .saturating_sub(self.policy.jitter_free_ms)
            .max(1);
        let ratio = ((jitter_ms - self.policy.jitter_free_ms) as f64 / span as f64).clamp(0.0, 1.0);
        (ratio * max_penalty as f64).round() as i32
    }

    pub fn tier_label(score: u8, subject: &str) -> String {
        if score >= 85 {
            format!("优秀 · {subject}非常纯净")
        } else if score >= 70 {
            format!("良好 · {subject}稳定可用")
        } else if score >= 50 {
            "一般 · 存在机房/WAF 挑战或风控隐患".to_string()
        } else {
            "高风险 · 建议切换节点并复核出口".to_string()
        }
    }

    /// Canonical service status rule shared by initial evaluation and performance smoothing.
    pub fn service_status(
        region_supported: Option<bool>,
        any_geo_blocked: bool,
        any_ok: bool,
        all_ok: bool,
        cf_challenged: bool,
        official_degraded: bool,
        score: u8,
    ) -> CheckStatus {
        if region_supported == Some(false) || any_geo_blocked || !any_ok || score < 50 {
            CheckStatus::Error
        } else if !all_ok
            || cf_challenged
            || official_degraded
            || region_supported.is_none()
            || score < 75
        {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        }
    }

    /// Canonical 4-service mean risk score shared by initial evaluation and performance smoothing.
    pub fn overall_risk_score(claude: u8, gpt: u8, gemini: u8, antigravity: u8) -> u8 {
        ((u16::from(claude) + u16::from(gpt) + u16::from(gemini) + u16::from(antigravity)) / 4)
            as u8
    }

    fn collect_evidence_ip_facts(
        &self,
        evidence: Option<&ExitEvidenceSummary>,
        hosting_cap: i32,
        is_network: bool,
        facts: &mut Vec<PenaltyFact>,
        display_only_signals: &mut Vec<String>,
    ) -> bool {
        let p = self.effective_policy();
        let Some(ev) = evidence.filter(|ev| evidence_allows_ip_facts(ev)) else {
            return false;
        };

        // 1. Hosting / Datacenter fact (ASN + org + keyword + PTR already merged into 1 local fact)
        for src in evidence_hosting_sources(ev) {
            facts.push(PenaltyFact {
                category: "hosting",
                source: src,
                penalty: hosting_cap,
                cap: hosting_cap,
            });
        }

        // 2. VPN / Proxy / Tor fact (deduplicated across proxycheck, ipapi, dnsbl tor)
        if ev.verdict.proxy_attribute.vpn_or_proxy == Some(true)
            || ev.verdict.proxy_attribute.tor_exit == Some(true)
        {
            let sources = if !ev.verdict.proxy_attribute.positive_sources.is_empty() {
                ev.verdict.proxy_attribute.positive_sources.clone()
            } else if !ev.verdict.proxy_attribute.supporting_sources.is_empty() {
                ev.verdict.proxy_attribute.supporting_sources.clone()
            } else {
                vec!["merged_evidence".to_string()]
            };
            for src in sources {
                facts.push(PenaltyFact {
                    category: "proxy_or_tor",
                    source: src,
                    penalty: p.proxy_or_tor_penalty,
                    cap: p.proxy_or_tor_penalty,
                });
            }
        }

        // 3. Itemized abuse / blacklist reputation facts (capped max across DNSBL, ipapi.is, AbuseIPDB)
        let abuse_cap = p
            .dnsbl_max_penalty
            .max(if is_network { 25 } else { 20 })
            .min(100);
        if let Some(hits) = ev.verdict.reputation.dnsbl_hits
            && hits > 0
        {
            let pen = (hits as i32 * p.dnsbl_per_hit_penalty).min(p.dnsbl_max_penalty);
            facts.push(PenaltyFact {
                category: "abuse_reputation",
                source: "dnsbl".to_string(),
                penalty: pen,
                cap: abuse_cap,
            });
        }
        if ev.verdict.reputation.ipapi_abuser == Some(true) {
            facts.push(PenaltyFact {
                category: "abuse_reputation",
                source: "ipapi.is".to_string(),
                penalty: if is_network { 20 } else { 18 },
                cap: abuse_cap,
            });
        }
        if let Some(conf) = ev.verdict.reputation.abuseipdb_confidence
            && conf >= 15
        {
            let pen = if is_network {
                ((i32::from(conf) * 25) / 100).min(25)
            } else {
                ((i32::from(conf) * 20) / 100).min(20)
            };
            facts.push(PenaltyFact {
                category: "abuse_reputation",
                source: "abuseipdb".to_string(),
                penalty: pen,
                cap: abuse_cap,
            });
        }

        // 4. Composite risk score with unknown methodology: display-only, never stacked with itemized facts.
        if let Some(risk) = ev.verdict.reputation.proxycheck_risk {
            display_only_signals.push(format!(
                "proxycheck.io 综合风险分 {risk}/100（未知口径，仅展示不与细项叠加）"
            ));
        }

        let has_confirmed_ip_penalty = facts.iter().any(|f| {
            matches!(f.category, "hosting" | "proxy_or_tor" | "abuse_reputation") && f.penalty > 0
        });
        let has_answered_reputation = ev.verdict.reputation.coverage.answered_sources > 0
            && ev.verdict.reputation.has_risk_signal.is_some()
            && !ev.verdict.reputation.prior_risk_unconfirmed;
        has_confirmed_ip_penalty || has_answered_reputation
    }

    fn finalize_shadow_comparison(
        &self,
        legacy_score: u8,
        facts: &[PenaltyFact],
        has_ip_evidence: bool,
        has_link_evidence: bool,
        display_only_signals: Vec<String>,
    ) -> ShadowScoreComparison {
        let categories = deduplicate_category_penalties(facts);
        let ip_pen: i32 = categories
            .iter()
            .filter(|c| matches!(c.category.as_str(), "hosting" | "proxy_or_tor" | "abuse_reputation"))
            .map(|c| i32::from(c.applied_penalty))
            .sum();
        let gate_pen: i32 = categories
            .iter()
            .filter(|c| {
                matches!(
                    c.category.as_str(),
                    "routing_exposure" | "gate_waf" | "region_policy" | "env_consistency" | "official_status"
                )
            })
            .map(|c| i32::from(c.applied_penalty))
            .sum();
        let link_pen: i32 = categories
            .iter()
            .filter(|c| c.category.starts_with("link_"))
            .map(|c| i32::from(c.applied_penalty))
            .sum();
        let total_pen: i32 = categories.iter().map(|c| i32::from(c.applied_penalty)).sum();
        let shadow_score = (100 - total_pen).clamp(0, 100) as u8;
        ShadowScoreComparison {
            algorithm_version: SHADOW_SCORING_VERSION.to_string(),
            policy_version: self.policy.version.clone(),
            scoring_mode: self.mode,
            legacy_score,
            shadow_score,
            delta: i16::from(shadow_score) - i16::from(legacy_score),
            ip_purity_score: has_ip_evidence.then_some((100 - ip_pen).clamp(0, 100) as u8),
            gate_waf_score: (100 - gate_pen).clamp(0, 100) as u8,
            link_quality_score: has_link_evidence.then_some((100 - link_pen).clamp(0, 100) as u8),
            categories,
            display_only_signals,
        }
    }

    /// Computes the E07 fact-deduplicated shadow network score from PR 2 merged evidence
    /// alongside the current display score without altering live scores or guard decisions.
    pub fn score_network_shadow(
        &self,
        input: &NetworkScoreInput<'_>,
        evidence: Option<&ExitEvidenceSummary>,
        legacy_score: u8,
    ) -> ShadowScoreComparison {
        let p = self.effective_policy();
        let mut facts = Vec::new();
        let mut display_only = Vec::new();
        let has_ip_evidence = self.collect_evidence_ip_facts(
            evidence,
            p.default_hosting_penalty,
            true,
            &mut facts,
            &mut display_only,
        );

        let routing_cap = p.proxy_disabled_penalty.max(15);
        if !input.via_proxy {
            facts.push(PenaltyFact {
                category: "routing_exposure",
                source: "local_runtime".to_string(),
                penalty: p.proxy_disabled_penalty,
                cap: routing_cap,
            });
        }
        if input.same_cn_direct_exit {
            facts.push(PenaltyFact {
                category: "routing_exposure",
                source: "direct_comparison".to_string(),
                penalty: 15,
                cap: routing_cap,
            });
        }

        if let Some(ms) = input.avg_latency_ms {
            let lat_pen = self.smooth_latency_penalty(ms, p.network_latency_max_penalty);
            if lat_pen > 0 {
                facts.push(PenaltyFact {
                    category: "link_latency",
                    source: "endpoint_latency".to_string(),
                    penalty: lat_pen,
                    cap: p.network_latency_max_penalty,
                });
            }
            if let Some(j) = input.jitter_ms {
                let j_pen = self.smooth_jitter_penalty_with_max(j, p.jitter_max_penalty);
                if j_pen > 0 {
                    facts.push(PenaltyFact {
                        category: "link_jitter",
                        source: "cf_trace_jitter".to_string(),
                        penalty: j_pen,
                        cap: p.jitter_max_penalty,
                    });
                }
            }
        }
        if !input.cf_trace_ok {
            facts.push(PenaltyFact {
                category: "link_cf_edge",
                source: "cf_trace".to_string(),
                penalty: p.cf_trace_failed_penalty,
                cap: p.cf_trace_failed_penalty,
            });
        }
        if input.total_endpoints > 0 && input.failed_endpoints > 0 {
            let pen = (input.failed_endpoints as i32 * 6).min(24);
            facts.push(PenaltyFact {
                category: "link_reachability",
                source: "service_endpoints".to_string(),
                penalty: pen,
                cap: 24,
            });
        }
        let has_link_evidence =
            input.avg_latency_ms.is_some() || input.total_endpoints > 0 || !input.cf_trace_ok;

        self.finalize_shadow_comparison(
            legacy_score,
            &facts,
            has_ip_evidence,
            has_link_evidence,
            display_only,
        )
    }

    /// Computes the E07 fact-deduplicated shadow service score from PR 2 merged evidence
    /// alongside the current display score without altering live scores or guard decisions.
    pub fn score_service_shadow(
        &self,
        input: &ServiceScoreInput<'_>,
        evidence: Option<&ExitEvidenceSummary>,
        legacy_score: u8,
    ) -> ShadowScoreComparison {
        let p = self.effective_policy();
        let mut facts = Vec::new();
        let mut display_only = Vec::new();
        let hosting_cap = if input.service_id == "claude" {
            p.claude_hosting_penalty
        } else {
            p.default_hosting_penalty
        };
        let has_ip_evidence = self.collect_evidence_ip_facts(
            evidence,
            hosting_cap,
            false,
            &mut facts,
            &mut display_only,
        );

        let gate_cap = p.geo_blocked_penalty.max(p.cf_waf_challenge_penalty);
        if input.any_geo_blocked {
            facts.push(PenaltyFact {
                category: "gate_waf",
                source: "service_endpoint".to_string(),
                penalty: p.geo_blocked_penalty,
                cap: gate_cap,
            });
        }
        if input.cf_challenged {
            facts.push(PenaltyFact {
                category: "gate_waf",
                source: "cf_waf_header".to_string(),
                penalty: p.cf_waf_challenge_penalty,
                cap: gate_cap,
            });
        }

        if !input.any_geo_blocked {
            let region_cap = p.region_unsupported_penalty.max(p.region_unknown_penalty);
            if input.region_supported == Some(false) {
                facts.push(PenaltyFact {
                    category: "region_policy",
                    source: "region_policy".to_string(),
                    penalty: p.region_unsupported_penalty,
                    cap: region_cap,
                });
            } else if input.region_supported.is_none() {
                facts.push(PenaltyFact {
                    category: "region_policy",
                    source: "region_policy".to_string(),
                    penalty: p.region_unknown_penalty,
                    cap: region_cap,
                });
            }
        }

        if input.timezone_mismatch {
            facts.push(PenaltyFact {
                category: "env_consistency",
                source: "env_consistency".to_string(),
                penalty: p.timezone_mismatch_penalty,
                cap: p.timezone_mismatch_penalty,
            });
        }

        if input.official_degraded {
            facts.push(PenaltyFact {
                category: "official_status",
                source: "official_status".to_string(),
                penalty: p.official_degraded_penalty,
                cap: p.official_degraded_penalty,
            });
        }

        if input.unreachable_endpoints > 0 {
            let pen = (input.unreachable_endpoints as i32 * p.unreachable_endpoint_penalty)
                .min(p.unreachable_max_penalty);
            facts.push(PenaltyFact {
                category: "link_reachability",
                source: "service_endpoints".to_string(),
                penalty: pen,
                cap: p.unreachable_max_penalty,
            });
        }
        if let Some(avg) = input.avg_reachable_latency_ms {
            let lat_pen = self.smooth_latency_penalty(avg, p.service_latency_max_penalty);
            if lat_pen > 0 {
                facts.push(PenaltyFact {
                    category: "link_latency",
                    source: "service_endpoints".to_string(),
                    penalty: lat_pen,
                    cap: p.service_latency_max_penalty,
                });
            }
        }
        let has_link_evidence =
            input.avg_reachable_latency_ms.is_some() || input.unreachable_endpoints > 0;

        self.finalize_shadow_comparison(
            legacy_score,
            &facts,
            has_ip_evidence,
            has_link_evidence,
            display_only,
        )
    }

    pub fn score_network(&self, input: &NetworkScoreInput<'_>) -> ScoreOutcome {
        let p = self.effective_policy();
        let mut total: i32 = 100;
        let mut ip_purity: i32 = 100;
        let mut gate_waf: i32 = 100;
        let mut link_quality: i32 = 100;
        let mut reasons: Vec<String> = Vec::new();
        let mut deductions: Vec<String> = Vec::new();

        if !input.via_proxy {
            total -= p.proxy_disabled_penalty;
            gate_waf -= p.proxy_disabled_penalty;
            reasons.push("sing-box 代理未启动，当前仅检测本机直连网络".to_string());
            deductions.push(format!("未启动代理 -{}", p.proxy_disabled_penalty));
        }

        if let Some(r) = input.proxycheck_risk {
            let pen = ((i32::from(r) * p.proxycheck_network_max_penalty) / 100)
                .min(p.proxycheck_network_max_penalty);
            total -= pen;
            ip_purity -= pen;
            if pen > 0 {
                deductions.push(format!("ProxyCheck 风险分 {r} -{pen}"));
            }
            if r >= 33 {
                reasons.push(format!(
                    "proxycheck.io 实测风险分 {r}/100（{}，同网段代理邻居 {} 台）",
                    input.proxycheck_type.unwrap_or("Hosting"),
                    input.proxycheck_subnet_devices
                ));
            }
        } else if input.geo_is_proxy {
            total -= 25;
            ip_purity -= 25;
            reasons.push("出口情报标记为公开代理/VPN".to_string());
            deductions.push("公开代理/VPN -25".to_string());
        } else if input.geo_is_hosting {
            total -= 14;
            ip_purity -= 14;
            reasons.push(format!(
                "出口情报标记为机房/数据中心（{}）",
                input.geo_org_hint.unwrap_or("Hosting")
            ));
            deductions.push("机房/数据中心 -14".to_string());
        }

        if input.dnsbl_hits > 0 {
            let pen = (input.dnsbl_hits as i32 * p.dnsbl_per_hit_penalty).min(p.dnsbl_max_penalty);
            total -= pen;
            ip_purity -= pen;
            reasons.push(format!("出口 IP 命中 {} 项国际 DNSBL 黑名单", input.dnsbl_hits));
            deductions.push(format!("DNSBL 命中 {} 项 -{pen}", input.dnsbl_hits));
        }
        if input.tor_exit {
            total -= 25;
            ip_purity -= 25;
            reasons.push("出口 IP 位于 Tor 退出节点列表".to_string());
            deductions.push("Tor 出口 -25".to_string());
        }
        if input.ipapi_abuser {
            total -= 20;
            ip_purity -= 20;
            reasons.push("ipapi.is 标记为已知滥用 IP (is_abuser=true)".to_string());
            deductions.push("ipapi.is 滥用标记 -20".to_string());
        }
        if let Some(conf) = input.abuseipdb_confidence {
            let pen = ((i32::from(conf) * 25) / 100).min(25);
            total -= pen;
            ip_purity -= pen;
            if conf >= 15 {
                reasons.push(format!("AbuseIPDB 滥用置信度 {conf}%"));
            }
            if pen > 0 {
                deductions.push(format!("AbuseIPDB {conf}% -{pen}"));
            }
        }

        if let Some(ms) = input.avg_latency_ms {
            let lat_pen = self.smooth_latency_penalty(ms, p.network_latency_max_penalty);
            total -= lat_pen;
            link_quality -= lat_pen;
            if lat_pen > 0 {
                deductions.push(format!("平均延迟 {ms}ms -{lat_pen}"));
            }
            if ms > 1500 {
                reasons.push(format!("平均响应延迟偏高 ({ms} ms)"));
            } else if ms > 900 {
                reasons.push(format!("平均响应延迟中等 ({ms} ms)"));
            }
            if let Some(j) = input.jitter_ms {
                let j_pen = self.smooth_jitter_penalty_with_max(j, p.jitter_max_penalty);
                total -= j_pen;
                link_quality -= j_pen;
                if j_pen > 0 {
                    deductions.push(format!("链路抖动 ±{j}ms -{j_pen}"));
                }
                if j > 120 {
                    reasons.push(format!("链路抖动较大 ({j} ms)"));
                }
            }
        }

        if input.same_cn_direct_exit {
            total -= 15;
            gate_waf -= 15;
            reasons.push("代理出口与本机直连同为中国大陆 IP（请检查当前是否为全局直连）".to_string());
            deductions.push("未分流出海 -15".to_string());
        }

        if !input.cf_trace_ok {
            total -= p.cf_trace_failed_penalty;
            link_quality -= p.cf_trace_failed_penalty;
            reasons.push("Cloudflare 边缘连通性探测失败".to_string());
            deductions.push(format!("Cloudflare 边缘失败 -{}", p.cf_trace_failed_penalty));
        }

        if input.total_endpoints > 0 && input.failed_endpoints > 0 {
            let pen = (input.failed_endpoints as i32 * 6).min(24);
            total -= pen;
            link_quality -= pen;
            reasons.push(format!(
                "{}/{} 个海外关键端点不可达",
                input.failed_endpoints, input.total_endpoints
            ));
            deductions.push(format!("{} 个端点不可达 -{pen}", input.failed_endpoints));
        }

        if reasons.is_empty() {
            reasons.push("当前样本未发现额外风险，未采集项不参与判定".to_string());
        }

        let score = total.clamp(0, 100) as u8;
        ScoreOutcome {
            score,
            label: Self::tier_label(score, "网络链路"),
            breakdown: ScoreBreakdown {
                ip_purity_score: ip_purity.clamp(0, 100) as u8,
                gate_waf_score: gate_waf.clamp(0, 100) as u8,
                link_quality_score: link_quality.clamp(0, 100) as u8,
                deductions,
            },
            reasons,
        }
    }

    pub fn score_service(&self, input: &ServiceScoreInput<'_>) -> ScoreOutcome {
        let p = self.effective_policy();
        let mut total: i32 = 100;
        let mut ip_purity: i32 = 100;
        let mut gate_waf: i32 = 100;
        let mut link_quality: i32 = 100;
        let mut reasons: Vec<String> = Vec::new();
        let mut deductions: Vec<String> = Vec::new();

        // 1. Live WAF / Geo-gate
        if input.any_geo_blocked {
            total -= p.geo_blocked_penalty;
            gate_waf -= p.geo_blocked_penalty;
            reasons.push("实测接口返回地区受限 (unsupported_country_region_territory)".to_string());
            deductions.push(format!("接口地区拒绝 -{}", p.geo_blocked_penalty));
        } else if input.cf_challenged {
            let cf_val = input.cf_mitigated_val.unwrap_or("challenge");
            total -= p.cf_waf_challenge_penalty;
            gate_waf -= p.cf_waf_challenge_penalty;
            reasons.push(format!(
                "实测网页端触发 Cloudflare WAF 拦截 (cf-mitigated: {cf_val})"
            ));
            deductions.push(format!("WAF 挑战 -{}", p.cf_waf_challenge_penalty));
        }

        // 2. Region policy
        if input.region_supported == Some(false) && !input.any_geo_blocked {
            total -= p.region_unsupported_penalty;
            gate_waf -= p.region_unsupported_penalty;
            reasons.push(format!(
                "出口地区 {} 不受该服务支持",
                input.exit_country_code.unwrap_or("未知")
            ));
            deductions.push(format!("受限地区 -{}", p.region_unsupported_penalty));
        } else if input.region_supported.is_none() {
            total -= p.region_unknown_penalty;
            gate_waf -= p.region_unknown_penalty;
            reasons.push("未能确认真实出口地区".to_string());
            deductions.push(format!("地区未知 -{}", p.region_unknown_penalty));
        }

        // 3. Static IP purity & threat intelligence
        if input.is_proxy_or_tor {
            total -= p.proxy_or_tor_penalty;
            ip_purity -= p.proxy_or_tor_penalty;
            reasons.push("出口 IP 被标记为公开代理 / VPN / Tor".to_string());
            deductions.push(format!("代理/VPN/Tor -{}", p.proxy_or_tor_penalty));
        } else if input.is_hosting {
            let pen = if input.service_id == "claude" {
                p.claude_hosting_penalty
            } else {
                p.default_hosting_penalty
            };
            total -= pen;
            ip_purity -= pen;
            reasons.push(format!(
                "机房/数据中心 IP（{}）",
                input.org_hint.unwrap_or("数据中心")
            ));
            deductions.push(format!("机房 IP -{pen}"));
        }

        if let Some(r) = input.proxycheck_risk {
            let pen = ((i32::from(r) * p.proxycheck_service_max_penalty) / 100)
                .min(p.proxycheck_service_max_penalty);
            total -= pen;
            ip_purity -= pen;
            if pen > 0 {
                deductions.push(format!("ProxyCheck Risk {r} -{pen}"));
            }
        }

        if input.dnsbl_hits > 0 {
            let pen = (input.dnsbl_hits as i32 * p.dnsbl_per_hit_penalty).min(p.dnsbl_max_penalty);
            total -= pen;
            ip_purity -= pen;
            reasons.push(format!(
                "命中 {}/{} 项 DNSBL 黑名单",
                input.dnsbl_hits, input.dnsbl_total
            ));
            deductions.push(format!("DNSBL 命中 -{pen}"));
        }

        if input.ipapi_abuser {
            total -= 18;
            ip_purity -= 18;
            reasons.push("ipapi.is 标记存在历史滥用记录".to_string());
            deductions.push("ipapi.is 滥用 -18".to_string());
        }

        if let Some(conf) = input.abuseipdb_confidence
            && conf >= 15
        {
            let pen = ((i32::from(conf) * 20) / 100).min(20);
            total -= pen;
            ip_purity -= pen;
            reasons.push(format!("AbuseIPDB 滥用置信度 {conf}%"));
            deductions.push(format!("AbuseIPDB {conf}% -{pen}"));
        }

        if input.timezone_mismatch {
            total -= p.timezone_mismatch_penalty;
            gate_waf -= p.timezone_mismatch_penalty;
            deductions.push(format!("时区不一致 -{}", p.timezone_mismatch_penalty));
        }

        // 4. Live link reachability & latency
        if input.unreachable_endpoints > 0 {
            let pen = (input.unreachable_endpoints as i32 * p.unreachable_endpoint_penalty)
                .min(p.unreachable_max_penalty);
            total -= pen;
            link_quality -= pen;
            reasons.push(format!("{} 个核心端点连接失败/超时", input.unreachable_endpoints));
            deductions.push(format!("{} 个端点超时 -{pen}", input.unreachable_endpoints));
        }

        if let Some(avg) = input.avg_reachable_latency_ms {
            let lat_pen = self.smooth_latency_penalty(avg, p.service_latency_max_penalty);
            total -= lat_pen;
            link_quality -= lat_pen;
            if lat_pen > 0 {
                deductions.push(format!("端点延迟 {avg}ms -{lat_pen}"));
            }
            if avg > 1800 {
                reasons.push(format!("端点平均延迟偏高 ({avg} ms)"));
            }
        }

        // 5. Upstream official Statuspage degradation
        if input.official_degraded {
            total -= p.official_degraded_penalty;
            gate_waf -= p.official_degraded_penalty;
            reasons.push(format!(
                "官方服务当前存在异常 ({})",
                input.official_desc.unwrap_or("degraded")
            ));
            deductions.push(format!("官方异常 -{}", p.official_degraded_penalty));
        }

        if reasons.is_empty() {
            reasons.push(
                "本次实测未见 WAF 挑战或额外风险信号，全端点可达（未采集项不参与判定）".to_string(),
            );
        }

        let score = total.clamp(0, 100) as u8;
        ScoreOutcome {
            score,
            label: Self::tier_label(score, input.service_name),
            breakdown: ScoreBreakdown {
                ip_purity_score: ip_purity.clamp(0, 100) as u8,
                gate_waf_score: gate_waf.clamp(0, 100) as u8,
                link_quality_score: link_quality.clamp(0, 100) as u8,
                deductions,
            },
            reasons,
        }
    }

    /// E08 performance-only stabilizer: smooths ONLY latency and jitter across consecutive
    /// evaluations on the exact same IP, path, epoch, scoring version, profile mode, and
    /// service address family. Any risk, abuse, blacklist, geo conflict, WAF, protection, or
    /// exit change takes effect immediately without smoothing. Also preserves prior confirmed
    /// risk hits as "上次命中，本次未能确认" when a same-context recheck fails.
    pub fn stabilize_same_ip_report(
        &self,
        prev: &AiReadinessReport,
        curr: &mut AiReadinessReport,
    ) {
        if prev.via_proxy != curr.via_proxy
            || prev.scoring_mode != curr.scoring_mode
            || prev.scoring_version != curr.scoring_version
            || curr.scoring_version.is_empty()
        {
            return;
        }

        let p = self.effective_policy();
        let alpha = self.policy.same_ip_ema_alpha.clamp(0.1, 1.0);
        let ema_u64 = |old_v: u64, new_v: u64| -> u64 {
            ((new_v as f64) * alpha + (old_v as f64) * (1.0 - alpha))
                .round()
                .max(0.0) as u64
        };

        // 1) Network-level prior-risk preservation & performance-only smoothing
        let prev_ip = prev.exit_geo.as_ref().map(|g| g.ip.as_str());
        let curr_ip = curr.exit_geo.as_ref().map(|g| g.ip.as_str());
        let same_net_family = prev_ip.zip(curr_ip).is_some_and(|(a, b)| {
            a == b
                && AddressFamily::from_ip_str(a) != AddressFamily::Unknown
                && AddressFamily::from_ip_str(a) == AddressFamily::from_ip_str(b)
        });
        let same_net_path = same_net_family
            && same_evidence_context(prev.exit_evidence.as_ref(), curr.exit_evidence.as_ref());

        if same_net_path {
            if let (Some(prev_ev), Some(curr_ev)) =
                (prev.exit_evidence.as_ref(), curr.exit_evidence.as_mut())
                && reconcile_prior_risk_unconfirmed(prev_ev, curr_ev)
            {
                prepend_prior_risk_reason(&mut curr.network_reasons);
                if let Some(sh) = curr.shadow_score.as_mut() {
                    sh.ip_purity_score = None;
                }
            }

            let prev_total_eps: usize = prev.services.iter().map(|s| s.endpoints.len()).sum();
            let curr_total_eps: usize = curr.services.iter().map(|s| s.endpoints.len()).sum();
            let prev_failed_eps: usize = prev
                .services
                .iter()
                .flat_map(|s| s.endpoints.iter())
                .filter(|e| !e.reachable)
                .count();
            let curr_failed_eps: usize = curr
                .services
                .iter()
                .flat_map(|s| s.endpoints.iter())
                .filter(|e| !e.reachable)
                .count();

            let same_net_risk = prev.dnsbl_hits == curr.dnsbl_hits
                && prev.tor_exit == curr.tor_exit
                && prev.proxycheck_risk == curr.proxycheck_risk
                && prev.ipapi_abuser == curr.ipapi_abuser
                && prev.abuseipdb_confidence == curr.abuseipdb_confidence
                && prev.cloudflare_colo.is_some() == curr.cloudflare_colo.is_some()
                && prev
                    .exit_geo
                    .as_ref()
                    .map(|g| (&g.country_code, g.is_hosting, g.is_proxy))
                    == curr
                        .exit_geo
                        .as_ref()
                        .map(|g| (&g.country_code, g.is_hosting, g.is_proxy))
                && same_cn_direct_exit(prev) == same_cn_direct_exit(curr)
                && prev
                    .network_breakdown
                    .as_ref()
                    .map(|b| (b.ip_purity_score, b.gate_waf_score))
                    == curr
                        .network_breakdown
                        .as_ref()
                        .map(|b| (b.ip_purity_score, b.gate_waf_score))
                && evidence_risk_fingerprint(prev.exit_evidence.as_ref())
                    == evidence_risk_fingerprint(curr.exit_evidence.as_ref())
                && prev_total_eps == curr_total_eps
                && prev_failed_eps == curr_failed_eps;

            if same_net_risk
                && let (Some(old_ms), Some(new_ms)) = (prev.avg_latency_ms, curr.avg_latency_ms)
            {
                let raw_lat_pen =
                    self.smooth_latency_penalty(new_ms, p.network_latency_max_penalty);
                let smoothed_ms = ema_u64(old_ms, new_ms);
                let smoothed_lat_pen =
                    self.smooth_latency_penalty(smoothed_ms, p.network_latency_max_penalty);
                curr.avg_latency_ms = Some(smoothed_ms);

                let (jitter_smoothed, raw_jit_pen, smoothed_jit_pen) =
                    if let (Some(old_j), Some(new_j)) = (prev.jitter_ms, curr.jitter_ms) {
                        let raw_j = self.smooth_jitter_penalty_with_max(new_j, p.jitter_max_penalty);
                        let smoothed_j = ema_u64(old_j, new_j);
                        let sm_j =
                            self.smooth_jitter_penalty_with_max(smoothed_j, p.jitter_max_penalty);
                        curr.jitter_ms = Some(smoothed_j);
                        (true, raw_j, sm_j)
                    } else {
                        (false, 0, 0)
                    };

                let perf_delta = (raw_lat_pen + raw_jit_pen) - (smoothed_lat_pen + smoothed_jit_pen);
                if let Some(b) = curr.network_breakdown.as_mut() {
                    let new_link = (i32::from(b.link_quality_score) + perf_delta).clamp(0, 100);
                    b.link_quality_score = new_link as u8;
                    b.deductions.retain(|d| {
                        !d.starts_with("平均延迟 ")
                            && (!jitter_smoothed || !d.starts_with("链路抖动 "))
                    });
                    if smoothed_lat_pen > 0 {
                        b.deductions
                            .push(format!("平均延迟 {smoothed_ms}ms -{smoothed_lat_pen}"));
                    }
                    if jitter_smoothed
                        && smoothed_jit_pen > 0
                        && let Some(sj) = curr.jitter_ms
                    {
                        b.deductions
                            .push(format!("链路抖动 ±{sj}ms -{smoothed_jit_pen}"));
                    }
                    curr.network_score = if curr.network_score == 0 && perf_delta > 0 {
                        (i32::from(b.ip_purity_score) + i32::from(b.gate_waf_score) + new_link - 200)
                            .clamp(0, 100) as u8
                    } else {
                        (i32::from(curr.network_score) + perf_delta).clamp(0, 100) as u8
                    };
                } else {
                    curr.network_score =
                        (i32::from(curr.network_score) + perf_delta).clamp(0, 100) as u8;
                }
                curr.network_label = Self::tier_label(curr.network_score, "网络链路");

                if let Some(sh) = curr.shadow_score.as_mut() {
                    update_shadow_category(
                        sh,
                        "link_latency",
                        smoothed_lat_pen,
                        p.network_latency_max_penalty,
                        "endpoint_latency",
                    );
                    if jitter_smoothed {
                        update_shadow_category(
                            sh,
                            "link_jitter",
                            smoothed_jit_pen,
                            p.jitter_max_penalty,
                            "cf_trace_jitter",
                        );
                    }
                    recompute_shadow_totals(sh, curr.network_score);
                }
            }
        }

        // 2) Per-service prior-risk preservation & performance-only smoothing
        let mut any_service_updated = false;
        let mut any_service_reason_updated = false;
        for svc in &mut curr.services {
            let Some(p_svc) = prev.services.iter().find(|s| s.id == svc.id) else {
                continue;
            };
            let Some(curr_exit) = svc.measured_exit() else {
                continue;
            };
            let curr_family = AddressFamily::from_ip_str(curr_exit);
            let same_svc_path = curr_family != AddressFamily::Unknown
                && p_svc.measured_exit() == Some(curr_exit)
                && p_svc
                    .exit_trace
                    .as_ref()
                    .map(|t| (&t.host, t.address_family))
                    == svc
                        .exit_trace
                        .as_ref()
                        .map(|t| (&t.host, t.address_family))
                && same_evidence_context(p_svc.exit_evidence.as_ref(), svc.exit_evidence.as_ref());
            if !same_svc_path {
                continue;
            }

            if let (Some(prev_ev), Some(curr_ev)) =
                (p_svc.exit_evidence.as_ref(), svc.exit_evidence.as_mut())
                && reconcile_prior_risk_unconfirmed(prev_ev, curr_ev)
            {
                prepend_prior_risk_reason(&mut svc.score_reasons);
                any_service_reason_updated = true;
                if let Some(sh) = svc.shadow_score.as_mut() {
                    sh.ip_purity_score = None;
                }
                if svc.status == CheckStatus::Ok {
                    svc.status = CheckStatus::Warning;
                }
            }

            let p_reach = p_svc.endpoints.iter().filter(|e| e.reachable).count();
            let c_reach = svc.endpoints.iter().filter(|e| e.reachable).count();
            let p_geo_blocked = p_svc.endpoints.iter().any(|e| e.geo_blocked);
            let c_geo_blocked = svc.endpoints.iter().any(|e| e.geo_blocked);
            let same_security = p_svc.cf_challenged == svc.cf_challenged
                && p_geo_blocked == c_geo_blocked
                && p_svc.region_supported == svc.region_supported
                && p_svc.exit_country_code == svc.exit_country_code
                && p_svc.ip_type == svc.ip_type
                && p_svc.dnsbl_hits == svc.dnsbl_hits
                && p_svc.tor_exit == svc.tor_exit
                && p_svc.risk_source_score == svc.risk_source_score
                && p_svc.official_indicator == svc.official_indicator
                && p_svc
                    .breakdown
                    .as_ref()
                    .map(|b| (b.ip_purity_score, b.gate_waf_score))
                    == svc
                        .breakdown
                        .as_ref()
                        .map(|b| (b.ip_purity_score, b.gate_waf_score))
                && evidence_risk_fingerprint(p_svc.exit_evidence.as_ref())
                    == evidence_risk_fingerprint(svc.exit_evidence.as_ref())
                && p_reach == c_reach
                && p_svc.endpoints.len() == svc.endpoints.len();

            if same_security
                && let (Some(old_ms), Some(new_ms)) = (
                    p_svc
                        .smoothed_latency_ms
                        .or_else(|| avg_reachable_latency_ms(&p_svc.endpoints)),
                    avg_reachable_latency_ms(&svc.endpoints),
                )
            {
                let raw_lat_pen =
                    self.smooth_latency_penalty(new_ms, p.service_latency_max_penalty);
                let smoothed_ms = ema_u64(old_ms, new_ms);
                let smoothed_lat_pen =
                    self.smooth_latency_penalty(smoothed_ms, p.service_latency_max_penalty);
                let perf_delta = raw_lat_pen - smoothed_lat_pen;
                svc.smoothed_latency_ms = Some(smoothed_ms);

                if let Some(b) = svc.breakdown.as_mut() {
                    let new_link = (i32::from(b.link_quality_score) + perf_delta).clamp(0, 100);
                    b.link_quality_score = new_link as u8;
                    b.deductions.retain(|d| !d.starts_with("端点延迟 "));
                    if smoothed_lat_pen > 0 {
                        b.deductions
                            .push(format!("端点延迟 {smoothed_ms}ms -{smoothed_lat_pen}"));
                    }
                    svc.score = if svc.score == 0 && perf_delta > 0 {
                        (i32::from(b.ip_purity_score) + i32::from(b.gate_waf_score) + new_link - 200)
                            .clamp(0, 100) as u8
                    } else {
                        (i32::from(svc.score) + perf_delta).clamp(0, 100) as u8
                    };
                } else {
                    svc.score = (i32::from(svc.score) + perf_delta).clamp(0, 100) as u8;
                }
                svc.score_label = Self::tier_label(svc.score, &svc.name);
                let any_ok = c_reach > 0;
                let all_ok = svc.endpoints.iter().all(|e| e.reachable);
                let official_degraded = svc
                    .official_indicator
                    .as_deref()
                    .is_some_and(|i| i != "none" && i != "unknown");
                let prior_unconfirmed = svc
                    .exit_evidence
                    .as_ref()
                    .is_some_and(|e| e.verdict.reputation.prior_risk_unconfirmed);
                let mut next_status = Self::service_status(
                    svc.region_supported,
                    c_geo_blocked,
                    any_ok,
                    all_ok,
                    svc.cf_challenged,
                    official_degraded,
                    svc.score,
                );
                if prior_unconfirmed && next_status == CheckStatus::Ok {
                    next_status = CheckStatus::Warning;
                }
                svc.status = next_status;

                if let Some(sh) = svc.shadow_score.as_mut() {
                    update_shadow_category(
                        sh,
                        "link_latency",
                        smoothed_lat_pen,
                        p.service_latency_max_penalty,
                        "service_endpoints",
                    );
                    recompute_shadow_totals(sh, svc.score);
                }
                any_service_updated = true;
            }
        }

        if any_service_updated {
            if let Some(s) = curr.services.iter().find(|s| s.id == "claude") {
                curr.claude_score = s.score;
            }
            if let Some(s) = curr.services.iter().find(|s| s.id == "openai") {
                curr.gpt_score = s.score;
            }
            if let Some(s) = curr.services.iter().find(|s| s.id == "gemini") {
                curr.gemini_score = s.score;
            }
            if let Some(s) = curr.services.iter().find(|s| s.id == "antigravity") {
                curr.antigravity_score = s.score;
            }
            curr.risk_score = Self::overall_risk_score(
                curr.claude_score,
                curr.gpt_score,
                curr.gemini_score,
                curr.antigravity_score,
            );
            curr.risk_label = Self::tier_label(curr.risk_score, "核心 AI 环境");
        }
        if any_service_reason_updated {
            curr.risk_reasons = curr
                .services
                .iter()
                .filter_map(|s| s.score_reasons.first().map(|r| format!("{}: {r}", s.name)))
                .collect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoring_policy_serializes_and_deserializes_cleanly() {
        let policy = ScoringPolicy::builtin_v3();
        assert!(validate_scoring_policy(&policy).is_ok());
        let json = serde_json::to_string(&policy).expect("serialize policy");
        let parsed: ScoringPolicy = serde_json::from_str(&json).expect("deserialize policy");
        assert_eq!(parsed.version, SCORING_ENGINE_VERSION);
        assert_eq!(parsed.claude_hosting_penalty, 20);
        assert_eq!(parsed.cf_waf_challenge_penalty, 18);
        assert_eq!(parsed.services.len(), 4);

        // Reject unsafe non-HTTPS custom endpoints
        let mut bad = policy.clone();
        bad.services[0].endpoints[0].url = "http://insecure.example.com".into();
        assert!(validate_scoring_policy(&bad).is_err());
    }

    #[test]
    fn scenario_weight_modes_differentiate_risk_vs_latency() {
        let input = ServiceScoreInput {
            service_id: "claude",
            service_name: "Claude",
            any_geo_blocked: false,
            cf_challenged: true,
            cf_mitigated_val: Some("challenge"),
            region_supported: Some(true),
            exit_country_code: Some("SG"),
            is_proxy_or_tor: false,
            is_hosting: true,
            org_hint: Some("Vultr"),
            proxycheck_risk: Some(33),
            dnsbl_hits: 0,
            dnsbl_total: 13,
            ipapi_abuser: false,
            abuseipdb_confidence: None,
            timezone_mismatch: false,
            unreachable_endpoints: 0,
            avg_reachable_latency_ms: Some(1500),
            official_degraded: false,
            official_desc: None,
        };
        let risk_engine =
            ScoringEngine::with_policy_and_mode(ScoringPolicy::default(), ScoringProfileMode::AiRiskFirst);
        let dev_engine = ScoringEngine::with_policy_and_mode(
            ScoringPolicy::default(),
            ScoringProfileMode::LowLatencyDev,
        );
        let risk_out = risk_engine.score_service(&input);
        let dev_out = dev_engine.score_service(&input);
        assert!(
            risk_out.breakdown.ip_purity_score < dev_out.breakdown.ip_purity_score,
            "AiRiskFirst should penalize hosting/risk more strictly than LowLatencyDev"
        );
        assert!(
            dev_out.breakdown.link_quality_score < risk_out.breakdown.link_quality_score,
            "LowLatencyDev should penalize 1500ms latency more strictly than AiRiskFirst"
        );
    }

    #[test]
    fn network_dimensions_do_not_trade_reputation_for_latency() {
        let engine = ScoringEngine::default();
        let mut input = NetworkScoreInput {
            via_proxy: false,
            proxycheck_risk: None,
            proxycheck_type: None,
            proxycheck_subnet_devices: 0,
            geo_is_proxy: false,
            geo_is_hosting: true,
            geo_org_hint: None,
            dnsbl_hits: 0,
            tor_exit: false,
            ipapi_abuser: false,
            abuseipdb_confidence: None,
            avg_latency_ms: Some(100),
            jitter_ms: Some(0),
            same_cn_direct_exit: false,
            cf_trace_ok: true,
            failed_endpoints: 0,
            total_endpoints: 1,
        };
        let direct = engine.score_network(&input).breakdown;
        assert_eq!(direct.link_quality_score, 100);
        assert_eq!(direct.ip_purity_score, 86);
        assert!(direct.gate_waf_score < 100);
        input.via_proxy = true;
        input.avg_latency_ms = Some(3000);
        let slow = engine.score_network(&input).breakdown;
        assert_eq!(slow.ip_purity_score, direct.ip_purity_score);
        assert!(slow.link_quality_score < direct.link_quality_score);
    }

    #[test]
    fn smooth_curves_and_breakdown_separation() {
        let engine = ScoringEngine::default();
        assert_eq!(engine.smooth_latency_penalty(250, 12), 0);
        assert_eq!(engine.smooth_latency_penalty(400, 12), 0);
        let p_1790 = engine.smooth_latency_penalty(1790, 12);
        let p_1810 = engine.smooth_latency_penalty(1810, 12);
        assert!((p_1810 - p_1790).abs() <= 1);
        assert_eq!(engine.smooth_latency_penalty(2600, 12), 12);

        let res = engine.score_service(&ServiceScoreInput {
            service_id: "claude",
            service_name: "Claude",
            any_geo_blocked: false,
            cf_challenged: true,
            cf_mitigated_val: Some("challenge"),
            region_supported: Some(true),
            exit_country_code: Some("SG"),
            is_proxy_or_tor: false,
            is_hosting: true,
            org_hint: Some("Vultr"),
            proxycheck_risk: Some(33),
            dnsbl_hits: 0,
            dnsbl_total: 13,
            ipapi_abuser: false,
            abuseipdb_confidence: None,
            timezone_mismatch: false,
            unreachable_endpoints: 0,
            avg_reachable_latency_ms: Some(350),
            official_degraded: false,
            official_desc: None,
        });
        assert_eq!(res.breakdown.link_quality_score, 100);
        assert_eq!(res.breakdown.gate_waf_score, 82);
        assert_eq!(res.breakdown.ip_purity_score, 73);
        assert_eq!(res.score, 55);
    }

    #[test]
    fn enforces_i27_jitter_mode_scaling_and_policy_validation() {
        let risk = ScoringEngine::with_policy_and_mode(
            ScoringPolicy::default(),
            ScoringProfileMode::AiRiskFirst,
        );
        let dev = ScoringEngine::with_policy_and_mode(
            ScoringPolicy::default(),
            ScoringProfileMode::LowLatencyDev,
        );
        assert!(dev.smooth_jitter_penalty(200) > risk.smooth_jitter_penalty(200));

        let bad = ScoringPolicy {
            cf_waf_challenge_penalty: -10,
            ..Default::default()
        };
        assert!(validate_scoring_policy(&bad).is_err());
    }

    #[test]
    fn e07_deduplicate_penalties_is_order_and_duplicate_independent_and_capped() {
        let base = vec![
            PenaltyFact {
                category: "abuse_reputation",
                source: "dnsbl".into(),
                penalty: 24,
                cap: 36,
            },
            PenaltyFact {
                category: "abuse_reputation",
                source: "ipapi.is".into(),
                penalty: 20,
                cap: 36,
            },
            PenaltyFact {
                category: "abuse_reputation",
                source: "abuseipdb".into(),
                penalty: 16,
                cap: 36,
            },
            PenaltyFact {
                category: "hosting",
                source: "local_hosting_heuristic".into(),
                penalty: 20,
                cap: 20,
            },
            PenaltyFact {
                category: "hosting",
                source: "ipapi.is".into(),
                penalty: 20,
                cap: 20,
            },
        ];
        let mut reversed = base.clone();
        reversed.reverse();
        let mut duplicated = base.clone();
        duplicated.extend(base.clone());
        duplicated.push(PenaltyFact {
            category: "hosting",
            source: "absent_timeout".into(),
            penalty: 0,
            cap: 20,
        });

        let a = deduplicate_category_penalties(&base);
        let b = deduplicate_category_penalties(&reversed);
        let c = deduplicate_category_penalties(&duplicated);
        assert_eq!(a, b);
        assert_eq!(a, c);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].category, "abuse_reputation");
        assert_eq!(a[0].applied_penalty, 24);
        assert_eq!(a[0].sources, vec!["abuseipdb", "dnsbl", "ipapi.is"]);
        assert_eq!(a[1].category, "hosting");
        assert_eq!(a[1].applied_penalty, 20);
        assert_eq!(a[1].sources, vec!["ipapi.is", "local_hosting_heuristic"]);
    }

    #[test]
    fn e07_shadow_scoring_reuses_merged_evidence_avoids_double_count_and_composite_stacking() {
        use crate::evidence::{
            DnsblSignal, EvidenceMergeInput, IpApiIsSignal, ProxyCheckSignal, SourceObservation,
            TraceSignal, merge_exit_evidence,
        };
        use core_model::{IpGeoSummary, ObservationTarget};

        let geo = IpGeoSummary {
            ip: "149.28.155.247".into(),
            country: Some("Singapore".into()),
            country_code: Some("SG".into()),
            region: None,
            city: Some("Singapore".into()),
            asn: Some("AS20473".into()),
            org: Some("Vultr Holdings, LLC".into()),
            timezone: Some("Asia/Singapore".into()),
            is_hosting: Some(true),
            is_proxy: Some(false),
            source: "ipwho.is".into(),
        };
        let evidence = merge_exit_evidence(&EvidenceMergeInput {
            target: ObservationTarget {
                kind: ObservationTargetKind::ServiceHost,
                service_id: Some("claude".into()),
                host: Some("claude.ai".into()),
                ip: Some("149.28.155.247".into()),
                address_family: AddressFamily::Ipv4,
                probe_method: "service_cf_trace".into(),
                route_generation: Some(1),
                auth_generation: Some(1),
                proves_live_exit: true,
            },
            observed_at: "2026-12-23T10:00:00Z".into(),
            geo: Some(SourceObservation::value("ipwho.is", geo)),
            trace: Some(SourceObservation::value(
                "cf_trace:claude.ai",
                TraceSignal {
                    country_code: Some("SG".into()),
                    colo: Some("SIN".into()),
                },
            )),
            ptr: Some(SourceObservation::value(
                "doh_ptr",
                "149-28-155-247.vultrusercontent.com".into(),
            )),
            dnsbl: Some(SourceObservation::value(
                "dnsbl",
                DnsblSignal {
                    queried: 13,
                    answered: 13,
                    hits: 2,
                    tor_zone_answered: true,
                    tor_zone_hit: false,
                },
            )),
            proxycheck: Some(SourceObservation::value(
                "proxycheck.io",
                ProxyCheckSignal {
                    risk_score: Some(66),
                    ip_type: Some("Hosting".into()),
                    is_proxy: Some(false),
                    subnet_devices: Some(8),
                    organisation: Some("Vultr".into()),
                },
            )),
            ipapi_is: Some(SourceObservation::value(
                "ipapi.is",
                IpApiIsSignal {
                    is_datacenter: Some(true),
                    is_vpn: Some(false),
                    is_proxy: Some(false),
                    is_tor: Some(false),
                    is_abuser: Some(true),
                    asn_type: Some("hosting".into()),
                },
            )),
            abuseipdb: Some(SourceObservation::value("abuseipdb", 80)),
            rdap: None,
            rpki: None,
            extra_hosting_keyword_matched: true,
            service_endpoints: None,
        });

        let svc_input = ServiceScoreInput {
            service_id: "claude",
            service_name: "Claude",
            any_geo_blocked: false,
            cf_challenged: false,
            cf_mitigated_val: None,
            region_supported: Some(true),
            exit_country_code: Some("SG"),
            is_proxy_or_tor: false,
            is_hosting: true,
            org_hint: Some("Vultr"),
            proxycheck_risk: Some(66),
            dnsbl_hits: 2,
            dnsbl_total: 13,
            ipapi_abuser: true,
            abuseipdb_confidence: Some(80),
            timezone_mismatch: false,
            unreachable_endpoints: 0,
            avg_reachable_latency_ms: Some(120),
            official_degraded: false,
            official_desc: None,
        };

        for mode in [
            ScoringProfileMode::Balanced,
            ScoringProfileMode::AiRiskFirst,
            ScoringProfileMode::LowLatencyDev,
        ] {
            let engine = ScoringEngine::with_policy_and_mode(ScoringPolicy::builtin_v3(), mode);
            let legacy = engine.score_service(&svc_input);
            let shadow = engine.score_service_shadow(&svc_input, Some(&evidence), legacy.score);
            assert_eq!(shadow.algorithm_version, SHADOW_SCORING_VERSION);
            assert_eq!(shadow.policy_version, SCORING_ENGINE_VERSION);
            assert_eq!(shadow.scoring_mode, mode);
            assert_eq!(shadow.legacy_score, legacy.score);
            assert_eq!(
                shadow.delta,
                i16::from(shadow.shadow_score) - i16::from(legacy.score)
            );
            // Shadow must NOT double-count ASN/org/PTR/ipapi/proxycheck hosting or stack composite risk
            let hosting = shadow
                .categories
                .iter()
                .find(|c| c.category == "hosting")
                .expect("hosting category");
            assert_eq!(
                hosting.applied_penalty,
                engine.effective_policy().claude_hosting_penalty as u8
            );
            assert_eq!(
                hosting.sources,
                vec!["ipapi.is", "local_hosting_heuristic", "proxycheck.io"]
            );
            let abuse = shadow
                .categories
                .iter()
                .find(|c| c.category == "abuse_reputation")
                .expect("abuse category");
            assert_eq!(abuse.sources, vec!["abuseipdb", "dnsbl", "ipapi.is"]);
            assert!(abuse.applied_penalty <= abuse.cap);
            assert!(
                shadow
                    .display_only_signals
                    .iter()
                    .any(|s| s.contains("66/100")),
                "composite risk score must be preserved as display-only"
            );
            // Shadow avoids stacking composite risk + 3 abuse penalties, so shadow_score > legacy.score
            assert!(shadow.shadow_score > legacy.score);
            // Low latency (120ms) gives 0 link penalty and never offsets hosting/abuse risk
            assert_eq!(shadow.link_quality_score, Some(100));
            assert!(shadow.ip_purity_score.unwrap() < 100);
        }

        // Timeout / missing evidence produces zero fabricated hits and hides ip_purity_score
        let missing_ev = merge_exit_evidence(&EvidenceMergeInput {
            target: ObservationTarget {
                kind: ObservationTargetKind::ServiceHost,
                service_id: Some("claude".into()),
                host: Some("claude.ai".into()),
                ip: Some("198.51.100.42".into()),
                address_family: AddressFamily::Ipv4,
                probe_method: "service_cf_trace".into(),
                route_generation: Some(1),
                auth_generation: Some(1),
                proves_live_exit: true,
            },
            observed_at: "2026-12-23T10:00:00Z".into(),
            geo: Some(SourceObservation::status(
                "ipwho.is",
                SourceOutcome::Timeout,
                Some("timeout".into()),
            )),
            trace: Some(SourceObservation::value(
                "cf_trace:claude.ai",
                TraceSignal {
                    country_code: Some("US".into()),
                    colo: Some("SFO".into()),
                },
            )),
            ptr: Some(SourceObservation::status(
                "doh_ptr",
                SourceOutcome::Timeout,
                Some("timeout".into()),
            )),
            dnsbl: Some(SourceObservation::status(
                "dnsbl",
                SourceOutcome::Timeout,
                Some("timeout".into()),
            )),
            proxycheck: Some(SourceObservation::status(
                "proxycheck.io",
                SourceOutcome::RateLimited,
                Some("rate_limited".into()),
            )),
            ipapi_is: Some(SourceObservation::status(
                "ipapi.is",
                SourceOutcome::Disabled,
                Some("missing_key".into()),
            )),
            abuseipdb: Some(SourceObservation::status(
                "abuseipdb",
                SourceOutcome::Disabled,
                Some("missing_key".into()),
            )),
            rdap: None,
            rpki: None,
            extra_hosting_keyword_matched: false,
            service_endpoints: None,
        });
        let clean_input = ServiceScoreInput {
            is_hosting: false,
            proxycheck_risk: None,
            dnsbl_hits: 0,
            dnsbl_total: 0,
            ipapi_abuser: false,
            abuseipdb_confidence: None,
            ..svc_input
        };
        let engine = ScoringEngine::default();
        let shadow_missing = engine.score_service_shadow(&clean_input, Some(&missing_ev), 100);
        assert!(shadow_missing.categories.is_empty());
        assert_eq!(shadow_missing.ip_purity_score, None);
        assert_eq!(shadow_missing.shadow_score, 100);
    }

    #[test]
    fn e08_prior_risk_unconfirmed_and_context_isolation_in_stabilizer() {
        use crate::evidence::{
            DnsblSignal, EvidenceMergeInput, SourceObservation, TraceSignal, merge_exit_evidence,
        };
        use core_model::{AiServiceReadiness, EnvConsistencyCheck, IpGeoSummary, ObservationTarget, ServiceExitTrace};

        let engine = ScoringEngine::default();
        let make_ev = |ip: &str,
                       route: u64,
                       auth: u64,
                       dnsbl_obs: SourceObservation<DnsblSignal>,
                       loc_conflict: bool| {
            let mut ev = merge_exit_evidence(&EvidenceMergeInput {
                target: ObservationTarget {
                    kind: ObservationTargetKind::ServiceHost,
                    service_id: Some("claude".into()),
                    host: Some("claude.ai".into()),
                    ip: Some(ip.into()),
                    address_family: AddressFamily::from_ip_str(ip),
                    probe_method: "service_cf_trace".into(),
                    route_generation: Some(route),
                    auth_generation: Some(auth),
                    proves_live_exit: true,
                },
                observed_at: "2026-12-23T10:00:00Z".into(),
                geo: None,
                trace: Some(SourceObservation::value(
                    "cf_trace:claude.ai",
                    TraceSignal {
                        country_code: Some("US".into()),
                        colo: Some("SFO".into()),
                    },
                )),
                ptr: None,
                dnsbl: Some(dnsbl_obs),
                proxycheck: None,
                ipapi_is: None,
                abuseipdb: None,
                rdap: None,
                rpki: None,
                extra_hosting_keyword_matched: false,
                service_endpoints: None,
            });
            ev.verdict.location.observed_location_conflict = loc_conflict;
            ev
        };

        let make_report = |ip: &str,
                           route: u64,
                           auth: u64,
                           version: &str,
                           latency_ms: u64,
                           dnsbl_obs: SourceObservation<DnsblSignal>,
                           loc_conflict: bool| {
            let ev = make_ev(ip, route, auth, dnsbl_obs.clone(), loc_conflict);
            let net_ev = {
                let mut e = ev.clone();
                e.target.kind = ObservationTargetKind::DefaultProbe;
                e.target.service_id = None;
                e.target.host = Some("www.cloudflare.com".into());
                e.target.probe_method = "ai_eval_default_proxy".into();
                e
            };
            let dnsbl_hits = ev.verdict.reputation.dnsbl_hits.unwrap_or(0);
            let svc_lat_pen = engine.smooth_latency_penalty(latency_ms, 12);
            let svc_score = (100 - (dnsbl_hits as i32 * 12) - svc_lat_pen).clamp(0, 100) as u8;
            let net_score = (100 - (dnsbl_hits as i32 * 12) - svc_lat_pen).clamp(0, 100) as u8;
            AiReadinessReport {
                via_proxy: true,
                scoring_version: version.into(),
                scoring_mode: ScoringProfileMode::Balanced,
                network_breakdown: Some(ScoreBreakdown {
                    ip_purity_score: (100 - dnsbl_hits as i32 * 12).clamp(0, 100) as u8,
                    gate_waf_score: 100,
                    link_quality_score: (100 - svc_lat_pen).clamp(0, 100) as u8,
                    deductions: vec![],
                }),
                exit_geo: Some(IpGeoSummary {
                    ip: ip.into(),
                    country: Some("United States".into()),
                    country_code: Some("US".into()),
                    region: None,
                    city: None,
                    asn: None,
                    org: None,
                    timezone: None,
                    is_hosting: None,
                    is_proxy: None,
                    source: "ipwho.is".into(),
                }),
                direct_exit: None,
                cloudflare_colo: Some("SFO".into()),
                avg_latency_ms: Some(latency_ms),
                jitter_ms: Some(40),
                dnsbl_hits,
                dnsbl_total: ev.verdict.reputation.dnsbl_answered.unwrap_or(0),
                tor_exit: false,
                proxycheck_risk: None,
                proxycheck_type: None,
                subnet_devices: None,
                ptr_hostname: None,
                ipapi_abuser: None,
                abuseipdb_confidence: None,
                evidence_items: vec![],
                action_hints: vec![],
                network_score: net_score,
                network_label: ScoringEngine::tier_label(net_score, "网络链路"),
                network_reasons: vec!["当前样本未发现额外风险，未采集项不参与判定".into()],
                claude_score: svc_score,
                gpt_score: 90,
                gemini_score: 90,
                antigravity_score: 90,
                risk_score: ScoringEngine::overall_risk_score(svc_score, 90, 90, 90),
                risk_label: ScoringEngine::tier_label(
                    ScoringEngine::overall_risk_score(svc_score, 90, 90, 90),
                    "核心 AI 环境",
                ),
                risk_reasons: vec![],
                services: vec![AiServiceReadiness {
                    id: "claude".into(),
                    name: "Claude".into(),
                    score: svc_score,
                    score_label: ScoringEngine::tier_label(svc_score, "Claude"),
                    exit_trace: Some(ServiceExitTrace {
                        host: "claude.ai".into(),
                        checked_at: "2026-12-23T10:00:00Z".into(),
                        country_code: Some("US".into()),
                        address_family: Some(AddressFamily::from_ip_str(ip)),
                        error: None,
                    }),
                    exit_ip: Some(ip.into()),
                    exit_country_code: Some("US".into()),
                    exit_colo: Some("SFO".into()),
                    ip_type: "类型未知".into(),
                    risk_source_score: None,
                    subnet_devices: None,
                    cf_challenged: false,
                    dnsbl_hits,
                    dnsbl_total: ev.verdict.reputation.dnsbl_answered.unwrap_or(0),
                    tor_exit: false,
                    ptr_hostname: None,
                    evidence_items: vec![],
                    score_reasons: vec!["本次实测未见 WAF 挑战或额外风险信号，全端点可达（未采集项不参与判定）".into()],
                    breakdown: Some(ScoreBreakdown {
                        ip_purity_score: (100 - dnsbl_hits as i32 * 12).clamp(0, 100) as u8,
                        gate_waf_score: 100,
                        link_quality_score: (100 - svc_lat_pen).clamp(0, 100) as u8,
                        deductions: vec![],
                    }),
                    region_supported: Some(true),
                    region_note: String::new(),
                    status: ScoringEngine::service_status(Some(true), false, true, true, false, false, svc_score),
                    official_status: None,
                    official_indicator: None,
                    endpoints: vec![AiEndpointProbe {
                        name: "Claude Web".into(),
                        host: "claude.ai".into(),
                        reachable: true,
                        status_code: Some(200),
                        latency_ms: Some(latency_ms),
                        timing: None,
                        cf_mitigated: None,
                        geo_blocked: false,
                        error: None,
                    }],
                    exit_evidence: Some(ev),
                    shadow_score: Some(ShadowScoreComparison {
                        algorithm_version: SHADOW_SCORING_VERSION.into(),
                        policy_version: version.into(),
                        scoring_mode: ScoringProfileMode::Balanced,
                        legacy_score: svc_score,
                        shadow_score: svc_score,
                        delta: 0,
                        ip_purity_score: Some(100),
                        gate_waf_score: 100,
                        link_quality_score: Some((100 - svc_lat_pen).clamp(0, 100) as u8),
                        categories: vec![],
                        display_only_signals: vec![],
                    }),
                    smoothed_latency_ms: None,
                }],
                env_consistency: EnvConsistencyCheck {
                    local_timezone: None,
                    exit_timezone: None,
                    timezone_match: None,
                    local_locale: None,
                    exit_country_code: Some("US".into()),
                    notes: vec![],
                },
                exit_evidence: Some(net_ev),
                direct_evidence: None,
                dual_stack_exit: None,
                shadow_score: None,
                generated_at: "2026-12-23T10:00:00Z".into(),
            }
        };

        let hit_dnsbl = SourceObservation::value(
            "dnsbl",
            DnsblSignal {
                queried: 13,
                answered: 13,
                hits: 2,
                tor_zone_answered: true,
                tor_zone_hit: false,
            },
        );
        let timeout_dnsbl = SourceObservation::status("dnsbl", SourceOutcome::Timeout, Some("timeout".into()));
        let clean_dnsbl = SourceObservation::value(
            "dnsbl",
            DnsblSignal {
                queried: 13,
                answered: 13,
                hits: 0,
                tor_zone_answered: true,
                tor_zone_hit: false,
            },
        );

        let prev_hit = make_report("198.51.100.10", 5, 2, "v3.1", 400, hit_dnsbl, false);

        // 1) Same IP/path/epoch/version + recheck timeout -> "上次命中，本次未能确认" (never clears to Ok)
        let mut failed_recheck = make_report("198.51.100.10", 5, 2, "v3.1", 400, timeout_dnsbl.clone(), false);
        engine.stabilize_same_ip_report(&prev_hit, &mut failed_recheck);
        let rep = &failed_recheck.services[0].exit_evidence.as_ref().unwrap().verdict.reputation;
        assert!(rep.prior_risk_unconfirmed);
        assert_eq!(rep.prior_risk_sources, vec!["dnsbl"]);
        assert_eq!(rep.has_risk_signal, None);
        assert_eq!(failed_recheck.services[0].status, CheckStatus::Warning);
        assert!(failed_recheck.services[0].score_reasons[0].contains(PRIOR_RISK_UNCONFIRMED_MSG));
        assert_eq!(failed_recheck.services[0].shadow_score.as_ref().unwrap().ip_purity_score, None);
        assert!(failed_recheck.exit_evidence.as_ref().unwrap().verdict.reputation.prior_risk_unconfirmed);

        // 2) Second consecutive timeout on same context still keeps prior_risk_unconfirmed
        let mut second_timeout = make_report("198.51.100.10", 5, 2, "v3.1", 400, timeout_dnsbl.clone(), false);
        engine.stabilize_same_ip_report(&failed_recheck, &mut second_timeout);
        assert!(second_timeout.services[0].exit_evidence.as_ref().unwrap().verdict.reputation.prior_risk_unconfirmed);

        // 3) Explicit clean recheck clears prior_risk_unconfirmed
        let mut confirmed_clean = make_report("198.51.100.10", 5, 2, "v3.1", 400, clean_dnsbl.clone(), false);
        engine.stabilize_same_ip_report(&failed_recheck, &mut confirmed_clean);
        assert!(!confirmed_clean.services[0].exit_evidence.as_ref().unwrap().verdict.reputation.prior_risk_unconfirmed);
        assert_eq!(confirmed_clean.services[0].status, CheckStatus::Ok);

        // 4) Different route/auth/version/family NEVER carries over prior risk or smooths latency
        for (ip, route, auth, ver) in [
            ("198.51.100.10", 6, 2, "v3.1"),
            ("198.51.100.10", 5, 3, "v3.1"),
            ("198.51.100.10", 5, 2, "v3.0"),
            ("2001:db8::10", 5, 2, "v3.1"),
        ] {
            let mut cross = make_report(ip, route, auth, ver, 2200, timeout_dnsbl.clone(), false);
            let raw_score = cross.services[0].score;
            engine.stabilize_same_ip_report(&prev_hit, &mut cross);
            assert!(!cross.services[0].exit_evidence.as_ref().unwrap().verdict.reputation.prior_risk_unconfirmed);
            assert_eq!(cross.services[0].score, raw_score);
        }

        // 5) Geo conflict emerging on same IP immediately disables smoothing
        let prev_clean = make_report("198.51.100.10", 5, 2, "v3.1", 400, clean_dnsbl.clone(), false);
        let mut conflict_curr = make_report("198.51.100.10", 5, 2, "v3.1", 2200, clean_dnsbl, true);
        let raw_conflict_score = conflict_curr.services[0].score;
        engine.stabilize_same_ip_report(&prev_clean, &mut conflict_curr);
        assert_eq!(conflict_curr.services[0].score, raw_conflict_score);
        assert_eq!(conflict_curr.avg_latency_ms, Some(2200));
    }

    #[test]
    fn validate_scoring_policy_blocks_ssrf_bypasses() {
        let base = ScoringPolicy::builtin_v3();
        for bad_url in [
            "http://example.com/",
            "https://user:pass@example.com/",
            "https://localhost./",
            "https://api.localhost/",
            "https://meta.internal/",
            "https://router.lan/",
            "https://box.home.arpa/",
            "https://host.localdomain/",
            "https://0.1.2.3/",
            "https://[64:ff9b::127.0.0.1]/",
            "https://[::ffff:169.254.169.254]/",
        ] {
            let mut bad = base.clone();
            bad.services[0].endpoints[0].url = bad_url.into();
            assert!(
                validate_scoring_policy(&bad).is_err(),
                "policy validator must reject {bad_url}"
            );
        }
    }

    #[test]
    fn stabilize_preserves_unsmoothed_jitter_and_rebuilds_risk_reasons() {
        use crate::evidence::{
            DnsblSignal, EvidenceMergeInput, IpApiIsSignal, ProxyCheckSignal, SourceObservation,
            merge_exit_evidence,
        };
        use core_model::{
            AiServiceReadiness, EnvConsistencyCheck, IpGeoSummary, ObservationTarget,
            ServiceExitTrace,
        };

        let engine = ScoringEngine::default();
        let make_ev = |kind, svc: Option<&str>, host: Option<&str>, ip: &str, pc: SourceObservation<ProxyCheckSignal>, ipapi: SourceObservation<IpApiIsSignal>, dnsbl: SourceObservation<DnsblSignal>| {
            let mut ev = merge_exit_evidence(&EvidenceMergeInput {
                target: ObservationTarget {
                    kind,
                    service_id: svc.map(String::from),
                    host: host.map(String::from),
                    ip: Some(ip.into()),
                    address_family: AddressFamily::from_ip_str(ip),
                    probe_method: if svc.is_some() { "service_trace" } else { "default_probe" }.into(),
                    route_generation: None,
                    auth_generation: None,
                    proves_live_exit: true,
                },
                observed_at: "2026-12-24T00:00:00Z".into(),
                geo: None,
                trace: svc.map(|_| SourceObservation::value("service_trace", crate::evidence::TraceSignal {
                    country_code: Some("US".into()),
                    colo: Some("SFO".into()),
                })),
                ptr: None,
                dnsbl: Some(dnsbl),
                proxycheck: Some(pc),
                ipapi_is: Some(ipapi),
                abuseipdb: None,
                rdap: None,
                rpki: None,
                extra_hosting_keyword_matched: false,
                service_endpoints: None,
            });
            ev.stamp_generation(9, 1);
            ev
        };

        // 1) Mixed proxy sources: proxycheck negative, ipapi positive -> only ipapi is a prior risk source.
        let pc_neg = SourceObservation::value("proxycheck.io", ProxyCheckSignal {
            is_proxy: Some(false),
            ip_type: Some("Residential".into()),
            risk_score: Some(0),
            organisation: None,
            subnet_devices: None,
        });
        let ipapi_pos = SourceObservation::value("ipapi.is", IpApiIsSignal {
            is_datacenter: Some(false),
            is_vpn: Some(true),
            is_proxy: Some(false),
            is_tor: Some(false),
            is_abuser: Some(false),
            asn_type: Some("isp".into()),
        });
        let clean_dnsbl = SourceObservation::value("dnsbl", DnsblSignal {
            queried: 13,
            answered: 13,
            hits: 0,
            tor_zone_answered: true,
            tor_zone_hit: false,
        });
        let mixed_ev = make_ev(
            ObservationTargetKind::ServiceHost,
            Some("claude"),
            Some("claude.ai"),
            "198.51.100.42",
            pc_neg.clone(),
            ipapi_pos.clone(),
            clean_dnsbl.clone(),
        );
        let prior = prior_confirmed_risk_sources(&mixed_ev);
        assert!(prior.contains("ipapi.is"));
        assert!(!prior.contains("proxycheck.io"), "negative source must not be blamed");

        // 2) Jitter preservation when prev.jitter_ms is None and curr.jitter_ms is Some(300)
        //    + DefaultProbe host difference (Some("www.cloudflare.com") vs None) still matches context
        //    + Service prior_risk_unconfirmed rebuilds curr.risk_reasons
        let prev_net_ev = make_ev(
            ObservationTargetKind::DefaultProbe,
            None,
            Some("www.cloudflare.com"),
            "198.51.100.42",
            pc_neg.clone(),
            ipapi_pos.clone(),
            clean_dnsbl.clone(),
        );
        let curr_net_ev = make_ev(
            ObservationTargetKind::DefaultProbe,
            None,
            None,
            "198.51.100.42",
            pc_neg.clone(),
            ipapi_pos,
            clean_dnsbl.clone(),
        );
        let curr_svc_ev = make_ev(
            ObservationTargetKind::ServiceHost,
            Some("claude"),
            Some("claude.ai"),
            "198.51.100.42",
            pc_neg,
            SourceObservation::status("ipapi.is", SourceOutcome::Timeout, Some("timeout".into())),
            clean_dnsbl,
        );
        let mut prev = AiReadinessReport {
            scoring_version: SCORING_ENGINE_VERSION.into(),
            scoring_mode: ScoringProfileMode::Balanced,
            via_proxy: true,
            exit_geo: Some(IpGeoSummary {
                ip: "198.51.100.42".into(),
                country: Some("United States".into()),
                country_code: Some("US".into()),
                region: None,
                city: None,
                asn: None,
                org: None,
                timezone: None,
                is_hosting: Some(false),
                is_proxy: Some(false),
                source: "ipwho.is".into(),
            }),
            direct_exit: None,
            cloudflare_colo: Some("SFO".into()),
            avg_latency_ms: Some(200),
            jitter_ms: None,
            dnsbl_hits: 0,
            dnsbl_total: 13,
            tor_exit: false,
            proxycheck_risk: Some(0),
            proxycheck_type: Some("Residential".into()),
            subnet_devices: None,
            ptr_hostname: None,
            ipapi_abuser: Some(false),
            abuseipdb_confidence: None,
            evidence_items: vec![],
            action_hints: vec![],
            network_score: 100,
            network_label: String::new(),
            network_breakdown: Some(ScoreBreakdown {
                ip_purity_score: 100,
                gate_waf_score: 100,
                link_quality_score: 100,
                deductions: vec![],
            }),
            network_reasons: vec![],
            claude_score: 100,
            gpt_score: 100,
            gemini_score: 100,
            antigravity_score: 100,
            risk_score: 100,
            risk_label: String::new(),
            risk_reasons: vec!["Claude: ok".into()],
            services: vec![AiServiceReadiness {
                id: "claude".into(),
                name: "Claude".into(),
                exit_ip: Some("198.51.100.42".into()),
                exit_country_code: Some("US".into()),
                exit_colo: Some("SFO".into()),
                ip_type: "住宅".into(),
                dnsbl_hits: 0,
                dnsbl_total: 13,
                tor_exit: false,
                risk_source_score: Some(0),
                subnet_devices: None,
                ptr_hostname: None,
                evidence_items: vec![],
                region_supported: Some(true),
                region_note: String::new(),
                cf_challenged: false,
                status: CheckStatus::Ok,
                score: 100,
                score_label: String::new(),
                breakdown: Some(ScoreBreakdown {
                    ip_purity_score: 100,
                    gate_waf_score: 100,
                    link_quality_score: 100,
                    deductions: vec![],
                }),
                score_reasons: vec!["ok".into()],
                official_status: None,
                official_indicator: None,
                endpoints: vec![AiEndpointProbe {
                    name: "api".into(),
                    host: "claude.ai".into(),
                    reachable: true,
                    status_code: Some(200),
                    latency_ms: Some(200),
                    timing: None,
                    cf_mitigated: None,
                    geo_blocked: false,
                    error: None,
                }],
                exit_trace: Some(ServiceExitTrace {
                    host: "claude.ai".into(),
                    country_code: Some("US".into()),
                    address_family: Some(AddressFamily::Ipv4),
                    checked_at: "2026-12-24T00:00:00Z".into(),
                    error: None,
                }),
                exit_evidence: Some(mixed_ev),
                shadow_score: None,
                smoothed_latency_ms: None,
            }],
            env_consistency: EnvConsistencyCheck {
                local_timezone: None,
                exit_timezone: None,
                timezone_match: None,
                local_locale: None,
                exit_country_code: Some("US".into()),
                notes: vec![],
            },
            exit_evidence: Some(prev_net_ev),
            direct_evidence: None,
            dual_stack_exit: None,
            shadow_score: None,
            generated_at: "2026-12-24T00:00:00Z".into(),
        };

        let jit_pen = engine.smooth_jitter_penalty(300);
        assert!(jit_pen > 0);
        let mut curr = prev.clone();
        curr.avg_latency_ms = Some(600);
        curr.jitter_ms = Some(300);
        curr.network_score = (100 - jit_pen) as u8;
        curr.network_breakdown = Some(ScoreBreakdown {
            ip_purity_score: 100,
            gate_waf_score: 100,
            link_quality_score: (100 - jit_pen) as u8,
            deductions: vec![format!("链路抖动 ±300ms -{jit_pen}")],
        });
        curr.shadow_score = Some(ShadowScoreComparison {
            algorithm_version: SHADOW_SCORING_VERSION.into(),
            policy_version: SCORING_ENGINE_VERSION.into(),
            scoring_mode: ScoringProfileMode::Balanced,
            legacy_score: curr.network_score,
            shadow_score: curr.network_score,
            delta: 0,
            ip_purity_score: Some(100),
            gate_waf_score: 100,
            link_quality_score: Some((100 - jit_pen) as u8),
            categories: vec![ShadowCategoryPenalty {
                category: "link_jitter".into(),
                applied_penalty: jit_pen as u8,
                cap: 12,
                sources: vec!["cf_trace_jitter".into()],
            }],
            display_only_signals: vec![],
        });
        curr.exit_evidence = Some(curr_net_ev);
        curr.services[0].exit_evidence = Some(curr_svc_ev);
        curr.risk_reasons = vec!["Claude: 本次实测未见 WAF 挑战或额外风险信号".into()];

        engine.stabilize_same_ip_report(&prev, &mut curr);

        // Unsmoothed jitter deduction & shadow category must remain intact!
        let b = curr.network_breakdown.as_ref().unwrap();
        assert!(
            b.deductions.iter().any(|d| d.starts_with("链路抖动 ±300ms")),
            "existing jitter deduction must not be stripped when prev.jitter_ms was None: {:?}",
            b.deductions
        );
        let sh = curr.shadow_score.as_ref().unwrap();
        assert!(
            sh.categories.iter().any(|c| c.category == "link_jitter" && c.applied_penalty == jit_pen as u8),
            "shadow link_jitter category must not be zeroed when prev.jitter_ms was None: {:?}",
            sh.categories
        );
        // Service prior_risk_unconfirmed must rebuild curr.risk_reasons
        assert!(
            curr.risk_reasons
                .iter()
                .any(|r| r.contains(PRIOR_RISK_UNCONFIRMED_MSG)),
            "curr.risk_reasons must reflect updated prior_risk_unconfirmed: {:?}",
            curr.risk_reasons
        );
        // Silence unused mut warning on prev
        let _ = &mut prev;
    }
}
