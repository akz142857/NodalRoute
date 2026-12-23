//! Pure, deterministic exit-evidence merger.
//!
//! Performs zero network I/O. Consumes validated structured inputs from probes and produces a
//! versioned `ExitEvidenceSummary` with explicit source outcomes, coverage counts, separated
//! deployment vs registration location, and tri-state verdicts where unknown never collapses
//! into `false` or `0`.

use std::collections::BTreeSet;

use core_model::{
    AddressFamily, EXIT_EVIDENCE_SCHEMA_VERSION, EvidenceCoverage, EvidenceGranularity,
    EvidenceOrigin, EvidenceSourceRecord, ExitEvidenceSummary, IpGeoSummary, LocationVerdict,
    MergedEvidenceVerdict, MergedNetworkType, NetworkTypeVerdict, ObservationTarget,
    ObservationTargetKind, ProxyAttributeVerdict, ReputationVerdict, RpkiValidationState,
    ServiceResponseVerdict, SourceOutcome,
};

use crate::{detect_hosting_by_asn_or_org, detect_hosting_ptr};

pub const DEFAULT_TTL_SECS: u64 = 900;
pub const ABUSEIPDB_WINDOW_DAYS: u32 = 90;

#[derive(Debug, Clone)]
pub struct SourceObservation<T> {
    pub source: String,
    pub outcome: SourceOutcome,
    pub value: Option<T>,
    pub reason_code: Option<String>,
    pub data_window_days: Option<u32>,
    pub ttl_secs: Option<u64>,
}

impl<T> SourceObservation<T> {
    pub fn value(source: impl Into<String>, value: T) -> Self {
        Self {
            source: source.into(),
            outcome: SourceOutcome::Value,
            value: Some(value),
            reason_code: None,
            data_window_days: None,
            ttl_secs: Some(DEFAULT_TTL_SECS),
        }
    }

    pub fn status(
        source: impl Into<String>,
        outcome: SourceOutcome,
        reason_code: Option<String>,
    ) -> Self {
        Self {
            source: source.into(),
            outcome,
            value: None,
            reason_code,
            data_window_days: None,
            ttl_secs: None,
        }
    }

    pub fn with_window(mut self, days: u32) -> Self {
        self.data_window_days = Some(days);
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProxyCheckSignal {
    pub risk_score: Option<u8>,
    pub ip_type: Option<String>,
    pub is_proxy: Option<bool>,
    pub subnet_devices: Option<u64>,
    pub organisation: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IpApiIsSignal {
    pub is_datacenter: Option<bool>,
    pub is_vpn: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_tor: Option<bool>,
    pub is_abuser: Option<bool>,
    pub asn_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DnsblSignal {
    pub queried: usize,
    pub answered: usize,
    pub hits: usize,
    pub tor_zone_answered: bool,
    pub tor_zone_hit: bool,
}

#[derive(Debug, Clone)]
pub struct RdapSignal {
    pub country_code: Option<String>,
    pub rir: Option<String>,
    pub cidr: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TraceSignal {
    pub country_code: Option<String>,
    pub colo: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ServiceEndpointsSignal {
    pub endpoints_total: usize,
    pub endpoints_reachable: usize,
    pub cf_challenged: bool,
    pub geo_blocked: bool,
    pub official_indicator: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EvidenceMergeInput {
    pub target: ObservationTarget,
    pub observed_at: String,
    pub geo: Option<SourceObservation<IpGeoSummary>>,
    pub trace: Option<SourceObservation<TraceSignal>>,
    pub ptr: Option<SourceObservation<String>>,
    pub dnsbl: Option<SourceObservation<DnsblSignal>>,
    pub proxycheck: Option<SourceObservation<ProxyCheckSignal>>,
    pub ipapi_is: Option<SourceObservation<IpApiIsSignal>>,
    pub abuseipdb: Option<SourceObservation<u8>>,
    pub rdap: Option<SourceObservation<RdapSignal>>,
    pub rpki: Option<SourceObservation<RpkiValidationState>>,
    pub extra_hosting_keyword_matched: bool,
    pub service_endpoints: Option<ServiceEndpointsSignal>,
}

pub fn coverage_from_records(records: &[EvidenceSourceRecord]) -> EvidenceCoverage {
    let mut cov = EvidenceCoverage::default();
    for rec in records {
        cov.total_sources += 1;
        match rec.outcome {
            SourceOutcome::Value => {
                cov.answered_sources += 1;
                cov.positive_sources += 1;
            }
            SourceOutcome::ExplicitNegative => {
                cov.answered_sources += 1;
                cov.negative_sources += 1;
            }
            SourceOutcome::Disabled => cov.disabled_sources += 1,
            SourceOutcome::Unsupported => cov.unsupported_sources += 1,
            SourceOutcome::Timeout => {
                cov.failed_sources += 1;
                cov.timeout_sources += 1;
            }
            SourceOutcome::RateLimited | SourceOutcome::InvalidResponse | SourceOutcome::Failed => {
                cov.failed_sources += 1;
            }
        }
    }
    cov
}

fn valid_cc(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(s.to_ascii_uppercase())
    } else {
        None
    }
}

/// Pure function that merges validated probe observations into a versioned `ExitEvidenceSummary`.
pub fn merge_exit_evidence(input: &EvidenceMergeInput) -> ExitEvidenceSummary {
    let mut target = input.target.clone();
    let ip = target.ip.as_deref().and_then(|s| s.parse::<std::net::IpAddr>().ok());
    let family = target.ip.as_deref().map(AddressFamily::from_ip_str).unwrap_or_default();
    let service = target.kind == ObservationTargetKind::ServiceHost;
    let host = target.service_id.as_deref().and_then(core_model::probe::service_trace_host);
    if ip.is_none()
        || (target.address_family != AddressFamily::Unknown && target.address_family != family)
        || (service && (!target.proves_live_exit || host.is_none() || target.host.as_deref() != host
            || !input.trace.as_ref().is_some_and(|t| t.outcome == SourceOutcome::Value && t.value.is_some())))
    {
        target.ip = None;
        target.proves_live_exit = false;
        target.address_family = AddressFamily::Unknown;
    } else {
        target.address_family = family;
        if target.kind == ObservationTargetKind::ManualQuery {
            target.proves_live_exit = false;
        }
    }

    // Reject even a well-formed provider response when it describes another exit.
    let corrected;
    let input = if let Some(geo) = input.geo.as_ref()
        && let Some(value) = &geo.value
        && value.ip.parse::<std::net::IpAddr>().ok().map(|v| v.to_canonical()) != ip.map(|v| v.to_canonical())
    {
        corrected = EvidenceMergeInput {
            geo: Some(SourceObservation::status(&geo.source, SourceOutcome::InvalidResponse, Some("ip_mismatch".into()))),
            extra_hosting_keyword_matched: false,
            ..input.clone()
        };
        &corrected
    } else {
        input
    };

    // Service targets without a live exit trace must never inherit IP-bound evidence (E04).
    let ip_evidence_allowed = target.ip.is_some()
        && (target.kind != ObservationTargetKind::ServiceHost || target.proves_live_exit);

    let mut all_sources: Vec<EvidenceSourceRecord> = Vec::new();
    let mut type_records: Vec<EvidenceSourceRecord> = Vec::new();
    let mut proxy_records: Vec<EvidenceSourceRecord> = Vec::new();
    let mut location_records: Vec<EvidenceSourceRecord> = Vec::new();
    let mut reputation_records: Vec<EvidenceSourceRecord> = Vec::new();

    // 1. Live Trace observation (representative host or default CF trace)
    let mut trace_cc: Option<String> = None;
    if let Some(ref tr) = input.trace {
        if tr.outcome == SourceOutcome::Value {
            trace_cc = tr
                .value
                .as_ref()
                .and_then(|v| valid_cc(v.country_code.as_deref()));
        }
        let rec = EvidenceSourceRecord {
            source: tr.source.clone(),
            granularity: EvidenceGranularity::ServiceEndpoint,
            origin: EvidenceOrigin::DirectObservation,
            outcome: tr.outcome,
            observed_at: input.observed_at.clone(),
            data_window_days: None,
            ttl_secs: tr.ttl_secs,
            stale: false,
            reason_code: tr.reason_code.clone(),
            summary: tr.value.as_ref().and_then(|v| {
                match (v.country_code.as_deref(), v.colo.as_deref()) {
                    (Some(cc), Some(colo)) => Some(format!("{cc} · {colo}")),
                    (Some(cc), None) => Some(cc.to_string()),
                    (None, Some(colo)) => Some(colo.to_string()),
                    (None, None) => None,
                }
            }),
        };
        all_sources.push(rec.clone());
        if ip_evidence_allowed && (trace_cc.is_some() || tr.outcome.is_failure()) {
            location_records.push(rec);
        }
    }

    // Track merged signals across sources
    let mut hosting_sources: BTreeSet<String> = BTreeSet::new();
    let mut residential_sources: BTreeSet<String> = BTreeSet::new();
    let mut isp_sources: BTreeSet<String> = BTreeSet::new();
    let mut hosting_explicit_negative = false;

    let mut proxy_pos_sources: BTreeSet<String> = BTreeSet::new();
    let mut proxy_neg_sources: BTreeSet<String> = BTreeSet::new();
    let mut tor_pos_sources: BTreeSet<String> = BTreeSet::new();
    let mut tor_neg_sources: BTreeSet<String> = BTreeSet::new();

    let mut observed_countries: Vec<(String, String)> = Vec::new();
    if let (true, Some(cc)) = (ip_evidence_allowed, trace_cc.clone()) {
        let src = input
            .trace
            .as_ref()
            .map(|t| t.source.clone())
            .unwrap_or_else(|| "cf_trace".into());
        observed_countries.push((src, cc));
    }
    let mut registered_country_code: Option<String> = None;

    let mut risk_pos_sources: BTreeSet<String> = BTreeSet::new();
    let mut risk_clean_sources: BTreeSet<String> = BTreeSet::new();
    let mut dnsbl_hits: Option<usize> = None;
    let mut dnsbl_answered: Option<usize> = None;
    let mut dnsbl_queried: Option<usize> = None;
    let mut proxycheck_risk: Option<u8> = None;
    let mut ipapi_abuser: Option<bool> = None;
    let mut abuseipdb_confidence: Option<u8> = None;
    let mut rpki_state: Option<RpkiValidationState> = None;

    if ip_evidence_allowed {
        let geo_val = input
            .geo
            .as_ref()
            .filter(|g| g.outcome == SourceOutcome::Value)
            .and_then(|g| g.value.as_ref());
        let ptr_val = input
            .ptr
            .as_ref()
            .filter(|p| p.outcome == SourceOutcome::Value)
            .and_then(|p| p.value.as_deref());

        // 2. GeoIP provider
        if let Some(ref geo_obs) = input.geo {
            // Legacy IPWhois summaries include local ASN/PTR/policy and other
            // provider flags. Never attribute those inferences to the GeoIP service.
            let provider_flags = !geo_obs.source.eq_ignore_ascii_case("ipwho.is");
            let outcome = if geo_obs.outcome == SourceOutcome::Value && geo_val.is_none() {
                SourceOutcome::InvalidResponse
            } else if geo_obs.outcome == SourceOutcome::Value {
                if let Some(g) = geo_obs.value.as_ref() {
                    if let Some(cc) = valid_cc(g.country_code.as_deref()) {
                        observed_countries.push((geo_obs.source.clone(), cc));
                    }
                    match g.is_hosting.filter(|_| provider_flags) {
                        Some(true) => {
                            hosting_sources.insert(geo_obs.source.clone());
                        }
                        Some(false) => {
                            hosting_explicit_negative = true;
                        }
                        None => {}
                    }
                    match g.is_proxy.filter(|_| provider_flags) {
                        Some(true) => {
                            proxy_pos_sources.insert(geo_obs.source.clone());
                        }
                        Some(false) => {
                            proxy_neg_sources.insert(geo_obs.source.clone());
                        }
                        None => {}
                    }
                }
                SourceOutcome::Value
            } else {
                geo_obs.outcome
            };
            let rec = EvidenceSourceRecord {
                source: geo_obs.source.clone(),
                granularity: EvidenceGranularity::Ip,
                origin: EvidenceOrigin::Provider,
                outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: geo_obs.data_window_days,
                ttl_secs: geo_obs.ttl_secs,
                stale: false,
                reason_code: geo_obs.reason_code.clone(),
                summary: geo_val.map(|g| {
                    [g.country_code.as_deref(), g.asn.as_deref(), g.org.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" · ")
                }),
            };
            all_sources.push(rec.clone());
            location_records.push(rec.clone());
            // Only count geo toward type/proxy coverage if it failed/disabled or actually returned a flag
            if outcome != SourceOutcome::Value || (provider_flags && geo_val.is_some_and(|g| g.is_hosting.is_some())) {
                let mut type_rec = rec.clone();
                if geo_val.is_some_and(|g| g.is_hosting == Some(false)) {
                    type_rec.outcome = SourceOutcome::ExplicitNegative;
                }
                type_records.push(type_rec);
            }
            if provider_flags && geo_val.is_some_and(|g| g.is_proxy.is_some()) {
                let mut p_rec = rec;
                if geo_val.is_some_and(|g| g.is_proxy == Some(false)) {
                    p_rec.outcome = SourceOutcome::ExplicitNegative;
                }
                proxy_records.push(p_rec);
            }
        }

        // 3. PTR observation
        if let Some(ref ptr_obs) = input.ptr {
            let rec = EvidenceSourceRecord {
                source: ptr_obs.source.clone(),
                granularity: EvidenceGranularity::Ip,
                origin: EvidenceOrigin::DirectObservation,
                outcome: ptr_obs.outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: None,
                ttl_secs: ptr_obs.ttl_secs,
                stale: false,
                reason_code: ptr_obs.reason_code.clone(),
                summary: ptr_val.map(String::from),
            };
            all_sources.push(rec);
        }

        // 4. Local hosting heuristic (deduplicated: ASN + org + extra keyword + PTR => 1 local fact)
        let mut local_reasons: Vec<&'static str> = Vec::new();
        if geo_val.is_some_and(|g| detect_hosting_by_asn_or_org(g.asn.as_deref(), g.org.as_deref()))
        {
            local_reasons.push("asn_org");
        }
        if input.extra_hosting_keyword_matched {
            local_reasons.push("policy_keyword");
        }
        if ptr_val.is_some_and(detect_hosting_ptr) {
            local_reasons.push("ptr");
        }
        if !local_reasons.is_empty() {
            let src = "local_hosting_heuristic".to_string();
            hosting_sources.insert(src.clone());
            let rec = EvidenceSourceRecord {
                source: src,
                granularity: EvidenceGranularity::Asn,
                origin: EvidenceOrigin::LocalHeuristic,
                outcome: SourceOutcome::Value,
                observed_at: input.observed_at.clone(),
                data_window_days: None,
                ttl_secs: None,
                stale: false,
                reason_code: None,
                summary: Some(local_reasons.join("+")),
            };
            all_sources.push(rec.clone());
            type_records.push(rec);
        }

        // 5. ProxyCheck
        if let Some(ref pc_obs) = input.proxycheck {
            let pc = pc_obs
                .value
                .as_ref()
                .filter(|_| pc_obs.outcome == SourceOutcome::Value);
            let mut type_outcome = (pc_obs.outcome != SourceOutcome::Value).then_some(pc_obs.outcome);
            let mut proxy_outcome = (pc_obs.outcome != SourceOutcome::Value).then_some(pc_obs.outcome);
            let mut rep_outcome = (pc_obs.outcome != SourceOutcome::Value).then_some(pc_obs.outcome);
            if let Some(p) = pc {
                proxycheck_risk = p.risk_score;
                let ty = p.ip_type.as_deref().map(|s| s.trim().to_ascii_lowercase());
                let flagged_proxy = p.is_proxy == Some(true)
                    || ty
                        .as_deref()
                        .is_some_and(|t| t.contains("vpn") || t.contains("proxy"));
                if flagged_proxy {
                    proxy_pos_sources.insert(pc_obs.source.clone());
                    proxy_outcome = Some(SourceOutcome::Value);
                } else if p.is_proxy == Some(false) {
                    proxy_neg_sources.insert(pc_obs.source.clone());
                    proxy_outcome = Some(SourceOutcome::ExplicitNegative);
                }
                if ty
                    .as_deref()
                    .is_some_and(|t| t.contains("hosting") || t.contains("datacenter"))
                {
                    hosting_sources.insert(pc_obs.source.clone());
                    type_outcome = Some(SourceOutcome::Value);
                } else if p.is_proxy != Some(true) && ty.as_deref() == Some("residential") {
                    residential_sources.insert(pc_obs.source.clone());
                    type_outcome = Some(SourceOutcome::Value);
                }
                if let Some(r) = p.risk_score {
                    if r >= 33 || flagged_proxy {
                        risk_pos_sources.insert(pc_obs.source.clone());
                        rep_outcome = Some(SourceOutcome::Value);
                    } else {
                        risk_clean_sources.insert(pc_obs.source.clone());
                        rep_outcome = Some(SourceOutcome::ExplicitNegative);
                    }
                }
            }
            let base_rec = EvidenceSourceRecord {
                source: pc_obs.source.clone(),
                granularity: EvidenceGranularity::Ip,
                origin: EvidenceOrigin::Provider,
                outcome: pc_obs.outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: pc_obs.data_window_days,
                ttl_secs: pc_obs.ttl_secs,
                stale: false,
                reason_code: pc_obs.reason_code.clone(),
                summary: pc.and_then(|p| match (p.risk_score, p.ip_type.as_deref()) {
                    (Some(r), ty) => Some(format!("risk={r} type={}", ty.unwrap_or("unknown"))),
                    (None, Some(ty)) => Some(format!("type={ty}")),
                    (None, None) => None,
                }),
            };
            all_sources.push(base_rec.clone());
            if let Some(out) = type_outcome {
                let mut t_rec = base_rec.clone();
                t_rec.outcome = out;
                type_records.push(t_rec);
            }
            if let Some(out) = proxy_outcome {
                let mut p_rec = base_rec.clone();
                p_rec.outcome = out;
                proxy_records.push(p_rec);
            }
            if let Some(out) = rep_outcome {
                let mut r_rec = base_rec;
                r_rec.outcome = out;
                reputation_records.push(r_rec);
            }
        }

        // 6. ipapi.is (BYOK)
        if let Some(ref ipapi_obs) = input.ipapi_is {
            let ipapi = ipapi_obs
                .value
                .as_ref()
                .filter(|_| ipapi_obs.outcome == SourceOutcome::Value);
            let mut type_outcome =
                (ipapi_obs.outcome != SourceOutcome::Value).then_some(ipapi_obs.outcome);
            let mut proxy_outcome =
                (ipapi_obs.outcome != SourceOutcome::Value).then_some(ipapi_obs.outcome);
            let mut rep_outcome =
                (ipapi_obs.outcome != SourceOutcome::Value).then_some(ipapi_obs.outcome);
            let mut ipapi_is_dc = false;
            if let Some(i) = ipapi {
                ipapi_abuser = i.is_abuser;
                let is_dc = i.is_datacenter == Some(true)
                    || i.asn_type
                        .as_deref()
                        .is_some_and(|t| t.eq_ignore_ascii_case("hosting"));
                ipapi_is_dc = is_dc;
                let is_vpn_or_proxy = i.is_vpn == Some(true) || i.is_proxy == Some(true);
                let is_isp = i
                    .asn_type
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("isp"))
                    && !is_dc
                    && !is_vpn_or_proxy;
                if is_dc {
                    hosting_sources.insert(ipapi_obs.source.clone());
                    type_outcome = Some(SourceOutcome::Value);
                } else if is_isp {
                    isp_sources.insert(ipapi_obs.source.clone());
                    type_outcome = Some(SourceOutcome::Value);
                } else if i.is_datacenter == Some(false) {
                    hosting_explicit_negative = true;
                    type_outcome = Some(SourceOutcome::ExplicitNegative);
                }
                if is_vpn_or_proxy {
                    proxy_pos_sources.insert(ipapi_obs.source.clone());
                    proxy_outcome = Some(SourceOutcome::Value);
                } else if i.is_vpn == Some(false) && i.is_proxy == Some(false) {
                    proxy_neg_sources.insert(ipapi_obs.source.clone());
                    proxy_outcome = Some(SourceOutcome::ExplicitNegative);
                }
                match i.is_tor {
                    Some(true) => {
                        tor_pos_sources.insert(ipapi_obs.source.clone());
                        proxy_outcome = Some(SourceOutcome::Value);
                    }
                    Some(false) => {
                        tor_neg_sources.insert(ipapi_obs.source.clone());
                        if proxy_outcome.is_none() {
                            proxy_outcome = Some(SourceOutcome::ExplicitNegative);
                        }
                    }
                    None => {}
                }
                match i.is_abuser {
                    Some(true) => {
                        risk_pos_sources.insert(ipapi_obs.source.clone());
                        rep_outcome = Some(SourceOutcome::Value);
                    }
                    Some(false) => {
                        risk_clean_sources.insert(ipapi_obs.source.clone());
                        rep_outcome = Some(SourceOutcome::ExplicitNegative);
                    }
                    None => {}
                }
            }
            let base_rec = EvidenceSourceRecord {
                source: ipapi_obs.source.clone(),
                granularity: EvidenceGranularity::Ip,
                origin: EvidenceOrigin::Provider,
                outcome: ipapi_obs.outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: ipapi_obs.data_window_days,
                ttl_secs: ipapi_obs.ttl_secs,
                stale: false,
                reason_code: ipapi_obs.reason_code.clone(),
                summary: ipapi.and_then(|i| match (i.asn_type.as_deref(), ipapi_is_dc) {
                    (Some(ty), true) if !ty.eq_ignore_ascii_case("hosting") => {
                        Some(format!("{ty} datacenter"))
                    }
                    (Some(ty), _) => Some(ty.to_string()),
                    (None, true) => Some("datacenter".to_string()),
                    (None, false) => None,
                }),
            };
            all_sources.push(base_rec.clone());
            if let Some(out) = type_outcome {
                let mut t_rec = base_rec.clone();
                t_rec.outcome = out;
                type_records.push(t_rec);
            }
            if let Some(out) = proxy_outcome {
                let mut p_rec = base_rec.clone();
                p_rec.outcome = out;
                proxy_records.push(p_rec);
            }
            if let Some(out) = rep_outcome {
                let mut r_rec = base_rec;
                r_rec.outcome = out;
                reputation_records.push(r_rec);
            }
        }

        // 7. AbuseIPDB (BYOK, 90-day reporting window distinct from cache TTL)
        if let Some(ref abuse_obs) = input.abuseipdb {
            let conf = abuse_obs
                .value
                .filter(|_| abuse_obs.outcome == SourceOutcome::Value);
            let mut effective_outcome = abuse_obs.outcome;
            if let Some(c) = conf {
                abuseipdb_confidence = Some(c);
                if c >= 15 {
                    risk_pos_sources.insert(abuse_obs.source.clone());
                } else {
                    risk_clean_sources.insert(abuse_obs.source.clone());
                    effective_outcome = SourceOutcome::ExplicitNegative;
                }
            }
            let rec = EvidenceSourceRecord {
                source: abuse_obs.source.clone(),
                granularity: EvidenceGranularity::Ip,
                origin: EvidenceOrigin::Provider,
                outcome: effective_outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: abuse_obs.data_window_days.or(Some(ABUSEIPDB_WINDOW_DAYS)),
                ttl_secs: abuse_obs.ttl_secs,
                stale: false,
                reason_code: abuse_obs.reason_code.clone(),
                summary: conf.map(|c| format!("{c}%")),
            };
            all_sources.push(rec.clone());
            reputation_records.push(rec);
        }

        // 8. DNSBL (IPv4-only; missing/unanswered never becomes 0 clean!)
        if let Some(ref dnsbl_obs) = input.dnsbl {
            let mut effective_outcome = dnsbl_obs.outcome;
            let mut summary = None;
            if let Some(ref d) = dnsbl_obs.value {
                dnsbl_queried = Some(d.queried);
                dnsbl_answered = Some(d.answered);
                if d.answered > 0 {
                    dnsbl_hits = Some(d.hits);
                    summary = Some(format!("{}/{}", d.hits, d.answered));
                    if d.hits > 0 {
                        effective_outcome = SourceOutcome::Value;
                        risk_pos_sources.insert(dnsbl_obs.source.clone());
                    } else {
                        effective_outcome = SourceOutcome::ExplicitNegative;
                        risk_clean_sources.insert(dnsbl_obs.source.clone());
                    }
                    if d.tor_zone_hit {
                        tor_pos_sources.insert(dnsbl_obs.source.clone());
                    } else if d.tor_zone_answered {
                        tor_neg_sources.insert(dnsbl_obs.source.clone());
                    }
                } else if d.queried > 0 && effective_outcome.is_answered() {
                    effective_outcome = SourceOutcome::Failed;
                }
            }
            let rec = EvidenceSourceRecord {
                source: dnsbl_obs.source.clone(),
                granularity: EvidenceGranularity::Ip,
                origin: EvidenceOrigin::Provider,
                outcome: effective_outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: None,
                ttl_secs: dnsbl_obs.ttl_secs,
                stale: false,
                reason_code: dnsbl_obs.reason_code.clone(),
                summary,
            };
            all_sources.push(rec.clone());
            reputation_records.push(rec.clone());
            if dnsbl_obs
                .value
                .as_ref()
                .is_some_and(|d| d.tor_zone_answered || d.tor_zone_hit)
                || effective_outcome == SourceOutcome::Unsupported
            {
                proxy_records.push(rec);
            }
        }

        // 9. RDAP (RIR registration location — strictly separate from deployment location!)
        if let Some(ref rdap_obs) = input.rdap {
            if rdap_obs.outcome == SourceOutcome::Value
                && let Some(ref r) = rdap_obs.value
            {
                registered_country_code = valid_cc(r.country_code.as_deref());
            }
            let rec = EvidenceSourceRecord {
                source: rdap_obs.source.clone(),
                granularity: EvidenceGranularity::Prefix,
                origin: EvidenceOrigin::Provider,
                outcome: rdap_obs.outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: None,
                ttl_secs: rdap_obs.ttl_secs,
                stale: false,
                reason_code: rdap_obs.reason_code.clone(),
                summary: rdap_obs.value.as_ref().map(|r| {
                    [r.rir.as_deref(), r.country_code.as_deref(), r.cidr.as_deref()]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" · ")
                }),
            };
            all_sources.push(rec.clone());
            location_records.push(rec);
        }

        // 10. RIPEstat RPKI origin validation (independent from historical reputation)
        if let Some(ref rpki_obs) = input.rpki {
            if let Some(st) = rpki_obs.value {
                rpki_state = Some(st);
            }
            let rec = EvidenceSourceRecord {
                source: rpki_obs.source.clone(),
                granularity: EvidenceGranularity::Prefix,
                origin: EvidenceOrigin::Provider,
                outcome: rpki_obs.outcome,
                observed_at: input.observed_at.clone(),
                data_window_days: None,
                ttl_secs: rpki_obs.ttl_secs,
                stale: false,
                reason_code: rpki_obs.reason_code.clone(),
                summary: rpki_state.map(|s| s.as_str().to_string()),
            };
            all_sources.push(rec);
        }
    }

    // Address discovery itself may fail before we have an IP. Keep that failure
    // visible without importing any IP-specific facts from another path.
    if !ip_evidence_allowed && !service && let Some(geo) = &input.geo {
        let record = EvidenceSourceRecord {
            source: geo.source.clone(),
            granularity: EvidenceGranularity::Ip,
            origin: EvidenceOrigin::Provider,
            outcome: if geo.outcome.is_answered() { SourceOutcome::InvalidResponse } else { geo.outcome },
            observed_at: input.observed_at.clone(),
            data_window_days: None,
            ttl_secs: geo.ttl_secs,
            stale: false,
            reason_code: geo.reason_code.clone(),
            summary: None,
        };
        location_records.push(record.clone());
        all_sources.push(record);
    }

    // Build separated verdicts
    let hosting_positive = !hosting_sources.is_empty();
    let residential_positive = !residential_sources.is_empty();
    let isp_positive = !isp_sources.is_empty();
    let type_conflict = hosting_positive && (residential_positive || isp_positive);

    let (net_kind, net_label) = if !ip_evidence_allowed {
        (MergedNetworkType::Unknown, "类型未知".to_string())
    } else if type_conflict && !residential_positive {
        (
            MergedNetworkType::Conflict,
            "类型冲突（机房 / ISP）".to_string(),
        )
    } else if type_conflict {
        (
            MergedNetworkType::Conflict,
            "类型冲突（机房 / 住宅）".to_string(),
        )
    } else if hosting_positive {
        (MergedNetworkType::Hosting, "机房 / 数据中心".to_string())
    } else if residential_positive {
        (
            MergedNetworkType::Residential,
            "住宅 / 宽带 ISP".to_string(),
        )
    } else if isp_positive {
        (
            MergedNetworkType::IspUnconfirmed,
            "ISP（住宅属性未确认）".to_string(),
        )
    } else if hosting_explicit_negative {
        (
            MergedNetworkType::UnconfirmedNonHosting,
            "未标为机房（类型待确认）".to_string(),
        )
    } else {
        (MergedNetworkType::Unknown, "类型未知".to_string())
    };

    let mut type_support: BTreeSet<String> = BTreeSet::new();
    type_support.extend(hosting_sources);
    type_support.extend(residential_sources);
    type_support.extend(isp_sources);

    let network_type = NetworkTypeVerdict {
        kind: net_kind,
        label: net_label,
        conflict: type_conflict,
        supporting_sources: type_support.into_iter().collect(),
        coverage: coverage_from_records(&type_records),
    };

    let vpn_or_proxy = if !proxy_pos_sources.is_empty() {
        Some(true)
    } else if !proxy_neg_sources.is_empty() {
        Some(false)
    } else {
        None
    };
    let tor_exit = if !tor_pos_sources.is_empty() {
        Some(true)
    } else if !tor_neg_sources.is_empty() {
        Some(false)
    } else {
        None
    };
    let proxy_conflict = (!proxy_pos_sources.is_empty() && !proxy_neg_sources.is_empty())
        || (!tor_pos_sources.is_empty() && !tor_neg_sources.is_empty());
    let mut proxy_positive: BTreeSet<String> = BTreeSet::new();
    proxy_positive.extend(proxy_pos_sources.iter().cloned());
    proxy_positive.extend(tor_pos_sources.iter().cloned());
    let mut proxy_support: BTreeSet<String> = BTreeSet::new();
    proxy_support.extend(proxy_pos_sources);
    proxy_support.extend(proxy_neg_sources);
    proxy_support.extend(tor_pos_sources);
    proxy_support.extend(tor_neg_sources);

    let proxy_attribute = ProxyAttributeVerdict {
        vpn_or_proxy,
        tor_exit,
        conflict: proxy_conflict,
        supporting_sources: proxy_support.into_iter().collect(),
        positive_sources: proxy_positive.into_iter().collect(),
        coverage: coverage_from_records(&proxy_records),
    };

    let observed_country_code = observed_countries.first().map(|(_, cc)| cc.clone());
    let distinct_observed: BTreeSet<&str> = observed_countries
        .iter()
        .map(|(_, cc)| cc.as_str())
        .collect();
    let observed_location_conflict = distinct_observed.len() > 1;
    let registration_differs = match (&observed_country_code, &registered_country_code) {
        (Some(obs), Some(reg)) => Some(!obs.eq_ignore_ascii_case(reg)),
        _ => None,
    };
    let mut loc_support: BTreeSet<String> = observed_countries
        .into_iter()
        .map(|(src, _)| src)
        .collect();
    if registered_country_code.is_some()
        && let Some(ref r) = input.rdap
    {
        loc_support.insert(r.source.clone());
    }
    let location = LocationVerdict {
        observed_country_code,
        registered_country_code,
        registration_differs,
        observed_location_conflict,
        supporting_sources: loc_support.into_iter().collect(),
        coverage: coverage_from_records(&location_records),
    };

    let has_risk_signal = if !risk_pos_sources.is_empty() {
        Some(true)
    } else if !risk_clean_sources.is_empty() {
        Some(false)
    } else {
        None
    };
    let rep_conflict = !risk_pos_sources.is_empty() && !risk_clean_sources.is_empty();
    let mut rep_support: BTreeSet<String> = BTreeSet::new();
    rep_support.extend(risk_pos_sources);
    rep_support.extend(risk_clean_sources);
    let reputation = ReputationVerdict {
        has_risk_signal,
        dnsbl_hits,
        dnsbl_answered,
        dnsbl_queried,
        proxycheck_risk,
        ipapi_abuser,
        abuseipdb_confidence,
        rpki_state,
        conflict: rep_conflict,
        prior_risk_unconfirmed: false,
        prior_risk_sources: Vec::new(),
        supporting_sources: rep_support.into_iter().collect(),
        coverage: coverage_from_records(&reputation_records),
    };

    let service_response = input.service_endpoints.as_ref().map(|ep| {
        let any_reachable = ep.endpoints_reachable > 0;
        ServiceResponseVerdict {
            endpoints_total: ep.endpoints_total,
            endpoints_reachable: ep.endpoints_reachable,
            cf_challenged: any_reachable.then_some(ep.cf_challenged),
            geo_blocked: any_reachable.then_some(ep.geo_blocked),
            official_indicator: ep.official_indicator.clone(),
            exit_observed: target.proves_live_exit && target.ip.is_some(),
            exit_address_family: if target.proves_live_exit && target.ip.is_some() {
                target.address_family
            } else {
                AddressFamily::Unknown
            },
        }
    });

    let coverage = coverage_from_records(&all_sources);
    ExitEvidenceSummary {
        schema_version: EXIT_EVIDENCE_SCHEMA_VERSION,
        target,
        sources: all_sources,
        coverage,
        verdict: MergedEvidenceVerdict {
            network_type,
            proxy_attribute,
            location,
            reputation,
            service_response,
        },
        stale: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_target(kind: ObservationTargetKind, ip: Option<&str>) -> ObservationTarget {
        ObservationTarget {
            kind,
            service_id: (kind == ObservationTargetKind::ServiceHost).then(|| "claude".into()),
            host: (kind == ObservationTargetKind::ServiceHost).then(|| "claude.ai".into()),
            ip: ip.map(String::from),
            address_family: ip.map(AddressFamily::from_ip_str).unwrap_or_default(),
            probe_method: "test".into(),
            route_generation: None,
            auth_generation: None,
            proves_live_exit: ip.is_some() && kind != ObservationTargetKind::ManualQuery,
        }
    }

    #[test]
    fn unknown_sources_never_collapse_to_false_or_zero() {
        let input = EvidenceMergeInput {
            target: base_target(ObservationTargetKind::DefaultProbe, Some("198.51.100.1")),
            observed_at: "2026-12-23T10:00:00Z".into(),
            geo: Some(SourceObservation::status(
                "ipwho.is",
                SourceOutcome::Timeout,
                Some("timeout".into()),
            )),
            trace: None,
            ptr: Some(SourceObservation::status(
                "doh_ptr",
                SourceOutcome::Disabled,
                Some("external_intel_disabled".into()),
            )),
            dnsbl: Some(SourceObservation {
                source: "dnsbl".into(),
                outcome: SourceOutcome::Failed,
                value: Some(DnsblSignal {
                    queried: 13,
                    answered: 0,
                    hits: 0,
                    tor_zone_answered: false,
                    tor_zone_hit: false,
                }),
                reason_code: Some("all_failed".into()),
                data_window_days: None,
                ttl_secs: None,
            }),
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
        };

        let merged = merge_exit_evidence(&input);
        assert_eq!(merged.schema_version, EXIT_EVIDENCE_SCHEMA_VERSION);
        assert_eq!(merged.verdict.network_type.kind, MergedNetworkType::Unknown);
        assert_eq!(merged.verdict.proxy_attribute.vpn_or_proxy, None);
        assert_eq!(merged.verdict.proxy_attribute.tor_exit, None);
        assert_eq!(merged.verdict.reputation.has_risk_signal, None);
        assert_eq!(merged.verdict.reputation.dnsbl_hits, None);
        assert_eq!(merged.verdict.reputation.dnsbl_answered, Some(0));
        assert_eq!(merged.coverage.answered_sources, 0);
        assert_eq!(merged.coverage.timeout_sources, 1);
        assert_eq!(merged.coverage.failed_sources, 3);
        assert_eq!(merged.coverage.disabled_sources, 3);
        let missing = merge_exit_evidence(&EvidenceMergeInput {
            target: base_target(ObservationTargetKind::DefaultProbe, None),
            ..input
        });
        assert_eq!(missing.coverage.timeout_sources, 1);
        assert_eq!(missing.coverage.answered_sources, 0);
        assert!(!missing.target.proves_live_exit);
    }

    #[test]
    fn hosting_vs_residential_conflict_and_local_fact_dedup() {
        // Section 3.2: ASN + org + PTR for the same cloud only forms ONE local hosting fact.
        let geo = IpGeoSummary {
            ip: "192.0.2.10".into(),
            country: Some("Singapore".into()),
            country_code: Some("SG".into()),
            region: None,
            city: Some("Singapore".into()),
            asn: Some("AS20473".into()),
            org: Some("Vultr Holdings, LLC".into()),
            timezone: Some("Asia/Singapore".into()),
            is_hosting: Some(false),
            is_proxy: None,
            source: "ipwho.is".into(),
        };
        let input = EvidenceMergeInput {
            target: base_target(ObservationTargetKind::DefaultProbe, Some("192.0.2.10")),
            observed_at: "2026-12-23T10:00:00Z".into(),
            geo: Some(SourceObservation::value("ipwho.is", geo)),
            trace: None,
            ptr: Some(SourceObservation::value(
                "doh_ptr",
                "192.0.2.10.vultrusercontent.com".into(),
            )),
            dnsbl: None,
            proxycheck: Some(SourceObservation::value(
                "proxycheck.io",
                ProxyCheckSignal {
                    risk_score: Some(0),
                    ip_type: Some("Residential".into()),
                    is_proxy: Some(false),
                    subnet_devices: Some(0),
                    organisation: None,
                },
            )),
            ipapi_is: Some(SourceObservation::status(
                "ipapi.is",
                SourceOutcome::Timeout,
                Some("timeout".into()),
            )),
            abuseipdb: None,
            rdap: Some(SourceObservation::value(
                "rdap",
                RdapSignal {
                    country_code: Some("US".into()),
                    rir: Some("ARIN".into()),
                    cidr: Some("192.0.2.0/24".into()),
                },
            )),
            rpki: None,
            extra_hosting_keyword_matched: true,
            service_endpoints: None,
        };

        let merged = merge_exit_evidence(&input);
        assert_eq!(merged.verdict.network_type.kind, MergedNetworkType::Conflict);
        assert!(merged.verdict.network_type.conflict);
        assert_eq!(
            merged.verdict.network_type.label,
            "类型冲突（机房 / 住宅）"
        );
        // Only ONE local_hosting_heuristic record even though ASN, org, keyword, and PTR all matched
        let local_count = merged
            .sources
            .iter()
            .filter(|s| s.origin == EvidenceOrigin::LocalHeuristic)
            .count();
        assert_eq!(local_count, 1);
        let mut legacy = input.clone();
        let geo = legacy.geo.as_mut().unwrap().value.as_mut().unwrap();
        geo.is_hosting = Some(true);
        geo.is_proxy = Some(true);
        let verdict = merge_exit_evidence(&legacy).verdict;
        assert!(!verdict.network_type.supporting_sources.iter().any(|s| s == "ipwho.is"));
        assert!(!verdict.proxy_attribute.supporting_sources.iter().any(|s| s == "ipwho.is"));
        assert_eq!(merged.verdict.network_type.coverage.timeout_sources, 1);
        // Registration US vs observed SG is separated and does NOT cause observed_location_conflict (E05)
        assert_eq!(
            merged.verdict.location.observed_country_code.as_deref(),
            Some("SG")
        );
        assert_eq!(
            merged.verdict.location.registered_country_code.as_deref(),
            Some("US")
        );
        assert_eq!(merged.verdict.location.registration_differs, Some(true));
        assert!(!merged.verdict.location.observed_location_conflict);
        // Clean risk_score=0 on ProxyCheck must remain ExplicitNegative in reputation coverage
        // while keeping Value in network_type coverage and overall source record.
        assert!(merged
            .sources
            .iter()
            .any(|s| s.source == "proxycheck.io" && s.outcome == SourceOutcome::Value));
        assert_eq!(merged.verdict.network_type.coverage.positive_sources, 2);
        assert_eq!(merged.verdict.reputation.coverage.negative_sources, 1);
    }

    #[test]
    fn e04_service_without_trace_ignores_ip_signals_and_manual_never_proves_live_exit() {
        let mut target = base_target(ObservationTargetKind::ServiceHost, None);
        target.service_id = Some("gemini".into());
        target.host = None;
        target.proves_live_exit = false;

        let leaked_geo = IpGeoSummary {
            ip: "198.51.100.1".into(),
            country: Some("Japan".into()),
            country_code: Some("JP".into()),
            region: None,
            city: None,
            asn: Some("AS20473".into()),
            org: Some("Vultr".into()),
            timezone: None,
            is_hosting: Some(true),
            is_proxy: Some(true),
            source: "ipwho.is".into(),
        };
        let input = EvidenceMergeInput {
            target,
            observed_at: "2026-12-23T10:00:00Z".into(),
            geo: Some(SourceObservation::value("ipwho.is", leaked_geo)),
            trace: Some(SourceObservation::status(
                "service_trace",
                SourceOutcome::Unsupported,
                Some("no_trace_host".into()),
            )),
            ptr: None,
            dnsbl: None,
            proxycheck: None,
            ipapi_is: None,
            abuseipdb: None,
            rdap: None,
            rpki: None,
            extra_hosting_keyword_matched: false,
            service_endpoints: Some(ServiceEndpointsSignal {
                endpoints_total: 3,
                endpoints_reachable: 3,
                cf_challenged: false,
                geo_blocked: false,
                official_indicator: None,
            }),
        };
        let merged = merge_exit_evidence(&input);
        assert!(!merged.target.proves_live_exit);
        assert_eq!(merged.verdict.network_type.kind, MergedNetworkType::Unknown);
        assert_eq!(merged.verdict.location.observed_country_code, None);
        assert_eq!(merged.verdict.proxy_attribute.vpn_or_proxy, None);
        let resp = merged.verdict.service_response.unwrap();
        assert_eq!(resp.endpoints_reachable, 3);
        assert!(!resp.exit_observed);
        assert_eq!(resp.exit_address_family, AddressFamily::Unknown);

        let mut service = EvidenceMergeInput {
            target: base_target(ObservationTargetKind::ServiceHost, Some("192.0.2.20")),
            ..input.clone()
        };
        // A live flag alone is insufficient. The successful trace must belong to this service.
        assert!(merge_exit_evidence(&service).target.ip.is_none());
        service.trace = Some(SourceObservation::value("service_trace", TraceSignal {
            country_code: Some("US".into()), colo: None,
        }));
        let current = merge_exit_evidence(&service);
        assert!(current.target.proves_live_exit);
        assert_eq!(current.verdict.location.observed_country_code.as_deref(), Some("US"));
        assert_eq!(current.verdict.network_type.kind, MergedNetworkType::Unknown);
        assert_eq!(current.verdict.proxy_attribute.vpn_or_proxy, None);
        assert!(current.sources.iter().any(|r| r.reason_code.as_deref() == Some("ip_mismatch")));
        service.target.host = Some("chatgpt.com".into());
        assert!(!merge_exit_evidence(&service).target.proves_live_exit);

        // Manual query must always set proves_live_exit = false
        let manual = merge_exit_evidence(&EvidenceMergeInput {
            target: ObservationTarget {
                proves_live_exit: true, // even if caller erroneously passes true
                ..base_target(ObservationTargetKind::ManualQuery, Some("1.1.1.1"))
            },
            observed_at: "2026-12-23T10:00:00Z".into(),
            geo: None,
            trace: None,
            ptr: None,
            dnsbl: None,
            proxycheck: None,
            ipapi_is: None,
            abuseipdb: None,
            rdap: None,
            rpki: None,
            extra_hosting_keyword_matched: false,
            service_endpoints: None,
        });
        assert!(!manual.target.proves_live_exit);
    }

    #[test]
    fn missing_provider_fields_do_not_inflate_dimension_coverage_and_positive_proxy_sources_stay_isolated() {
        let input = EvidenceMergeInput {
            target: base_target(ObservationTargetKind::DefaultProbe, Some("198.51.100.77")),
            observed_at: "2026-12-24T00:00:00Z".into(),
            geo: None,
            trace: None,
            ptr: None,
            dnsbl: None,
            // ProxyCheck answered with unrecognized ip_type="Business", is_proxy=Some(false), risk_score=None
            proxycheck: Some(SourceObservation::value(
                "proxycheck.io",
                ProxyCheckSignal {
                    is_proxy: Some(false),
                    ip_type: Some("Business".into()),
                    risk_score: None,
                    organisation: None,
                    subnet_devices: None,
                },
            )),
            // ipapi.is answered with is_vpn=Some(true), is_datacenter=Some(true), asn_type=Some("isp"), is_abuser=None
            ipapi_is: Some(SourceObservation::value(
                "ipapi.is",
                IpApiIsSignal {
                    is_datacenter: Some(true),
                    is_vpn: Some(true),
                    is_proxy: Some(false),
                    is_tor: None,
                    is_abuser: None,
                    asn_type: Some("isp".into()),
                },
            )),
            abuseipdb: None,
            rdap: None,
            rpki: None,
            extra_hosting_keyword_matched: false,
            service_endpoints: None,
        };
        let merged = merge_exit_evidence(&input);
        // Neither provider had a reputation verdict (risk_score=None, is_abuser=None)
        assert_eq!(merged.verdict.reputation.coverage.answered_sources, 0);
        assert_eq!(merged.verdict.reputation.has_risk_signal, None);
        // Only ipapi.is produced a network_type verdict (ProxyCheck's "Business" did not inflate coverage)
        assert_eq!(merged.verdict.network_type.coverage.answered_sources, 1);
        assert_eq!(merged.verdict.network_type.kind, MergedNetworkType::Hosting);
        let ipapi_rec = merged.sources.iter().find(|s| s.source == "ipapi.is").unwrap();
        assert!(
            ipapi_rec
                .summary
                .as_deref()
                .is_some_and(|s| s.contains("datacenter")),
            "ipapi.is summary should retain datacenter flag even when asn_type is isp"
        );
        // Proxy positive_sources contains ONLY ipapi.is, never the negative proxycheck.io
        assert_eq!(merged.verdict.proxy_attribute.vpn_or_proxy, Some(true));
        assert!(merged.verdict.proxy_attribute.conflict);
        assert_eq!(
            merged.verdict.proxy_attribute.positive_sources,
            vec!["ipapi.is"]
        );
        assert!(
            merged
                .verdict
                .proxy_attribute
                .supporting_sources
                .contains(&"proxycheck.io".to_string())
        );
    }
}
