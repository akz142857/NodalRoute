use core_model::{AiReadinessReport, ScoreBreakdown, ScoringPolicy, ScoringProfileMode};

pub const SCORING_ENGINE_VERSION: &str = "v3.1";

/// Validates a loaded or user-edited `ScoringPolicy` to prevent invalid/corrupted remote JSON
/// from breaking evaluation math or probing arbitrary non-HTTPS URLs.
pub fn validate_scoring_policy(policy: &ScoringPolicy) -> Result<(), String> {
    if policy.version.trim().is_empty() || policy.version.len() > 32 {
        return Err("策略版本字段无效（不能为空且不超过 32 字符）".into());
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
            if url.scheme() != "https" {
                return Err(format!("端点 {} 必须使用 https:// 协议", ep.name));
            }
            let Some(host) = url.host_str() else {
                return Err(format!("端点 {} 缺少主机名", ep.name));
            };
            let lower = host.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".local")
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(crate::is_bogon_ip)
            {
                return Err(format!("端点 {} 不允许指向本地或保留地址", ep.name));
            }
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

    /// Stabilizes transient RTT wobble across consecutive evaluations ONLY when exit IP,
    /// proxy mode, WAF verdict, region policy, DNSBL hits, and reachability are identical.
    pub fn stabilize_same_ip_report(
        &self,
        prev: &AiReadinessReport,
        curr: &mut AiReadinessReport,
    ) {
        if prev.via_proxy != curr.via_proxy || prev.scoring_mode != curr.scoring_mode {
            return;
        }
        let prev_ip = prev.exit_geo.as_ref().map(|g| g.ip.as_str());
        let curr_ip = curr.exit_geo.as_ref().map(|g| g.ip.as_str());
        if prev_ip.is_none() || prev_ip != curr_ip {
            return;
        }

        let alpha = self.policy.same_ip_ema_alpha.clamp(0.1, 1.0);
        let ema = |old_v: u8, new_v: u8| -> u8 {
            ((f64::from(new_v) * alpha) + (f64::from(old_v) * (1.0 - alpha)))
                .round()
                .clamp(0.0, 100.0) as u8
        };

        let same_net_shape = prev.dnsbl_hits == curr.dnsbl_hits
            && prev.tor_exit == curr.tor_exit
            && prev.proxycheck_risk == curr.proxycheck_risk
            && prev.cloudflare_colo.is_some() == curr.cloudflare_colo.is_some();
        if same_net_shape {
            curr.network_score = ema(prev.network_score, curr.network_score);
            curr.network_label = Self::tier_label(curr.network_score, "网络链路");
        }

        for svc in &mut curr.services {
            let Some(p_svc) = prev.services.iter().find(|s| s.id == svc.id) else {
                continue;
            };
            let p_reach = p_svc.endpoints.iter().filter(|e| e.reachable).count();
            let c_reach = svc.endpoints.iter().filter(|e| e.reachable).count();
            let p_geo_blocked = p_svc.endpoints.iter().any(|e| e.geo_blocked);
            let c_geo_blocked = svc.endpoints.iter().any(|e| e.geo_blocked);
            let same_security = svc.measured_exit().is_some()
                && p_svc.measured_exit() == svc.measured_exit()
                && p_svc.exit_trace.as_ref().map(|t| &t.host)
                    == svc.exit_trace.as_ref().map(|t| &t.host)
                && p_svc.cf_challenged == svc.cf_challenged
                && p_geo_blocked == c_geo_blocked
                && p_svc.region_supported == svc.region_supported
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
                && p_reach == c_reach;
            if same_security {
                svc.score = ema(p_svc.score, svc.score);
                svc.score_label = Self::tier_label(svc.score, &svc.name);
                svc.status = if svc.score >= 70 {
                    core_model::CheckStatus::Ok
                } else if svc.score >= 45 {
                    core_model::CheckStatus::Warning
                } else {
                    core_model::CheckStatus::Error
                };
            }
        }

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
        curr.risk_score = curr
            .network_score
            .min(curr.claude_score)
            .min(curr.gpt_score)
            .min(curr.gemini_score)
            .min(curr.antigravity_score);
        curr.risk_label = Self::tier_label(curr.risk_score, "综合 AI 链路");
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
}
