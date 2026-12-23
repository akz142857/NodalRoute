import type { AiReadinessReport, BrowserReport, LeakDiagnosticsReport, PrivacyRoutes, RuntimeSnapshot } from "./types";

export type PrivacyState = PrivacyRoutes & { snap: RuntimeSnapshot; killSwitch: boolean | null };

// Counts and location do not identify the user's address. A resolver pool can
// rotate between queries, so different addresses only warrant a review.
export function dnsComparison(browser?: BrowserReport, native?: LeakDiagnosticsReport | null) {
  if (browser?.dns_failed) return "failed";
  if (!browser?.resolvers.length) return "empty";
  const observations = native?.dns_observations ?? [];
  if (!observations.some(o => o.path === "proxy") || !observations.some(o => o.path === "direct")) return "partial";
  if (observations.some(o => o.matches_exit === false)) return "region";
  return observations.every(o => browser.resolvers.includes(o.resolver_ip)) ? "overlap" : "different";
}

export function assess(state?: PrivacyState, browser?: BrowserReport, native?: LeakDiagnosticsReport | null) {
  if (browser?.exposed || native?.udp_verdict === "error" || native?.dns_verdict === "error") return "danger";
  if (state?.exposure.transport?.some(t => t === "unverified_tls" || t === "plain_proxy")) return "warning";
  if (browser?.differs || state?.exposure.controller === "external" || state?.exposure.auth_required === false ||
    state?.exposure.mixed === "external" || state?.ipv4 === "outside" || state?.ipv6 === "outside" ||
    state?.snap.routing_mode === "direct" || state?.snap.tun_dns_ready === false ||
    native?.dns_observations.some(o => o.matches_exit === false)) return "warning";
  if (!state || !browser || !native || state.snap.routing_mode !== "global" || !state.snap.tun_proxy_ready || !state.snap.tun_dns_ready ||
    state.ipv4 !== "tunnel" || !["tunnel","unavailable"].includes(state.ipv6) ||
    state.exposure.mixed !== "loopback" || state.exposure.controller !== "loopback" ||
    state.exposure.auth_required !== true || !browser.has_reference || !browser.ice_complete ||
    !browser.web.length || !browser.candidates.some(([kind]) => kind === "srflx" || kind === "prflx") ||
    dnsComparison(browser,native) !== "overlap" || !native.proxy_exit_ip) return "unknown";
  if (state.exposure.transport?.includes("unknown") || !state.exposure.transport?.length) return "unknown";
  const coverage = native.coverage;
  if (!native.proxy_running || coverage?.system_path !== "system_default" || !coverage.local_public_available ||
    native.direct_exit_ip !== native.proxy_exit_ip || !browser.web.includes(native.proxy_exit_ip)) return "unknown";
  // The direct probe can fall back to a different STUN server. A matching IP
  // alone does not establish a comparison against the same destination.
  const observed = native.stun_observations.filter(o => o.ok && o.mapped_ip);
  const paired = (ip: string) => observed.some(system =>
    system.path === "direct_udp" && system.server && system.mapped_ip === ip &&
    observed.some(proxy => proxy.path === "proxy_socks5_udp" &&
      proxy.server === system.server && proxy.mapped_ip === ip));
  if (!coverage.address_families.includes("IPv4") || native.proxy_exit_ip.includes(":") ||
    !paired(native.proxy_exit_ip) || observed.some(o => !browser.web.includes(o.mapped_ip!))) return "unknown";
  if (state.ipv6 === "tunnel" && (!coverage.address_families.includes("IPv6") ||
    !browser.web.some(ip => ip.includes(":") && paired(ip)))) return "unknown";
  return "sample";
}

export function dimensions(report: AiReadinessReport) {
  const b = report.network_breakdown;
  const ip = report.exit_geo;
  const rep = report.exit_evidence?.verdict?.reputation;
  const priorUnconfirmed = Boolean(rep?.prior_risk_unconfirmed && rep.has_risk_signal !== true);
  const reputation = !priorUnconfirmed && ip && (ip.is_proxy != null || ip.is_hosting != null || report.proxycheck_risk != null ||
    report.dnsbl_total > 0 || report.abuseipdb_confidence != null || report.ipapi_abuser != null || report.tor_exit);
  return {
    quality: report.avg_latency_ms != null || report.services.some(s => s.endpoints?.length)
      ? b?.link_quality_score : undefined,
    reputation: reputation ? b?.ip_purity_score : undefined,
  };
}
