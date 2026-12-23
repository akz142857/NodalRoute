import type { AiServiceReadiness } from "./types";

type Sample = Pick<AiServiceReadiness, "id" | "exit_trace" | "exit_ip" | "exit_evidence">;

// The backend supplies a bare address. Reject malformed legacy IPC data
// before it can reach the display or replace a valid notification baseline.
function validAddress(ip: string): boolean {
  if (!ip.includes(":")) {
    const parts = ip.split(".");
    return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
  }
  if (!/^[\da-f:.]+$/i.test(ip)) return false;
  try {
    return new URL(`http://[${ip}]/`).hostname.startsWith("[");
  } catch {
    return false;
  }
}

export function measuredExit(service?: Sample | null) {
  const trace = service?.exit_trace;
  const expected = service?.id === "claude" ? "claude.ai" : service?.id === "openai" ? "chatgpt.com" : null;
  if (!trace || !expected || trace.host !== expected || trace.error !== null ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(trace.checked_at) ||
    !Number.isFinite(Date.parse(trace.checked_at))) return null;
  const ip = service?.exit_ip;
  if (typeof ip !== "string" || !validAddress(ip)) return null;
  const family = !ip.includes(":") || new URL(`http://[${ip}]/`).hostname.startsWith("[::ffff:") ? "ipv4" : "ipv6";
  if (trace.address_family != null && trace.address_family !== family) return null;
  // Older reports have no evidence envelope. A present envelope must confirm
  // the same service, family and IP before it may update a drift baseline.
  const evidence = service?.exit_evidence;
  if (evidence) {
    const target = evidence.target;
    if (evidence.schema_version !== 1 || evidence.stale ||
        target?.kind !== "service_host" || !target.proves_live_exit ||
        target.service_id !== service.id || target.host !== expected ||
        target.ip !== ip || target.address_family !== family) return null;
  }
  return ip;
}

// A Trace proves the address, but a successful Trace alone says nothing about reputation.
// Confirmed hosting/proxy/Tor penalties remain visible even when deep reputation lookups are deferred.
export function visibleIpScore(service: AiServiceReadiness): number | null {
  if (!measuredExit(service)) return null;
  const verdict = service.exit_evidence?.verdict;
  const rep = verdict?.reputation;
  if (rep?.prior_risk_unconfirmed && rep.has_risk_signal !== true) return null;
  const hasAnsweredReputation =
    rep?.has_risk_signal != null && (rep.coverage?.answered_sources ?? 0) > 0;
  const hasConfirmedIpPenalty =
    verdict?.network_type?.kind === "hosting" ||
    verdict?.network_type?.kind === "conflict" ||
    verdict?.proxy_attribute?.vpn_or_proxy === true ||
    verdict?.proxy_attribute?.tor_exit === true;
  if (!hasAnsweredReputation && !hasConfirmedIpPenalty) return null;
  return service.breakdown?.ip_purity_score ?? null;
}

export function missingExitReason(service?: Sample | null) {
  switch (service?.exit_trace?.error) {
    case "timeout": return "出口检测超时，请重新检测";
    case "unavailable": return "出口检测未成功，请稍后重试";
    case "invalid_response": return "未返回有效的公网 IP";
    default: return "没有该服务的独立出口样本";
  }
}

// Keep the last good sample through a failed probe. Never compare unrelated
// paths, different hosts or different IP families.
export type ExitBaseline = { ip: string; at: number };
export function observeExit(previous: Map<string, ExitBaseline>, sample: Sample) {
  const ip = measuredExit(sample);
  if (!ip) return false;
  const key = JSON.stringify([sample.id, sample.exit_trace?.host, ip.includes(":")]);
  const prior = previous.get(key);
  const at = Date.parse(sample.exit_trace!.checked_at);
  if (prior && at <= prior.at) return false;
  previous.set(key, { ip, at });
  return prior !== undefined && prior.ip !== ip;
}
