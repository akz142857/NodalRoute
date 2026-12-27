import type { AiEndpointProbe, AiServiceReadiness, GuardAdvice } from "./types";

export type ServiceTrendItem = NonNullable<GuardAdvice["trends"]>[number];

/**
 * Matches a display-only service trend strictly against the active report's endpoint list (I104).
 */
export function matchServiceTrend(
  svc: AiServiceReadiness | null | undefined,
  guardAdvice: GuardAdvice | null | undefined,
  evalRunning: boolean,
  hasCurrentReport: boolean,
): ServiceTrendItem | undefined {
  if (evalRunning || !hasCurrentReport || !svc || !guardAdvice?.trends?.length) {
    return undefined;
  }
  const found = guardAdvice.trends.find((t) => t.service === svc.id);
  if (!found || found.endpoints.length !== svc.endpoints.length) {
    return undefined;
  }
  return found;
}

export function endpointResponseLabelKey(ep: AiEndpointProbe) {
  if (!ep.reachable) return ep.error === "Redirect" ? "跳转失败" : "无响应";
  if (ep.cf_mitigated != null) return "WAF 挑战";
  if (ep.geo_blocked) return "拒访";
  if (ep.status_code != null && ep.status_code >= 500) return "服务异常";
  if (ep.status_code === 429 || ep.status_code === 403) return "请求受限";
  if (ep.status_code === 405) return "方法不支持";
  if (ep.status_code === 401) return "需要认证";
  return "有响应";
}

/**
 * Aligns endpoint status coloring with serviceStatus() and ai_guard:
 * expected anonymous API responses (401/405 without WAF or geo-block) remain green.
 */
export function endpointToneClass(ep: AiEndpointProbe): string {
  if (!ep.reachable || ep.geo_blocked) return "text-[var(--ds-red)]";
  const isExpectedApiAuth = ep.status_code === 401 || ep.status_code === 405;
  const isHttpIssue =
    ep.cf_mitigated != null ||
    (!isExpectedApiAuth && (ep.status_code ?? 0) >= 400);
  if (isHttpIssue || (ep.latency_ms ?? 0) > 800) return "text-[var(--ds-amber)]";
  return "text-[var(--ds-green)]";
}

export function challengeRatePct(challenges: number, responses: number): number | null {
  if (responses <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((100 * challenges) / responses)));
}
