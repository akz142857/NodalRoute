import type { AiReadinessReport } from "./types";

// Count and classify once per report for both the crystal and the detail card.
export function summarizeLink(report: AiReadinessReport | null) {
  let endpoints = 0, responses = 0;
  let hasServiceTiming = false;
  if (report) {
    for (const service of report.services) {
      for (const endpoint of service.endpoints) {
        endpoints++;
        if (!endpoint.reachable) continue;
        responses++;
        if (endpoint.latency_ms != null) hasServiceTiming = true;
      }
    }
  }
  return {
    report, endpoints, responses, hasServiceTiming,
    sampledAt: report ? Date.parse(report.generated_at) : NaN,
    grade: report ? linkGrade(report, endpoints, responses) : null,
  };
}

// Only the transport component of the probe belongs here. IP reputation,
// site challenges, subscription speed and current byte counts are independent.
function linkGrade(report: AiReadinessReport, endpoints: number, reached: number) {
  const latency = report.avg_latency_ms;
  const jitter = report.jitter_ms;
  const score = report.network_breakdown?.link_quality_score;
  if (endpoints > 0 && !reached) return 1;
  if (latency == null || !Number.isFinite(latency) || latency < 0) return null;
  if (jitter != null && (!Number.isFinite(jitter) || jitter < 0)) return null;

  // Match the error and warning boundaries in net-probe's response-time evidence.
  if (latency > 1500 || (jitter != null && jitter > 150) || (score != null && score < 50)) return 1;
  if (latency > 900 || (jitter != null && jitter > 80) || (score != null && score < 70)
      || reached * 2 <= endpoints && endpoints > 0) return 2;
  if (latency > 500 || (jitter != null && jitter > 35) || (score != null && score < 85)
      || reached < endpoints) return 3;
  return latency <= 250 && jitter != null && jitter <= 12 && reached > 0 && (score == null || score >= 95) ? 5 : 4;
}
