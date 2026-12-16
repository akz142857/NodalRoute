import { experiences, type ExperiencePolicy } from "./experience.ts";
import type { AiReadinessReport, LinkCheck } from "./types";

export function summarizeLink(report: AiReadinessReport | null) {
  let endpoints = 0, responses = 0;
  let hasServiceTiming = false;
  for (const service of report?.services ?? []) {
    for (const endpoint of service.endpoints) {
      endpoints++;
      if (!endpoint.reachable) continue;
      responses++;
      if (endpoint.latency_ms != null) hasServiceTiming = true;
    }
  }
  return { endpoints, responses, hasServiceTiming };
}

export type LinkSample = ReturnType<typeof summarizeLink> & {
  generatedAt: string;
  viaProxy: boolean;
  latency: number | null;
  jitter: number | null;
  score: number | undefined;
};

const historyLimit = Math.max(...experiences.flatMap(p => [p.weights.length, p.downgradeSamples]));
const lifetime = (interval: number) => (Math.max(interval, 5) + 1) * 60_000;

export function fresh(sample: LinkSample, interval: number, now: number) {
  const age = now - Date.parse(sample.generatedAt);
  return age >= -5000 && age <= lifetime(interval);
}

function pruneChain(history: LinkSample[], interval: number, startTime: number, maxLen: number) {
  const kept: LinkSample[] = [];
  let cursor = startTime;
  for (const item of history) {
    if (kept.length >= maxLen || !fresh(item, interval, cursor)) break;
    kept.push(item);
    cursor = Date.parse(item.generatedAt);
  }
  return kept;
}

// Store only timing and counts, once per probe, independently of which view
// or mode is active. A settings update or monitor heartbeat is not a new probe.
export function recordSample(history: LinkSample[], report: AiReadinessReport | null, interval: number) {
  if (!report) return [];
  const last = history[0];
  const { generated_at: generatedAt, via_proxy: viaProxy, avg_latency_ms: latency, jitter_ms: jitter } = report;
  if (last && last.generatedAt === generatedAt && last.viaProxy === viaProxy) {
    if (history.length <= 1) return history;
    const kept = pruneChain(history.slice(1), interval, Date.parse(last.generatedAt), historyLimit - 1);
    return kept.length === history.length - 1 ? history : [last, ...kept];
  }
  const sample = { ...summarizeLink(report), generatedAt, viaProxy, latency, jitter,
    score: report.network_breakdown?.link_quality_score };
  if (!last || last.viaProxy !== viaProxy || last.hasServiceTiming !== sample.hasServiceTiming) {
    return [sample];
  }
  return [sample, ...pruneChain(history, interval, Date.parse(generatedAt), historyLimit - 1)];
}

function sampleGrade(p: ExperiencePolicy, s: LinkSample) {
  if (s.endpoints && !s.responses) return p.noResponse;
  const { latency, jitter, score } = s;
  if (latency == null || !Number.isFinite(latency) || latency < 0) return 0;
  if (jitter != null && (!Number.isFinite(jitter) || jitter < 0)) return 0;
  let grade = 5;
  if (!s.endpoints) grade = 4;
  else if (s.responses * 2 <= s.endpoints) grade = 2;
  else if (s.responses < s.endpoints) grade = 3;
  for (const [ms, cap] of p.latency) if (latency > ms) grade = Math.min(grade, cap);
  if (jitter == null) grade = Math.min(grade, p.missingJitterCap);
  else for (const [ms, cap] of p.jitter) if (jitter > ms) grade = Math.min(grade, cap);
  for (const [minimum, cap] of p.minScore) if (score != null && score < minimum) grade = Math.min(grade, cap);
  return grade;
}

export function linkQuality(policy: ExperiencePolicy, samples: LinkSample[], check?: LinkCheck["status"]) {
  const fault = check === "port_unavailable" ? "代理端口无响应" :
    check === "proxy_failed" ? "代理测试失败" :
    check === "both_failed" ? "直连和代理测试均失败" : null;
  const current = samples[0];
  let grade = current ? sampleGrade(policy, current) : 0;
  const recent = samples.slice(0, policy.downgradeSamples);
  const slow = policy.latency.some(([ms, cap]) => cap <= 3 && (current?.latency ?? 0) > ms);
  const variable = policy.jitter.some(([ms, cap]) => cap <= 3 && (current?.jitter ?? 0) > ms);
  // A drop needs consecutive evidence. Recovery and loss of endpoint
  // responses are immediate. One unresponsive test site is not an outage.
  if (grade && current.responses === current.endpoints && current.responses > 0) {
    // Bound the adjustment so a severe spike can never read as excellent.
    const best = Math.max(...recent.map(s => sampleGrade(policy, s)));
    grade = Math.min(best, grade + policy.maxGradeAdjustment);
    const limit = policy.sustainedJitter;
    if (limit && recent.length === policy.downgradeSamples &&
        recent.every(s => s.jitter != null && s.jitter > limit.above)) grade = Math.min(grade, limit.cap);
  }
  if (fault) grade = 1;

  let sum = 0, weight = 0, count = 0;
  for (const [i, s] of samples.slice(0, policy.weights.length).entries()) {
    if (!sampleGrade(policy, s) || s.latency == null || (s.endpoints && !s.responses)) break;
    sum += policy.weights[i] * s.latency;
    weight += policy.weights[i];
    count++;
  }
  return { grade, fault, slow, variable, label: policy.labels[grade], tone: policy.tones[grade],
    average: count > 1 ? Math.round(sum / weight) : null, count } as const;
}

export function timingAdvice(policy: ExperiencePolicy, sample?: LinkSample) {
  if (policy.jitter.some(([ms, cap]) => cap <= 2 && (sample?.jitter ?? 0) > ms))
    return "边缘响应波动较大，建议复测。";
  if (policy.latency.some(([ms, cap]) => cap <= 2 && (sample?.latency ?? 0) > ms))
    return "响应较慢，可切换节点后对比。";
  return "点击服务查看访问限制。";
}
