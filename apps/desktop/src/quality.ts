import { experiences, type ExperiencePolicy } from "./experience.ts";
import type { AiReadinessReport, LinkHealth, LinkTiming, RuntimeSnapshot } from "./types";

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

export function linkExpiry(health: LinkHealth) {
  return Date.parse(health.checked_at) + (health.condition === "checking" ? 20_000 : 90_000);
}

/** Next wall-clock delay (ms) until either relative-time copy changes or `expires` is crossed. */
export function nextLinkTickMs(health: LinkHealth | null, state: string, now: number, expires: number) {
  if (!health || !expires) return 0;
  const remaining = expires - now + 1;
  if (remaining <= 0) return 0;
  // Only healthy samples display formatRelativeTime; other states only transition at expiry.
  if (state !== "healthy") return remaining;
  const elapsed = now - Date.parse(health.checked_at);
  if (!Number.isFinite(elapsed)) return remaining;
  if (elapsed < 15_000) return Math.min(remaining, Math.max(50, 15_000 - elapsed + 50));
  if (elapsed < 60_000) return Math.min(remaining, Math.min(10_000, Math.max(50, 60_000 - elapsed + 50)));
  return remaining;
}

// Runtime and evaluation snapshots can arrive in either order. A port can
// belong to a new process before the corresponding monitor event arrives.
export function sameSession({ tun, tun_proxy_ready, kernel }: RuntimeSnapshot, { port, source }: LinkHealth) {
  if (!port || !source) return false;
  if (tun.status === "active") {
    return tun_proxy_ready && port === tun.mixed_port && source.kind === "tun"
      && source.pid === tun.pid && source.interface_name === tun.interface_name;
  }
  return kernel.status === "running" && port === kernel.mixed_port && source.kind === "kernel"
    && source.pid === kernel.pid && source.started_at === kernel.started_at;
}

// Health has its own clock and route-scoped samples. AI report fields never
// participate, even when they arrived in the same IPC message.
export function linkState(snapshot: RuntimeSnapshot, enabled: boolean | undefined,
  health: LinkHealth | null, now: number, instance?: string) {
  const tun = snapshot.tun.status === "active";
  if (snapshot.tun_issue || snapshot.tun.status === "residual_detected") return "tun_error";
  if (snapshot.tun.status === "installing") return "checking";
  if (!tun && snapshot.kernel.status === "error") return "core_error";
  if (!tun && !snapshot.kernel_ready) {
    return snapshot.kernel.status === "stopped" ? "standby" : "checking";
  }
  if (!tun && ["conflict", "error"].includes(snapshot.system_proxy.status)) return "takeover_error";
  if (enabled === false) return "disabled";
  if (enabled === undefined || !health || (instance && instance !== snapshot.instance_id)) return "unknown";
  if (health.mode !== snapshot.routing_mode || !sameSession(snapshot, health)) return "unknown";
  const age = now - Date.parse(health.checked_at);
  if (!Number.isFinite(age) || age < -5000 || now > linkExpiry(health))
    return "expired";
  if (health.condition === "healthy" && (!health.host || !validTiming(health.samples[0]))) return "unknown";
  return health.condition;
}

function validTiming(s?: LinkTiming) {
  return !!s && Number.isFinite(s.latency_ms) && s.latency_ms >= 0 &&
    (s.variation_ms == null || (Number.isFinite(s.variation_ms) && s.variation_ms >= 0));
}

function sampleGrade(p: ExperiencePolicy, s: LinkTiming) {
  if (!validTiming(s)) return 0;
  let grade = s.partial ? 3 : 5;
  for (const [ms, cap] of p.latency) if (s.latency_ms > ms) grade = Math.min(grade, cap);
  if (s.variation_ms == null) grade = Math.min(grade, p.missingJitterCap);
  else for (const [ms, cap] of p.jitter) if (s.variation_ms > ms) grade = Math.min(grade, cap);
  return grade;
}

export function linkQuality(policy: ExperiencePolicy, samples: LinkTiming[]) {
  const current = samples[0];
  let grade = current ? sampleGrade(policy, current) : 0;
  const recent = samples.slice(0, policy.downgradeSamples);
  if (grade && !current.partial) {
    const best = Math.max(...recent.map(s => sampleGrade(policy, s)));
    grade = Math.min(best, grade + policy.maxGradeAdjustment);
    const limit = policy.sustainedJitter;
    if (limit && recent.length === policy.downgradeSamples &&
        recent.every(s => s.variation_ms != null && s.variation_ms > limit.above)) grade = Math.min(grade, limit.cap);
  }
  let sum = 0, weight = 0, count = 0;
  for (const [i, s] of samples.slice(0, policy.weights.length).entries()) {
    if (!validTiming(s)) break;
    sum += policy.weights[i] * s.latency_ms;
    weight += policy.weights[i];
    count++;
  }
  return { grade, average: count > 1 ? Math.round(sum / weight) : null, count };
}

export function timingAdvice(policy: ExperiencePolicy, sample?: LinkSample) {
  if (policy.jitter.some(([ms, cap]) => cap <= 2 && (sample?.jitter ?? 0) > ms))
    return "边缘响应波动较大，建议复测。";
  if (policy.latency.some(([ms, cap]) => cap <= 2 && (sample?.latency ?? 0) > ms))
    return "响应较慢，可切换节点后对比。";
  return "点击服务查看访问限制。";
}
