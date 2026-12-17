import type { AiServiceReadiness } from "./types";

type Sample = Pick<AiServiceReadiness, "id" | "exit_trace" | "exit_ip">;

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
  return typeof ip === "string" && validAddress(ip) ? ip : null;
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
