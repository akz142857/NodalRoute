import type { LogEntry } from "./types";

const DAY_MS = 24 * 60 * 60 * 1000;

export function recentLogs(logs: LogEntry[], now = Date.now()) {
  const cutoff = now - DAY_MS;
  const kept = logs.filter(entry => Date.parse(entry.timestamp) >= cutoff);
  return kept.length === logs.length ? logs : kept;
}
