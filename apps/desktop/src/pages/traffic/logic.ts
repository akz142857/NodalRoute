import type { TrafficAppDetailSnapshot, TrafficAppLiveConnection, TrafficAppTarget } from "../../types";

export const WAVE_SLOTS = 30;
export const WAVE_W = 480;
export const WAVE_H = 104;
export const WAVE_TOP = 10;
export const WAVE_BOT = 6;

export const targetId = (t: TrafficAppTarget) => (t.kind === "app" ? `app:${t.name}` : t.kind);

export function pctLabel(part: number, total: number): string {
  if (total <= 0 || part <= 0) return "0%";
  const pct = (part / total) * 100;
  return pct >= 0.1 ? `${pct.toFixed(1)}%` : "<0.1%";
}

export function collapseUserHome(path: string): string {
  return path
    .replace(/^\/Users\/[^/]+(?=\/|$)/, "~")
    .replace(/^[A-Za-z]:\\Users\\[^\\]+(?=\\|$)/, "~");
}

export function localYmd(date = new Date()): string {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

export function heatLevel(value: number, max: number): 0 | 1 | 2 | 3 | 4 {
  if (value <= 0 || max <= 0) return 0;
  const r = value / max;
  return r < 0.15 ? 1 : r < 0.45 ? 2 : r < 0.75 ? 3 : 4;
}

export function parseYmd(ymd: string) {
  const [y, m, d] = ymd.split("-").map(Number);
  const dt = new Date(y || 2000, (m || 1) - 1, d || 1);
  return { year: y || 2000, month: m || 1, day: d || 1, dow: dt.getDay() };
}

export function buildWavePaths(rawValues: number[], maxVal: number) {
  const safeMax = maxVal > 0 ? maxVal : 1;
  const padCount = Math.max(0, WAVE_SLOTS - rawValues.length);
  const srcStart = Math.max(0, rawValues.length - WAVE_SLOTS);
  const baseY = WAVE_H - WAVE_BOT;
  const spanY = baseY - WAVE_TOP;
  const stepX = WAVE_W / (WAVE_SLOTS - 1);
  let line = "";
  let prevX = 0;
  let prevY = baseY;
  for (let i = 0; i < WAVE_SLOTS; i++) {
    const v = i < padCount ? 0 : rawValues[srcStart + i - padCount];
    const x = Math.round(i * stepX * 100) / 100;
    const y = Math.round((baseY - Math.min(1, Math.max(0, v) / safeMax) * spanY) * 100) / 100;
    const midX = Math.round(((prevX + x) / 2) * 100) / 100;
    line = i === 0 ? `M ${x} ${y}` : `${line} C ${midX} ${prevY}, ${midX} ${y}, ${x} ${y}`;
    prevX = x;
    prevY = y;
  }
  return { line, area: `${line} L ${prevX} ${baseY} L 0 ${baseY} Z` };
}

export interface RovingNavResult {
  next: number | null;
  handled: boolean;
}

/** Roving-tabindex keyboard helper supporting 1D wrap lists and 2D grids. */
export function rovingArrowMove(
  event: {
    key: string;
    metaKey?: boolean;
    altKey?: boolean;
    ctrlKey?: boolean;
    keyCode?: number;
    nativeEvent?: { isComposing?: boolean };
  },
  index: number,
  count: number,
  opts: { rowStep?: number; wrap?: boolean } = {},
): RovingNavResult {
  if (
    !count ||
    event.metaKey ||
    event.altKey ||
    event.ctrlKey ||
    event.nativeEvent?.isComposing ||
    event.keyCode === 229
  ) {
    return { next: null, handled: false };
  }
  const { rowStep, wrap = false } = opts;
  let next: number | undefined;
  switch (event.key) {
    case "ArrowLeft":
      next = wrap ? (index + count - 1) % count : Math.max(0, index - 1);
      break;
    case "ArrowRight":
      next = wrap ? (index + 1) % count : Math.min(count - 1, index + 1);
      break;
    case "ArrowUp":
      if (!rowStep) return { next: null, handled: false };
      next = index >= rowStep ? index - rowStep : index;
      break;
    case "ArrowDown":
      if (!rowStep) return { next: null, handled: false };
      next = index + rowStep < count ? index + rowStep : index;
      break;
    case "Home":
      next = 0;
      break;
    case "End":
      next = count - 1;
      break;
    default:
      return { next: null, handled: false };
  }
  return { next: next !== index ? next : null, handled: true };
}

/**
 * Determines whether the historical portion of `TrafficAppDetailSnapshot` is unchanged
 * across a live tick so Heatmap, KPIs, and Breakdown skip reconciliation.
 * Uses the backend's monotonic `ledger_revision` when available.
 */
export function historyUnchanged(
  prev: TrafficAppDetailSnapshot | null,
  next: TrafficAppDetailSnapshot,
): boolean {
  if (!prev) return false;
  if (
    prev.today_date !== next.today_date ||
    prev.range !== next.range ||
    targetId(prev.target) !== targetId(next.target)
  ) {
    return false;
  }
  if (prev.ledger_revision !== undefined && next.ledger_revision !== undefined) {
    return prev.ledger_revision === next.ledger_revision;
  }
  return (
    prev.bundle_path === next.bundle_path &&
    prev.upload === next.upload &&
    prev.download === next.download &&
    prev.proxy_bytes === next.proxy_bytes &&
    prev.direct_bytes === next.direct_bytes &&
    prev.unattributed_bytes === next.unattributed_bytes &&
    prev.tcp_bytes === next.tcp_bytes &&
    prev.udp_bytes === next.udp_bytes &&
    prev.connections === next.connections &&
    prev.period_total_bytes === next.period_total_bytes &&
    prev.rank === next.rank &&
    prev.active_days_30d === next.active_days_30d &&
    prev.today.upload === next.today.upload &&
    prev.today.download === next.today.download &&
    prev.last_30d.upload === next.last_30d.upload &&
    prev.last_30d.download === next.last_30d.download
  );
}

export function compareLiveConnections(a: TrafficAppLiveConnection, b: TrafficAppLiveConnection): number {
  const rateDiff = (b.up_bps + b.down_bps) - (a.up_bps + a.down_bps);
  if (rateDiff !== 0) return rateDiff;
  const startA = Date.parse(a.start);
  const startB = Date.parse(b.start);
  if (Number.isFinite(startA) && Number.isFinite(startB) && startA !== startB) {
    return startB - startA;
  }
  const bytesDiff = (b.upload + b.download) - (a.upload + a.download);
  if (bytesDiff !== 0) return bytesDiff;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}
