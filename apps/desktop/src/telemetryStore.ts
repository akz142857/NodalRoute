import { useSyncExternalStore } from "react";

export const MAX_SPARK = 48;
const GAP_MS = 5000;
let lastSample = 0;
let sequence = 0;
let source: string | null = null;
export interface TrafficWindow {
  source: string;
  sequence: number;
  samples: [at: number, up: number, down: number][];
}
let expiry: number | undefined;

export interface TrafficSeries {
  samples: readonly { up: number; down: number; gapBefore: boolean }[];
  stale: boolean;
}

const emptySeries: TrafficSeries = { samples: [], stale: false };
let series = emptySeries;
let state = { upPerSec: 0, downPerSec: 0, memoryBytes: 0, stale: false };
const listeners = new Set<() => void>();

function emit() {
  for (const fn of listeners) fn();
}

// One outstanding deadline. Even an unchanged sample extends the live window.
function expireIfStale() {
  const elapsed = Date.now() - lastSample;
  if (elapsed >= 0 && elapsed < GAP_MS) {
    expiry = window.setTimeout(expireIfStale, GAP_MS - elapsed);
    return;
  }
  // A quiet telemetry stream invalidates live rates, not this session's history.
  expiry = undefined;
  series = { ...series, stale: true };
  state = { ...state, upPerSec: 0, downPerSec: 0, stale: true };
  emit();
}

// The producer keeps sampling while the webview is hidden. A complete
// window also recovers dropped IPC events without interpolating missing data.
export function pushTrafficWindow(frame: TrafficWindow) {
  if (!source || frame.source !== source || !Number.isSafeInteger(frame.sequence)
    || frame.sequence <= sequence || !frame.samples.length || frame.samples.length > MAX_SPARK
    || frame.samples.length > frame.sequence || frame.samples.some(([at, up, down]) =>
      !Number.isSafeInteger(at) || !Number.isFinite(up) || !Number.isFinite(down) || up < 0 || down < 0)) return;
  const [at, up, down] = frame.samples[frame.samples.length - 1];
  const elapsed = Date.now() - at;
  const stale = elapsed >= GAP_MS || elapsed < 0;
  const prior = series.samples;
  const delta = frame.sequence - sequence;
  const samples = frame.samples.map(([time, up, down], i) => {
    const gap = i ? time - frame.samples[i - 1][0] : 0;
    const gapBefore = gap < 0 || gap >= GAP_MS;
    // Reuse overlapping points to keep the live SVG animation continuous.
    const old = prior[prior.length + delta - frame.samples.length + i];
    return old && old.gapBefore === gapBefore ? old : { up, down, gapBefore };
  });
  lastSample = at;
  sequence = frame.sequence;
  if (expiry === undefined && !stale) expiry = window.setTimeout(expireIfStale, GAP_MS - elapsed);
  if (stale === series.stale && prior.length === samples.length && samples.every((s, i) =>
    s.up === prior[i].up && s.down === prior[i].down && s.gapBefore === prior[i].gapBefore)) return;
  series = { samples, stale };
  if (state.stale !== stale || state.upPerSec !== up || state.downPerSec !== down) {
    state = { ...state, upPerSec: stale ? 0 : up, downPerSec: stale ? 0 : down, stale };
  }
  emit();
}

export function resetTelemetryStore(controller?: string | null) {
  source = controller ?? null;
  sequence = 0;
  if (!state.memoryBytes && series === emptySeries) return;
  window.clearTimeout(expiry);
  expiry = undefined;
  lastSample = 0;
  series = emptySeries;
  state = { memoryBytes: 0, upPerSec: 0, downPerSec: 0, stale: false };
  emit();
}

export function pushMemorySample(inuse: number) {
  if (state.memoryBytes === inuse) return;
  state = { ...state, memoryBytes: inuse };
  emit();
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => { listeners.delete(cb); };
}

const getSnapshot = () => state;
const getMemory = () => state.memoryBytes;
export const getSeries = () => series;
const unsubscribed = () => () => {};

export function useTelemetry() {
  return useSyncExternalStore(subscribe, getSnapshot);
}

export function useMemoryBytes() {
  return useSyncExternalStore(subscribe, getMemory);
}

export function useTrafficSeries(frozen: TrafficSeries | null) {
  return useSyncExternalStore(frozen ? unsubscribed : subscribe, frozen ? () => frozen : getSeries);
}
