import { useSyncExternalStore } from "react";

export const MAX_SPARK = 48;
const GAP_MS = 5000;
let lastSample = 0;
let identicalSamples = 0;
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

export function pushTrafficSample(up: number, down: number) {
  if (!Number.isFinite(up) || !Number.isFinite(down) || up < 0 || down < 0) return;
  const now = Date.now();
  const gapBefore = series.samples.length > 0 &&
    (series.stale || now < lastSample || now - lastSample >= GAP_MS);
  lastSample = now;
  const unchanged = up === state.upPerSec && down === state.downPerSec;
  // The whole visible window must be identical before a new point can be skipped.
  if (!gapBefore && unchanged && identicalSamples === MAX_SPARK) return;
  identicalSamples = !gapBefore && unchanged ? identicalSamples + 1 : 1;
  // Never mutate a published window. It may still be on screen in history mode.
  const samples = series.samples.slice(1 - MAX_SPARK);
  samples.push({ up, down, gapBefore });
  series = { samples, stale: false };
  if (!unchanged || state.stale) state = { ...state, upPerSec: up, downPerSec: down, stale: false };
  if (expiry === undefined) expiry = window.setTimeout(expireIfStale, GAP_MS);
  emit();
}

export function resetTelemetryStore() {
  if (!state.memoryBytes && series === emptySeries) return;
  window.clearTimeout(expiry);
  expiry = undefined;
  lastSample = 0;
  identicalSamples = 0;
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
const getSeries = () => series;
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
