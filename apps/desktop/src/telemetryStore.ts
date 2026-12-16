import { useSyncExternalStore } from "react";

export const MAX_SPARK = 48;
const GAP_MS = 5000;
let lastSample = 0;
let identicalSamples = 0;
let expiry: number | undefined;

export interface TrafficSeries {
  upHistory: readonly number[];
  downHistory: readonly number[];
}

const emptySeries: TrafficSeries = { upHistory: [], downHistory: [] };
let series = emptySeries;
let state = { upPerSec: 0, downPerSec: 0, memoryBytes: 0 };
const listeners = new Set<() => void>();

function emit() {
  for (const fn of listeners) fn();
}

// One outstanding deadline. Even an unchanged sample extends the live window.
function expireIfStale() {
  const elapsed = Date.now() - lastSample;
  if (elapsed < 0 || elapsed >= GAP_MS) clearTraffic();
  else expiry = window.setTimeout(expireIfStale, GAP_MS - elapsed);
}

export function pushTrafficSample(up: number, down: number) {
  if (!Number.isFinite(up) || !Number.isFinite(down) || up < 0 || down < 0) return;
  if (!up && !down && series === emptySeries) return;
  const now = Date.now();
  const gap = now < lastSample || now - lastSample >= GAP_MS;
  lastSample = now;
  const unchanged = up === state.upPerSec && down === state.downPerSec;
  // The whole visible window must be identical before a new point can be skipped.
  if (!gap && unchanged && identicalSamples === MAX_SPARK) return;
  identicalSamples = !gap && unchanged ? identicalSamples + 1 : 1;
  if (!up && !down && (gap || identicalSamples === MAX_SPARK)) {
    clearTraffic();
    return;
  }
  // Never mutate a published window. It may still be on screen in history mode.
  const upHistory = gap ? [] : series.upHistory.slice(1 - MAX_SPARK);
  const downHistory = gap ? [] : series.downHistory.slice(1 - MAX_SPARK);
  upHistory.push(up);
  downHistory.push(down);
  series = { upHistory, downHistory };
  if (!unchanged) state = { ...state, upPerSec: up, downPerSec: down };
  if (expiry === undefined) expiry = window.setTimeout(expireIfStale, GAP_MS);
  emit();
}

function clearTraffic(memoryBytes = state.memoryBytes) {
  window.clearTimeout(expiry);
  expiry = undefined;
  identicalSamples = 0;
  series = emptySeries;
  state = { memoryBytes, upPerSec: 0, downPerSec: 0 };
  emit();
}

export function pushMemorySample(inuse: number) {
  if (state.memoryBytes === inuse) return;
  state = { ...state, memoryBytes: inuse };
  emit();
}

export function resetTelemetryStore() {
  if (state.memoryBytes || series !== emptySeries) clearTraffic(0);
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
