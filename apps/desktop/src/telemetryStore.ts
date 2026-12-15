import { useSyncExternalStore } from "react";

const MAX_SPARK = 48;

export interface TelemetrySnapshot {
  upPerSec: number;
  downPerSec: number;
  memoryBytes: number;
  upHistory: number[];
  downHistory: number[];
}

let state: TelemetrySnapshot = {
  upPerSec: 0,
  downPerSec: 0,
  memoryBytes: 0,
  upHistory: new Array(MAX_SPARK).fill(0),
  downHistory: new Array(MAX_SPARK).fill(0),
};

const listeners = new Set<() => void>();

function emit() {
  for (const fn of listeners) fn();
}

export function pushTrafficSample(up: number, down: number) {
  state = {
    ...state,
    upPerSec: up,
    downPerSec: down,
    upHistory: [...state.upHistory.slice(1), up],
    downHistory: [...state.downHistory.slice(1), down],
  };
  emit();
}

export function pushMemorySample(inuse: number) {
  if (state.memoryBytes === inuse) return;
  state = { ...state, memoryBytes: inuse };
  emit();
}

export function resetTelemetryStore() {
  if (state.memoryBytes === 0
    && state.upHistory.every((sample) => sample === 0)
    && state.downHistory.every((sample) => sample === 0)) return;
  state = {
    upPerSec: 0,
    downPerSec: 0,
    memoryBytes: 0,
    upHistory: new Array(MAX_SPARK).fill(0),
    downHistory: new Array(MAX_SPARK).fill(0),
  };
  emit();
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

function getSnapshot(): TelemetrySnapshot {
  return state;
}

export function useTelemetry(): TelemetrySnapshot {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
