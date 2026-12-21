import { useSyncExternalStore } from "react";
import { recentLogs } from "./logRetention";
import type { ConnectionsSnapshot, LogEntry } from "./types";

const MAX_LOGS = 400;
const EMPTY_CONNS: ConnectionsSnapshot = {
  download_total: 0,
  upload_total: 0,
  connections: [],
};

let conns: ConnectionsSnapshot = EMPTY_CONNS;
let connectionCount = 0;
let logs: LogEntry[] = [];

const connsListeners = new Set<() => void>();
const countListeners = new Set<() => void>();
const logsListeners = new Set<() => void>();

function emit(set: Set<() => void>) {
  for (const fn of set) fn();
}

export function setActivityConnections(next: ConnectionsSnapshot) {
  conns = next;
  emit(connsListeners);
  if (connectionCount !== next.connections.length) {
    connectionCount = next.connections.length;
    emit(countListeners);
  }
}

export function setActivityConnectionCount(count: number) {
  if (connectionCount === count) return;
  connectionCount = count;
  emit(countListeners);
}

export function appendActivityLogs(batch: LogEntry[]) {
  if (!batch.length) return;
  logs = [...logs, ...batch].slice(-MAX_LOGS);
  emit(logsListeners);
}

export function seedActivityLogs(seed: LogEntry[]) {
  if (!seed.length) return;
  logs = [...seed, ...logs].slice(-MAX_LOGS);
  emit(logsListeners);
}

export function sweepActivityLogs() {
  const next = recentLogs(logs);
  if (next.length === logs.length) return;
  logs = next;
  emit(logsListeners);
}

export function clearActivityLogs() {
  if (!logs.length) return;
  logs = [];
  emit(logsListeners);
}

export function resetActivitySession() {
  clearActivityLogs();
  if (conns !== EMPTY_CONNS) {
    conns = EMPTY_CONNS;
    emit(connsListeners);
  }
  if (connectionCount !== 0) {
    connectionCount = 0;
    emit(countListeners);
  }
}

function subscribe(set: Set<() => void>) {
  return (fn: () => void) => {
    set.add(fn);
    return () => { set.delete(fn); };
  };
}

const subConns = subscribe(connsListeners);
const subCount = subscribe(countListeners);
const subLogs = subscribe(logsListeners);

export function useActivityConnections(): ConnectionsSnapshot {
  return useSyncExternalStore(subConns, () => conns, () => EMPTY_CONNS);
}

export function useActivityConnectionCount(): number {
  return useSyncExternalStore(subCount, () => connectionCount, () => 0);
}

export function useActivityLogs(): LogEntry[] {
  return useSyncExternalStore(subLogs, () => logs, () => []);
}
