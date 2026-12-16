import { tr } from "./interface";
import { useSyncExternalStore } from "react";
import { api, formatError } from "./api";
import { pushToast } from "./toastStore";
import type {
  AiReadinessReport,
  AutoGuardConfig,
  AutoGuardEvent,
  GuardAdvice,
  EvalStateSnapshot,
  ScoringProfileMode,
} from "./types";

export interface GlobalEvalState {
  running: boolean;
  intervalMins: number;
  engineVersion: string;
  profileMode: ScoringProfileMode;
  policySource: string;
  guard: AutoGuardConfig;
  consecutiveBreaches: number;
  lastGuardEvent: AutoGuardEvent | null;
  guardAdvice: GuardAdvice | null;
  report: AiReadinessReport | null;
  lastError: string | null;
  hydrated: boolean;
}

const DEFAULT_GUARD: AutoGuardConfig = {
  enabled: true,
  auto_switch: false,
  threshold: 60,
  consecutive_breaches: 2,
};

const listeners = new Set<() => void>();

let state: GlobalEvalState = {
  running: false,
  intervalMins: 5,
  engineVersion: "v3.0",
  profileMode: "balanced",
  policySource: "builtin",
  guard: DEFAULT_GUARD,
  consecutiveBreaches: 0,
  lastGuardEvent: null,
  guardAdvice: null,
  report: null,
  lastError: null,
  hydrated: false,
};

let initialized = false;
let generation = 0;
let finishedSnapshot = 0;
let unlistenEval: (() => void) | null = null;
let bootFallbackTimer: number | null = null;
let lastNotifiedGuardEventId: string | null = null;
let enableGuardToasts = false;

function emit() {
  for (const fn of listeners) fn();
}

export function guardMessage(event: AutoGuardEvent): string {
  if (event.id.startsWith("guard-")) return event.message;
  if (event.kind === "auto_switched") return tr("{0} 已切换至 {1}，目标与对照复测通过", event.group_name, event.to_node);
  if (event.kind === "rolled_back") return tr("已回退至 {0}，自动切换已暂停", event.from_node);
  if (event.kind === "paused") return tr("未能确认切换结果，已暂停自动切换");
  return tr("{0} 连续传输异常，当前 {1} 分", event.worst_service, event.worst_score);
}

function applySnapshot(snap: EvalStateSnapshot, isInitialHydration = false) {
  if (!snap.running) finishedSnapshot++;
  if (snap.report && bootFallbackTimer !== null) {
    window.clearTimeout(bootFallbackTimer);
    bootFallbackTimer = null;
  }

  const nextGuardEvent = snap.last_guard_event ?? null;
  if (isInitialHydration) {
    // Do not replay old historical guard events on initial app open
    lastNotifiedGuardEventId = nextGuardEvent?.id ?? null;
  } else if (
    enableGuardToasts &&
    nextGuardEvent &&
    nextGuardEvent.id !== lastNotifiedGuardEventId
  ) {
    lastNotifiedGuardEventId = nextGuardEvent.id;
    pushToast(guardMessage(nextGuardEvent));
  }

  state = {
    running: snap.running,
    intervalMins: snap.interval_mins,
    engineVersion: snap.engine_version || "v3.0",
    profileMode: snap.profile_mode ?? "balanced",
    policySource: snap.policy_source || "builtin",
    guard: snap.guard ?? DEFAULT_GUARD,
    consecutiveBreaches: snap.consecutive_breaches ?? 0,
    lastGuardEvent: nextGuardEvent,
    guardAdvice: snap.guard_advice ?? null,
    report: snap.report,
    lastError: snap.last_error,
    hydrated: true,
  };
  emit();
}

/**
 * Idempotent global evaluation store initializer.
 * Hydrates from Rust `Orchestrator::get_eval_state()` and subscribes to `nodalroute://eval-state`
 * so Overview, Diagnostics, and Tray Popover share one exact state machine with zero duplication.
 */
export function initEvalStore(options?: { enableBootFallback?: boolean }) {
  if (initialized) return;
  initialized = true;
  const current = ++generation;
  let receivedEvent = false;
  enableGuardToasts = Boolean(options?.enableBootFallback);

  api
    .onEvalState((snap) => {
      if (generation !== current) return;
      receivedEvent = true;
      applySnapshot(snap, false);
    })
    .then((un) => {
      if (generation !== current) un();
      else unlistenEval = un;
    })
    .catch(() => {});

  api
    .getEvalState()
    .then((snap) => {
      if (generation !== current || receivedEvent) return;
      applySnapshot(snap, true);
      if (
        options?.enableBootFallback &&
        !snap.report &&
        !snap.running &&
        snap.interval_mins > 0
      ) {
        // Safety fallback for dev hot-reloads where backend boot tick already passed
        bootFallbackTimer = window.setTimeout(() => {
          bootFallbackTimer = null;
          if (!state.report && !state.running) {
            void triggerGlobalEval({ silent: true });
          }
        }, 4500);
      }
    })
    .catch(() => {
      if (generation !== current || receivedEvent) return;
      state = { ...state, hydrated: true };
      emit();
    });
}

let mutationSeq = 0;

export async function refreshEvalStateFromBackend() {
  const seq = ++mutationSeq;
  try {
    const snap = await api.getEvalState();
    if (seq === mutationSeq) applySnapshot(snap, false);
  } catch {
    // ignore transient IPC failures
  }
}

export async function triggerGlobalEval(options?: { silent?: boolean }) {
  if (state.running) return state.report;
  const previous = finishedSnapshot;
  state = { ...state, running: true, lastError: null };
  emit();
  try {
    await api.probeAiReadiness();
    // The guard may have changed nodes during evaluation. Only the backend
    // snapshot knows whether this response still belongs to the active route.
    if (finishedSnapshot === previous) {
      const snapshot = await api.getEvalState();
      if (finishedSnapshot === previous) applySnapshot(snapshot);
    }
    return state.report;
  } catch (e) {
    if (finishedSnapshot !== previous && !state.lastError) return null;
    const msg = formatError(e);
    state = { ...state, running: false, lastError: msg };
    emit();
    if (!options?.silent) {
      pushToast(msg);
    }
    return null;
  }
}

export async function setGlobalEvalInterval(intervalMins: number, options?: { silent?: boolean }) {
  const seq = ++mutationSeq;
  const prev = state.intervalMins;
  state = { ...state, intervalMins };
  emit();
  try {
    const snap = await api.setEvalInterval(intervalMins);
    if (seq === mutationSeq) applySnapshot(snap, false);
    if (!options?.silent) {
      pushToast(
        intervalMins > 0
          ? tr("已设为每 {0} 分钟自动在后台评估环境", intervalMins)
          : tr("已关闭定时自动评估（仍可随时手动刷新）"),
      );
    }
  } catch (e) {
    if (seq === mutationSeq) {
      state = { ...state, intervalMins: prev };
      emit();
    }
    if (!options?.silent) {
      pushToast(formatError(e));
    }
  }
}

export async function setGlobalScoringMode(mode: ScoringProfileMode) {
  const seq = ++mutationSeq;
  const prev = state.profileMode;
  state = { ...state, profileMode: mode };
  emit();
  try {
    const snap = await api.setScoringProfileMode(mode);
    if (seq === mutationSeq) applySnapshot(snap, false);
    const labels: Record<ScoringProfileMode, string> = {
      balanced: tr("均衡标准"),
      ai_risk_first: tr("AI 账号风控优先"),
      low_latency_dev: tr("低延迟开发优先"),
    };
    pushToast(tr("已切换为「{0}」评分权重模式，正在自动复测", labels[mode]));
  } catch (e) {
    if (seq === mutationSeq) {
      state = { ...state, profileMode: prev };
      emit();
    }
    pushToast(formatError(e));
  }
}

export async function setGlobalAiGuard(guard: AutoGuardConfig) {
  const seq = ++mutationSeq;
  const prev = state.guard;
  state = { ...state, guard };
  emit();
  try {
    const snap = await api.setAiGuardConfig(guard);
    if (seq === mutationSeq) applySnapshot(snap, false);
  } catch (e) {
    if (seq === mutationSeq) {
      state = { ...state, guard: prev };
      emit();
    }
    pushToast(formatError(e));
  }
}

export function disposeEvalStore() {
  generation++;
  unlistenEval?.();
  unlistenEval = null;
  if (bootFallbackTimer !== null) {
    window.clearTimeout(bootFallbackTimer);
    bootFallbackTimer = null;
  }
  initialized = false;
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

function getSnapshot(): GlobalEvalState {
  return state;
}

export function useEvalState(): GlobalEvalState {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
