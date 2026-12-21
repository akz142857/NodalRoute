import { snapshotOrder } from "./snapshotOrder";
import { repeatAdvisory } from "./experience";
import { recordSample, type LinkSample } from "./quality";
import { getExperience, tr } from "./interface";
import { useSyncExternalStore } from "react";
import { api, formatError, maskNodeName } from "./api";
import { readPrivacy } from "./runtime";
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
  routeKey: string;
  samples: LinkSample[];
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
  previousReport: AiReadinessReport | null;
  linkCheck: EvalStateSnapshot["link_check"];
  linkHealth: EvalStateSnapshot["link_health"];
  linkEnabled: boolean | undefined;
  instance: string | undefined;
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
  routeKey: "",
  samples: [],
  running: false,
  intervalMins: 5,
  engineVersion: "v3.1",
  profileMode: "balanced",
  policySource: "builtin",
  guard: DEFAULT_GUARD,
  consecutiveBreaches: 0,
  lastGuardEvent: null,
  guardAdvice: null,
  report: null,
  previousReport: null,
  linkCheck: null,
  linkHealth: null,
  linkEnabled: undefined,
  instance: undefined,
  lastError: null,
  hydrated: false,
};

let initialized = false;
let generation = 0;
let backendRunning = false;
let manualPending = false;
let accepts = snapshotOrder();
let retrySubscription: number | undefined;
let unlistenEval: (() => void) | null = null;
let lastNotifiedGuardEventId: string | null = null;
let lastAdvisory: AutoGuardEvent | null = null;
let erroredReportAt: string | null = null;
let enableGuardToasts = false;

function emit() {
  for (const fn of listeners) fn();
}

export function guardMessage(event: AutoGuardEvent, hidden = readPrivacy()): string {
  const label = (value: string | null) => maskNodeName(value ?? "—", hidden);
  if (event.id.startsWith("guard-")) return label(event.message);
  if (event.kind === "auto_switched") return tr("{0} 已切换至 {1}，目标与对照复测通过", label(event.group_name), label(event.to_node));
  if (event.kind === "rolled_back") return tr("已回退至 {0}，自动切换已暂停", label(event.from_node));
  if (event.kind === "paused") return tr("未能确认切换结果，已暂停自动切换");
  return tr("{0} 连续传输异常，当前 {1} 分", event.worst_service, event.worst_score);
}

function applySnapshot(snap: EvalStateSnapshot, isInitialHydration = false) {
  if (!accepts(snap)) return;
  const routeKey = (snap.instance_id ?? "") + "/" + (snap.route ?? 0);
  const sameRoute = routeKey === state.routeKey;
  if (!sameRoute) erroredReportAt = null;
  if (!sameRoute || !snap.last_guard_event || snap.consecutive_breaches === 0) lastAdvisory = null;
  const nextGuardEvent = snap.last_guard_event ?? null;
  if (isInitialHydration || !state.hydrated) {
    // Do not replay old historical guard events on initial app open
    lastNotifiedGuardEventId = nextGuardEvent?.id ?? null;
  } else if (
    enableGuardToasts &&
    nextGuardEvent &&
    nextGuardEvent.id !== lastNotifiedGuardEventId
  ) {
    lastNotifiedGuardEventId = nextGuardEvent.id;
    const policy = getExperience();
    if (!repeatAdvisory(policy, lastAdvisory, nextGuardEvent)) {
      lastAdvisory = nextGuardEvent;
      const tone = nextGuardEvent.kind === "alert" ? policy.advisoryTone : undefined;
      pushToast(guardMessage(nextGuardEvent), { tone });
    }
  }

  // An error invalidates the sample window; an intermediate running=true snapshot
  // carrying the pre-error report must not resurrect it into samples (I42).
  let nextSamples: LinkSample[];
  if (snap.last_error) {
    erroredReportAt = snap.report?.generated_at ?? "";
    nextSamples = [];
  } else if (snap.report && erroredReportAt !== null && snap.report.generated_at === erroredReportAt) {
    nextSamples = [];
  } else {
    erroredReportAt = null;
    nextSamples = recordSample(sameRoute ? state.samples : [], snap.report, snap.interval_mins);
  }

  backendRunning = snap.running;
  state = {
    routeKey,
    samples: nextSamples,
    running: backendRunning || manualPending,
    intervalMins: snap.interval_mins,
    engineVersion: snap.engine_version || "v3.1",
    profileMode: snap.profile_mode ?? "balanced",
    policySource: snap.policy_source || "builtin",
    guard: snap.guard ?? DEFAULT_GUARD,
    consecutiveBreaches: snap.consecutive_breaches ?? 0,
    lastGuardEvent: nextGuardEvent,
    guardAdvice: snap.guard_advice ?? null,
    report: snap.report,
    previousReport: snap.previous_report ?? null,
    linkCheck: snap.link_check ?? null,
    linkHealth: snap.link_health ?? null,
    linkEnabled: snap.link_monitor_enabled,
    instance: snap.instance_id,
    lastError: snap.last_error,
    hydrated: true,
  };
  emit();
}

// Register before reading. A late read and a delayed command response use
// the same revision check as the event stream. Only Rust schedules probes.
export function initEvalStore(options?: { enableGuardToasts?: boolean }) {
  if (initialized) return;
  initialized = true;
  const current = ++generation;
  enableGuardToasts = !!options?.enableGuardToasts;
  const subscribeEval = async () => {
    try {
      const stop = await api.onEvalState(snap => {
        if (generation === current) applySnapshot(snap);
      });
      if (generation !== current) return stop();
      unlistenEval = stop;
    } catch {
      if (generation !== current) return;
      retrySubscription = window.setTimeout(subscribeEval, 5000);
    }
    if (generation === current) await refreshEvalStateFromBackend();
  };
  void subscribeEval();
}

export async function refreshEvalStateFromBackend() {
  const current = generation;
  try {
    const snap = await api.getEvalState();
    if (current === generation) applySnapshot(snap, !state.hydrated);
  } catch {
    if (current === generation && !state.hydrated) {
      state = { ...state, hydrated: true };
      emit();
    }
  }
}

export async function triggerGlobalEval(options?: { silent?: boolean }) {
  if (state.running) return null;
  const current = generation;
  const route = state.routeKey;
  manualPending = true;
  state = { ...state, running: true };
  emit();
  try {
    const result = await api.probeAiReadiness();
    if (generation !== current) return null;
    if (backendRunning || state.report?.generated_at !== result.generated_at) {
      const snap = await api.getEvalState();
      if (generation !== current) return null;
      applySnapshot(snap);
    }
    return !route || route === state.routeKey ? state.report : null;
  } catch (e) {
    if (generation !== current) return null;
    await refreshEvalStateFromBackend();
    if (generation !== current || (route && route !== state.routeKey)) return null;
    if (!options?.silent) pushToast(formatError(e));
    return null;
  } finally {
    // A failed invoke can leave the backend at exactly the same revision.
    if (generation === current) {
      manualPending = false;
      state = { ...state, running: backendRunning };
      emit();
    }
  }
}

async function changeSettings(
  save: () => Promise<EvalStateSnapshot>,
  success?: () => string,
  silent = false,
) {
  const current = generation;
  try {
    const snap = await save();
    if (generation !== current) return;
    applySnapshot(snap);
    if (!silent && success) pushToast(success());
  } catch (e) {
    if (current === generation && !silent) pushToast(formatError(e));
  }
}

export function setGlobalEvalInterval(intervalMins: number, options?: { silent?: boolean }) {
  return changeSettings(() => api.setEvalInterval(intervalMins), () =>
    intervalMins > 0
      ? tr("已设为每 {0} 分钟自动在后台评估环境", intervalMins)
      : tr("已关闭定时自动评估（仍可随时手动刷新）"), options?.silent);
}

export function setGlobalScoringMode(mode: ScoringProfileMode) {
  if (mode === state.profileMode) return;
  return changeSettings(() => api.setScoringProfileMode(mode), () => {
    const labels = {
      balanced: tr("均衡标准"),
      ai_risk_first: tr("AI 账号风控优先"),
      low_latency_dev: tr("低延迟开发优先"),
    };
    return state.intervalMins > 0
      ? tr("已切换为「{0}」评分权重模式，正在自动复测", labels[mode])
      : tr("已切换为「{0}」评分权重模式，点击刷新重新评估", labels[mode]);
  });
}

export function setGlobalAiGuard(guard: AutoGuardConfig) {
  return changeSettings(() => api.setAiGuardConfig(guard));
}

export function disposeEvalStore() {
  generation++;
  window.clearTimeout(retrySubscription);
  retrySubscription = undefined;
  unlistenEval?.();
  unlistenEval = null;
  backendRunning = manualPending = false;
  accepts = snapshotOrder();
  lastNotifiedGuardEventId = null;
  lastAdvisory = null;
  erroredReportAt = null;
  enableGuardToasts = false;
  state = {
    ...state,
    routeKey: "",
    samples: [],
    running: false,
    report: null,
    previousReport: null,
    linkCheck: null,
    linkHealth: null,
    linkEnabled: undefined,
    instance: undefined,
    lastError: null,
    hydrated: false,
  };
  initialized = false;
}

let exitInputsSnapshot = {
  report: state.report,
  routeKey: state.routeKey,
  lastError: state.lastError,
};

function syncExitInputs() {
  if (
    exitInputsSnapshot.report !== state.report ||
    exitInputsSnapshot.routeKey !== state.routeKey ||
    exitInputsSnapshot.lastError !== state.lastError
  ) {
    exitInputsSnapshot = {
      report: state.report,
      routeKey: state.routeKey,
      lastError: state.lastError,
    };
  }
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

export function useEvalExitInputs() {
  return useSyncExternalStore(subscribe, () => {
    syncExitInputs();
    return exitInputsSnapshot;
  });
}

// A large proxy grid only needs to refresh when the route changes.
export function useRouteKey() {
  return useSyncExternalStore(subscribe, () => state.routeKey);
}
