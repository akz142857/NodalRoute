import { coreText } from "./interface";
import { useSyncExternalStore } from "react";
import { api } from "./api";
import {
  acceptPatrolAlertEventId,
  formatPatrolAlertToastDetail,
  PROJECT_LOCKED_SINGBOX_VERSION,
  summarizeFleetOverview,
  type FleetOverviewSummary,
} from "./selfHosted";
import { pushToast, type ToastTone } from "./toastStore";
import type { SelfHostedFleetOverview, SelfHostedPatrolAlertEvent } from "./types";

export interface SelfHostedFleetStoreState {
  overview: SelfHostedFleetOverview;
  summary: FleetOverviewSummary;
  loading: boolean;
  refreshing: boolean;
  hydrated: boolean;
  error: string | null;
}

const EMPTY_OVERVIEW: SelfHostedFleetOverview = {
  generated_at: "",
  project_locked_singbox_version: PROJECT_LOCKED_SINGBOX_VERSION,
  patrol_all_in_progress: false,
  items: [],
};

const EMPTY_SUMMARY = summarizeFleetOverview([]);

let state: SelfHostedFleetStoreState = {
  overview: EMPTY_OVERVIEW,
  summary: EMPTY_SUMMARY,
  loading: false,
  refreshing: false,
  hydrated: false,
  error: null,
};

const listeners = new Set<() => void>();
const seenEventIds = new Set<string>();
let initialized = false;
let generation = 0;
let refreshSeq = 0;
let refreshDebounceTimer: number | undefined;
let dirtyWhileHidden = false;
let unlistenAlert: (() => void) | null = null;
let unlistenUpdated: (() => void) | null = null;
let visibilityHandler: (() => void) | null = null;

function emit() {
  for (const fn of listeners) fn();
}

function alertTone(evt: SelfHostedPatrolAlertEvent): ToastTone {
  if (evt.kind === "recovered") return "success";
  if (evt.health === "offline" || evt.health === "critical") return "error";
  return "warning";
}

function deliverPatrolAlert(evt: SelfHostedPatrolAlertEvent) {
  if (!acceptPatrolAlertEventId(seenEventIds, evt.event_id)) return;
  const title = coreText(evt.title);
  const detail = formatPatrolAlertToastDetail({ ...evt, detail: coreText(evt.detail) });
  pushToast(title, {
    tone: alertTone(evt),
    title,
    detail,
    durationMs: evt.kind === "recovered" ? 4200 : 6800,
  });

  // Best-effort reuse of native Web Notification ONLY when already granted and window is hidden.
  // Never prompts intrusively or fails when unavailable; omits raw SSH addresses.
  if (
    typeof window !== "undefined" &&
    typeof document !== "undefined" &&
    document.hidden &&
    "Notification" in window &&
    window.Notification.permission === "granted"
  ) {
    try {
      new window.Notification(title, { body: detail });
    } catch {
      // ignore unsupported WebView notification errors
    }
  }
}

export async function refreshSelfHostedFleet(): Promise<SelfHostedFleetOverview | null> {
  const myGen = generation;
  const mySeq = ++refreshSeq;
  dirtyWhileHidden = false;
  state = {
    ...state,
    loading: !state.hydrated,
    refreshing: true,
  };
  emit();
  try {
    const overview = await api.getSelfHostedFleetOverview();
    if (myGen !== generation || mySeq !== refreshSeq) return null;
    state = {
      overview,
      summary: summarizeFleetOverview(overview.items),
      loading: false,
      refreshing: false,
      hydrated: true,
      error: null,
    };
    emit();
    return overview;
  } catch (e) {
    if (myGen !== generation || mySeq !== refreshSeq) return null;
    state = {
      ...state,
      loading: false,
      refreshing: false,
      hydrated: true,
      error: e instanceof Error ? e.message : String(e),
    };
    emit();
    return null;
  }
}

function scheduleRefresh() {
  // Defer IPC refreshes while the main window is hidden to avoid background IPC chatter;
  // flush once immediately when the window becomes visible again.
  if (typeof document !== "undefined" && document.hidden) {
    dirtyWhileHidden = true;
    return;
  }
  if (refreshDebounceTimer !== undefined) {
    window.clearTimeout(refreshDebounceTimer);
  }
  refreshDebounceTimer = window.setTimeout(() => {
    refreshDebounceTimer = undefined;
    void refreshSelfHostedFleet();
  }, 220);
}

/**
 * Initializes the main-window cross-page listener for periodic self-hosted security patrols.
 * Never triggers SSH automatically — only receives backend patrol alerts & overview snapshots.
 */
export function initSelfHostedPatrolStore() {
  if (initialized) return;
  initialized = true;
  const current = ++generation;

  if (typeof document !== "undefined") {
    visibilityHandler = () => {
      if (!document.hidden && dirtyWhileHidden && generation === current) {
        dirtyWhileHidden = false;
        void refreshSelfHostedFleet();
      }
    };
    document.addEventListener("visibilitychange", visibilityHandler);
  }

  const setup = async () => {
    let stopAlert: (() => void) | null = null;
    let stopUpdated: (() => void) | null = null;
    try {
      stopAlert = await api.onSelfHostedPatrolAlert((evt) => {
        if (generation === current) {
          deliverPatrolAlert(evt);
          scheduleRefresh();
        }
      });
      if (generation !== current) {
        stopAlert();
        return;
      }

      stopUpdated = await api.onSelfHostedPatrolUpdated(() => {
        if (generation === current) {
          scheduleRefresh();
        }
      });
      if (generation !== current) {
        stopAlert();
        stopUpdated();
        return;
      }
      unlistenAlert = stopAlert;
      unlistenUpdated = stopUpdated;
    } catch {
      // Clean up partial subscription if the second listener fails in offline/test environments.
      stopAlert?.();
      stopUpdated?.();
    }
    if (generation === current) {
      void refreshSelfHostedFleet();
    }
  };

  void setup();
}

export function disposeSelfHostedPatrolStore() {
  generation++;
  initialized = false;
  dirtyWhileHidden = false;
  if (refreshDebounceTimer !== undefined) {
    window.clearTimeout(refreshDebounceTimer);
    refreshDebounceTimer = undefined;
  }
  if (visibilityHandler && typeof document !== "undefined") {
    document.removeEventListener("visibilitychange", visibilityHandler);
    visibilityHandler = null;
  }
  unlistenAlert?.();
  unlistenAlert = null;
  unlistenUpdated?.();
  unlistenUpdated = null;
  seenEventIds.clear();
  state = {
    overview: EMPTY_OVERVIEW,
    summary: EMPTY_SUMMARY,
    loading: false,
    refreshing: false,
    hydrated: false,
    error: null,
  };
  emit();
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

function getSnapshot(): SelfHostedFleetStoreState {
  return state;
}

function getAttentionSnapshot(): boolean {
  return state.summary.attention;
}

export function useSelfHostedFleet(): SelfHostedFleetStoreState {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

export function useSelfHostedAttention(): boolean {
  return useSyncExternalStore(subscribe, getAttentionSnapshot, getAttentionSnapshot);
}
