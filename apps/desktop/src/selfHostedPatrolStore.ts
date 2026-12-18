import { useSyncExternalStore } from "react";
import { api } from "./api";
import {
  acceptPatrolAlertEventId,
  formatPatrolAlertToastDetail,
  PROJECT_LOCKED_SINGBOX_VERSION,
} from "./selfHosted";
import { pushToast, type ToastTone } from "./toastStore";
import type { SelfHostedFleetOverview, SelfHostedPatrolAlertEvent } from "./types";

export interface SelfHostedFleetStoreState {
  overview: SelfHostedFleetOverview;
  loading: boolean;
  hydrated: boolean;
  error: string | null;
}

const EMPTY_OVERVIEW: SelfHostedFleetOverview = {
  generated_at: "",
  project_locked_singbox_version: PROJECT_LOCKED_SINGBOX_VERSION,
  patrol_all_in_progress: false,
  items: [],
};

let state: SelfHostedFleetStoreState = {
  overview: EMPTY_OVERVIEW,
  loading: false,
  hydrated: false,
  error: null,
};

const listeners = new Set<() => void>();
const seenEventIds = new Set<string>();
let initialized = false;
let generation = 0;
let refreshSeq = 0;
let refreshDebounceTimer: number | undefined;
let unlistenAlert: (() => void) | null = null;
let unlistenUpdated: (() => void) | null = null;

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
  const detail = formatPatrolAlertToastDetail(evt);
  pushToast(evt.title, {
    tone: alertTone(evt),
    title: evt.title,
    detail,
    durationMs: evt.kind === "recovered" ? 4200 : 6800,
  });

  // Best-effort reuse of native Web Notification ONLY when already granted and window is hidden.
  // Never prompts intrusively or fails when unavailable; avoids exposing raw SSH addresses.
  if (
    typeof window !== "undefined" &&
    typeof document !== "undefined" &&
    document.hidden &&
    "Notification" in window &&
    window.Notification.permission === "granted"
  ) {
    try {
      new window.Notification(evt.title, { body: evt.detail || evt.profile_name });
    } catch {
      // ignore unsupported WebView notification errors
    }
  }
}

export async function refreshSelfHostedFleet(): Promise<SelfHostedFleetOverview | null> {
  const myGen = generation;
  const mySeq = ++refreshSeq;
  if (!state.hydrated) {
    state = { ...state, loading: true };
    emit();
  }
  try {
    const overview = await api.getSelfHostedFleetOverview();
    if (myGen !== generation || mySeq !== refreshSeq) return null;
    state = {
      overview,
      loading: false,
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
      hydrated: true,
      error: e instanceof Error ? e.message : String(e),
    };
    emit();
    return null;
  }
}

function scheduleRefresh() {
  if (refreshDebounceTimer !== undefined) {
    window.clearTimeout(refreshDebounceTimer);
  }
  refreshDebounceTimer = window.setTimeout(() => {
    refreshDebounceTimer = undefined;
    void refreshSelfHostedFleet();
  }, 120);
}

/**
 * Initializes the main-window cross-page listener for periodic self-hosted security patrols.
 * Never triggers SSH automatically — only receives backend patrol alerts & overview snapshots.
 */
export function initSelfHostedPatrolStore() {
  if (initialized) return;
  initialized = true;
  const current = ++generation;

  const setup = async () => {
    try {
      const stopAlert = await api.onSelfHostedPatrolAlert((evt) => {
        if (generation === current) {
          deliverPatrolAlert(evt);
          scheduleRefresh();
        }
      });
      if (generation !== current) {
        stopAlert();
        return;
      }
      unlistenAlert = stopAlert;

      const stopUpdated = await api.onSelfHostedPatrolUpdated(() => {
        if (generation === current) {
          scheduleRefresh();
        }
      });
      if (generation !== current) {
        stopUpdated();
        return;
      }
      unlistenUpdated = stopUpdated;
    } catch {
      // Offline/non-Tauri test environments gracefully skip event registration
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
  if (refreshDebounceTimer !== undefined) {
    window.clearTimeout(refreshDebounceTimer);
    refreshDebounceTimer = undefined;
  }
  unlistenAlert?.();
  unlistenAlert = null;
  unlistenUpdated?.();
  unlistenUpdated = null;
  seenEventIds.clear();
  state = {
    overview: EMPTY_OVERVIEW,
    loading: false,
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

export function useSelfHostedFleet(): SelfHostedFleetStoreState {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
